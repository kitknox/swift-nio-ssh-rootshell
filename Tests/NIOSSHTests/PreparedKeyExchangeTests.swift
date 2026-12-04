//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
@testable import NIOSSH
import XCTest

/// Curve25519 exchange that counts its client-side constructions.
private struct CountingKeyExchange: NIOSSHPreparableKeyExchangeAlgorithm {
    static let clientConstructions = NIOLockedValueBox(0)
    static var keyExchangeInitMessageId: UInt8 { 30 }
    static var keyExchangeReplyMessageId: UInt8 { 31 }
    static var keyExchangeAlgorithmNames: [Substring] { ["counting-curve25519@test"] }

    private var inner: EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>

    init(ourRole: SSHConnectionRole, previousSessionIdentifier: ByteBuffer?) {
        if ourRole.isClient {
            Self.clientConstructions.withLockedValue { $0 += 1 }
        }
        self.inner = .init(ourRole: ourRole, previousSessionIdentifier: previousSessionIdentifier)
    }

    func initiateKeyExchangeClientSide(allocator: ByteBufferAllocator) -> ByteBuffer {
        self.inner.initiateKeyExchangeClientSide(allocator: allocator)
    }

    mutating func completeKeyExchangeServerSide(
        clientKeyExchangeMessage message: ByteBuffer,
        serverHostKey: NIOSSHPrivateKey,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> (KeyExchangeResult, NIOSSHKeyExchangeServerReply) {
        try self.inner.completeKeyExchangeServerSide(
            clientKeyExchangeMessage: message,
            serverHostKey: serverHostKey,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )
    }

    mutating func receiveServerKeyExchangePayload(
        serverKeyExchangeMessage: NIOSSHKeyExchangeServerReply,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> KeyExchangeResult {
        try self.inner.receiveServerKeyExchangePayload(
            serverKeyExchangeMessage: serverKeyExchangeMessage,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )
    }
}

final class PreparedKeyExchangeTests: XCTestCase {
    func testInitialKeyExchangeUsesPreparedExchanger() throws {
        CountingKeyExchange.clientConstructions.withLockedValue { $0 = 0 }
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var clientConfig = SSHClientConfiguration(userAuthDelegate: ExplodingAuthDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
        clientConfig.keyExchangeAlgorithms = [CountingKeyExchange.self]
        var serverConfig = SSHServerConfiguration(hostKeys: [.init(ed25519Key: .init())], userAuthDelegate: DenyAllServerAuthDelegate())
        serverConfig.keyExchangeAlgorithms = [CountingKeyExchange.self]

        let prepared = try XCTUnwrap(PreparedKeyExchange(role: .client(clientConfig)))
        let deadline = Date().addingTimeInterval(10)
        while !prepared.isPrepared(CountingKeyExchange.self) {
            guard Date() < deadline else {
                return XCTFail("the exchanger was never prepared")
            }
            Thread.sleep(forTimeInterval: 0.001)
        }
        XCTAssertEqual(CountingKeyExchange.clientConstructions.withLockedValue { $0 }, 1)

        var client = SSHKeyExchangeStateMachine(
            allocator: allocator, loop: loop, role: .client(clientConfig), remoteVersion: Constants.version,
            keyExchangeAlgorithms: [CountingKeyExchange.self],
            transportProtectionSchemes: [AES256GCMOpenSSHTransportProtection.self],
            previousSessionIdentifier: nil, preparedExchange: prepared
        )
        var server = SSHKeyExchangeStateMachine(
            allocator: allocator, loop: loop, role: .server(serverConfig), remoteVersion: Constants.version,
            keyExchangeAlgorithms: [CountingKeyExchange.self],
            transportProtectionSchemes: [AES256GCMOpenSSHTransportProtection.self],
            previousSessionIdentifier: nil
        )
        let clientMessage = client.createKeyExchangeMessage()
        let serverMessage = server.createKeyExchangeMessage()
        client.send(keyExchange: clientMessage)
        server.send(keyExchange: serverMessage)

        let clientInit = try client.handle(keyExchange: serverMessage)
        XCTAssertNil(try server.handle(keyExchange: clientMessage))
        XCTAssertEqual(CountingKeyExchange.clientConstructions.withLockedValue { $0 }, 1, "the inline fallback built an exchanger")

        // The prepared exchanger completes the exchange.
        guard case .some(.keyExchangeInit(let ecdhInit)) = clientInit?.first else {
            return XCTFail("expected KEX_ECDH_INIT, got \(String(describing: clientInit))")
        }
        client.send(keyExchangeInit: ecdhInit)
        let serverReply = try server.handle(keyExchangeInit: ecdhInit.publicKey)
        guard case .some(.keyExchangeReply(let reply)) = serverReply?.first else {
            return XCTFail("expected KEX_ECDH_REPLY, got \(String(describing: serverReply))")
        }
        let clientNewKeys = try client.handle(keyExchangeReply: reply).wait()
        guard case .some(.newKeys) = clientNewKeys?.first else {
            return XCTFail("expected NEWKEYS, got \(String(describing: clientNewKeys))")
        }
    }

    func testTakingAnUnpreparedAlgorithmDiscardsThePreparedOnes() throws {
        var clientConfig = SSHClientConfiguration(userAuthDelegate: ExplodingAuthDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
        clientConfig.keyExchangeAlgorithms = [CountingKeyExchange.self]
        let prepared = try XCTUnwrap(PreparedKeyExchange(role: .client(clientConfig)))
        let deadline = Date().addingTimeInterval(10)
        while !prepared.isPrepared(CountingKeyExchange.self) {
            guard Date() < deadline else {
                return XCTFail("the exchanger was never prepared")
            }
            Thread.sleep(forTimeInterval: 0.001)
        }

        // The peer negotiated something else: nothing is handed out, and the take is one-shot.
        XCTAssertNil(prepared.take(EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>.self))
        XCTAssertFalse(prepared.isPrepared(CountingKeyExchange.self))
        XCTAssertNil(prepared.take(CountingKeyExchange.self))
    }

    func testAlgorithmsThatDoNotOptInAreNotPrepared() {
        let clientConfig = SSHClientConfiguration(userAuthDelegate: ExplodingAuthDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
        XCTAssertNil(PreparedKeyExchange(role: .client(clientConfig)))
    }

    func testServerPreparesNothing() {
        var serverConfig = SSHServerConfiguration(hostKeys: [.init(ed25519Key: .init())], userAuthDelegate: DenyAllServerAuthDelegate())
        serverConfig.keyExchangeAlgorithms = [CountingKeyExchange.self]
        XCTAssertNil(PreparedKeyExchange(role: .server(serverConfig)))
    }
}
