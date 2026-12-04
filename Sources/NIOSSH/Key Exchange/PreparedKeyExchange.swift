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

import Dispatch
import NIOConcurrencyHelpers

/// A key exchange whose `init(ourRole:previousSessionIdentifier:)` may run on any thread and
/// touches nothing in the role but its value. A client builds conforming algorithms among its
/// leading preferences off the event loop while the version exchange is in flight, which takes
/// costly keygen (hybrid post-quantum) off the handshake's critical path.
public protocol NIOSSHPreparableKeyExchangeAlgorithm: NIOSSHKeyExchangeAlgorithmProtocol {}

/// Exchangers for the client's leading key exchange preferences on the initial KEX that opt
/// in with ``NIOSSHPreparableKeyExchangeAlgorithm``, built off the event loop while the version
/// exchange is in flight. Hybrid PQ keygen (sntrup761) otherwise runs on the loop after the
/// peer's KEXINIT arrives, delaying KEX_ECDH_INIT by its full cost.
///
/// The wire is unchanged: if the negotiated exchanger is not ready, or was not prepared,
/// the state machine builds one inline exactly as before.
final class PreparedKeyExchange: @unchecked Sendable {
    /// Two, because a server without the newest hybrid usually negotiates the next one
    /// (mlkem768x25519-sha256, then sntrup761x25519-sha512).
    private static let preparedPreferenceCount = 2

    private let algorithms: [NIOSSHKeyExchangeAlgorithmProtocol.Type]
    private let role: SSHConnectionRole
    private let lock = NIOLock()
    private var exchangers: [ObjectIdentifier: NIOSSHKeyExchangeAlgorithmProtocol] = [:]
    private var claimed = false

    init?(role: SSHConnectionRole) {
        guard role.isClient else {
            return nil
        }
        self.algorithms = role.keyExchangeAlgorithms.prefix(Self.preparedPreferenceCount).filter {
            $0 is NIOSSHPreparableKeyExchangeAlgorithm.Type
        }
        self.role = role
        guard !self.algorithms.isEmpty else {
            return nil
        }
        for index in self.algorithms.indices {
            DispatchQueue.global(qos: .userInitiated).async {
                self.prepare(index)
            }
        }
    }

    private func prepare(_ index: Int) {
        // Skip the keygen when the exchange has already taken its exchanger.
        guard !self.lock.withLock({ self.claimed }) else {
            return
        }
        let algorithm = self.algorithms[index]
        let exchanger = algorithm.init(ourRole: self.role, previousSessionIdentifier: nil)
        self.lock.withLock {
            if !self.claimed {
                self.exchangers[ObjectIdentifier(algorithm)] = exchanger
            }
        }
    }

    /// Test hook: whether an exchanger of this type is ready, without claiming it.
    func isPrepared(_ implementation: NIOSSHKeyExchangeAlgorithmProtocol.Type) -> Bool {
        self.lock.withLock { self.exchangers[ObjectIdentifier(implementation)] != nil }
    }

    /// One-shot: returns the prepared exchanger of the negotiated type if it is ready.
    func take(_ implementation: NIOSSHKeyExchangeAlgorithmProtocol.Type) -> NIOSSHKeyExchangeAlgorithmProtocol? {
        self.lock.withLock {
            self.claimed = true
            defer { self.exchangers.removeAll() }
            return self.exchangers[ObjectIdentifier(implementation)]
        }
    }
}
