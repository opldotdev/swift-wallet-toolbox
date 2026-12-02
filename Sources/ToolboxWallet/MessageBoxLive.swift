import Foundation
import BSVAuth
import BSVCore
import BSVKeys
import BSVWallet
import ToolboxCore

/// The socket a live MessageBox connection runs over.
///
/// `@bsv/authsocket-client` 2.0.2 runs BRC-103 over socket.io: every BRC-103 message, the
/// handshake and each general message alike, is the one argument of an `authMessage` event, as
/// the JSON object `@bsv/sdk` writes. The MessageBox events (`authenticated`, `joinRoom`,
/// `sendMessage-<room>`) travel inside general messages. ``MessageBoxLiveListener`` drives the
/// BRC-103 and MessageBox parts; a conforming socket only carries `authMessage` events.
/// `ToolboxMessageBoxSocketIO` supplies one over socket.io.
public protocol MessageBoxLiveSocket: Sendable {
    /// Opens the connection, returning once it is open. A failure throws.
    func connect() async throws
    /// Emits one `authMessage` event carrying this JSON object.
    func sendAuthMessage(_ json: [UInt8]) async throws
    /// Closes the connection. ``authMessages`` then finishes.
    func disconnect() async
    /// The `authMessage` events the server sends, each as its JSON object, until the connection
    /// closes.
    var authMessages: AsyncStream<[UInt8]> { get }
}

/// One message the server pushed to a joined box: the box and the message, with its body as the
/// server stored it. ``MessageBoxClient/open(_:)`` decrypts an `encryptedMessage` body.
public struct MessageBoxLiveMessage: Sendable, Equatable {
    public let messageBox: String
    public let message: MessageBoxMessage

    public init(messageBox: String, message: MessageBoxMessage) {
        self.messageBox = messageBox
        self.message = message
    }
}

/// Why a live connection could not start, or why it ended.
public enum MessageBoxLiveError: Error, LocalizedError, Sendable, Equatable {
    /// The server answered `authenticationFailed`, with its reason.
    case authenticationRefused(String)
    /// The server answered `joinFailed` for a room, with its reason.
    case joinRefused(room: String, reason: String)
    /// The BRC-103 handshake or the server's `authenticationSuccess` did not arrive in time.
    case timedOut
    /// The connection closed before the listener was live.
    case closed
    /// The listener was started twice.
    case alreadyStarted

    public var errorDescription: String? {
        switch self {
        case .authenticationRefused(let reason):
            "The message server refused the live connection: \(reason)"
        case .joinRefused(_, let reason):
            "The message server refused to deliver messages live: \(reason)"
        case .timedOut:
            "The message server did not answer the live connection in time"
        case .closed:
            "The live connection to the message server closed"
        case .alreadyStarted:
            "The live connection was already started"
        }
    }
}

/// Live delivery from one MessageBox server, as TS `MessageBoxClient.listenForLiveMessages`
/// (`@bsv/message-box-client` 2.8.0, ts-stack) receives it from `@bsv/messagebox-server` 1.1.63.
///
/// ``start()`` connects the socket, runs the BRC-103 handshake as the wallet's identity, sends
/// `authenticated` `{identityKey}` and waits for the server's `authenticationSuccess`, then joins
/// the room `<identityKey>-<box>` of each box and waits for each `joinedRoom`. Every
/// `sendMessage-<room>` event for a joined room is then yielded. That server pushes a message
/// stored over HTTP `/sendMessage` to the recipient's joined sockets as well as one sent over the
/// socket; it does not push a paid send, which only listing delivers. Nothing is acknowledged: a pushed message stays in its box until the
/// application lists and acknowledges it, as with any other message.
///
/// The listener does not reconnect. When the connection closes the stream finishes, and the
/// application starts a new listener when it wants one again.
public actor MessageBoxLiveListener {
    private enum Phase {
        case idle
        case connecting
        case handshaking
        case identifying
        case joining
        case live
        case ended
    }

    private let wallet: ProtoWallet
    private let socket: any MessageBoxLiveSocket
    private let messageBoxes: [String]
    private let timeout: Duration
    private let authenticator: PeerAuthenticator

    private var phase = Phase.idle
    private var sessionID: AuthSessionID?
    /// Each joined room, keyed by its `sendMessage-<room>` event name, to its box.
    private var rooms: [String: String] = [:]
    /// Rooms sent `joinRoom` and not yet answered.
    private var pendingJoins = Set<String>()
    /// The server sent `authenticationSuccess`. A server that learns the identity during the
    /// handshake sends it unasked, as soon as the socket connects.
    private var serverAccepted = false
    /// The step of ``start()`` waiting on the server: the handshake, then `authenticationSuccess`.
    private var waiter: CheckedContinuation<Void, any Error>?
    private var waiterTimeout: Task<Void, Never>?
    /// Which wait `waiter` belongs to, so a late answer to an earlier step cannot end a later one.
    private var waitID = 0
    private var waiterSend: Task<Void, Never>?
    private var reader: Task<Void, Never>?
    private var output: AsyncStream<MessageBoxLiveMessage>.Continuation?

    /// `messageBoxes` are the boxes to join, each named as ``MessageBoxClient`` names a box.
    /// `timeout` bounds the handshake, the server's answer to `authenticated` and its answers to
    /// the joins, each.
    public init(
        wallet: ProtoWallet,
        socket: any MessageBoxLiveSocket,
        messageBoxes: [String],
        timeout: Duration = .seconds(30)
    ) {
        self.wallet = wallet
        self.socket = socket
        var seen = Set<String>()
        self.messageBoxes = messageBoxes.filter { seen.insert($0).inserted }
        self.timeout = timeout
        self.authenticator = PeerAuthenticator(wallet: wallet)
    }

    /// Connects and joins every box, returning the messages the server pushes from then on. The
    /// stream finishes when the connection closes or ``stop()`` is called. A failure before the
    /// listener is live closes the connection and throws.
    public func start() async throws -> AsyncStream<MessageBoxLiveMessage> {
        guard case .idle = phase else { throw MessageBoxLiveError.alreadyStarted }
        guard !messageBoxes.isEmpty else { throw MessageBoxError.invalidMessage }
        for box in messageBoxes { try MessageBoxClient.requireBoxName(box) }
        // Claimed before the first suspension, so a second start() or a stop() sees it.
        phase = .connecting
        let (stream, continuation) = AsyncStream<MessageBoxLiveMessage>.makeStream()
        output = continuation
        continuation.onTermination = { [weak self] termination in
            // The consumer stopped listening: nothing should keep reading the socket.
            guard case .cancelled = termination else { return }
            Task { await self?.stop() }
        }
        do {
            // Cancelling the caller at any point of startup ends the listener, the connect included.
            return try await withTaskCancellationHandler {
                try await connectAndJoin(stream)
            } onCancel: {
                Task { await self.end(CancellationError()) }
            }
        } catch {
            await end(error)
            throw error
        }
    }

    private func connectAndJoin(
        _ stream: AsyncStream<MessageBoxLiveMessage>
    ) async throws -> AsyncStream<MessageBoxLiveMessage> {
        do {
            try requireRunning()
            let identity = try await wallet.getPublicKey(WalletGetPublicKeyRequest(selection: .identity)).publicKey
            try requireRunning()
            let identityHex = Hex.encode(identity.compressedBytes)
            try await socket.connect()
            try requireRunning()
            phase = .handshaking
            let messages = socket.authMessages
            reader = Task { [weak self] in
                for await json in messages {
                    guard let self else { return }
                    await self.receive(json)
                }
                await self?.end(MessageBoxLiveError.closed)
            }
            let (id, actions) = try await authenticator.beginAuthentication()
            try requireRunning()
            sessionID = id
            try await wait {
                try await self.perform(actions)
            }
            try requireRunning()
            phase = .identifying
            if serverAccepted {
                try await emit("authenticated", data: ["identityKey": identityHex])
            } else {
                try await wait {
                    try await self.emit("authenticated", data: ["identityKey": identityHex])
                }
            }
            try requireRunning()
            phase = .joining
            let joins = messageBoxes.map { "\(identityHex)-\($0)" }
            for (box, room) in zip(messageBoxes, joins) { rooms["sendMessage-\(room)"] = box }
            pendingJoins = Set(joins)
            try await wait {
                for room in joins { try await self.emit("joinRoom", data: room) }
            }
            try requireRunning()
            phase = .live
            return stream
        }
    }

    /// Closes the connection and finishes the stream.
    public func stop() async {
        await end(nil)
    }

    // MARK: - Waiting on the server

    /// Throws when ``stop()`` (or a failure) ended the listener while ``start()`` was suspended,
    /// or when the caller of ``start()`` was cancelled.
    private func requireRunning() throws {
        if case .ended = phase { throw MessageBoxLiveError.closed }
        try Task.checkCancellation()
    }

    /// Runs `send` and waits until the phase it starts is answered, or `timeout` passes. The send
    /// and the timeout can end only this wait.
    private func wait(_ send: @escaping @Sendable () async throws -> Void) async throws {
        waitID += 1
        let id = waitID
        // start()'s cancellation handler ends the listener, which ends this wait too.
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            if case .ended = phase {
                continuation.resume(throwing: MessageBoxLiveError.closed)
                return
            }
            waiter = continuation
            waiterTimeout = Task { [weak self, timeout] in
                try? await Task.sleep(for: timeout)
                guard !Task.isCancelled else { return }
                await self?.resume(throwing: MessageBoxLiveError.timedOut, wait: id)
            }
            waiterSend = Task {
                do { try await send() } catch { self.resume(throwing: error, wait: id) }
            }
        }
    }

    /// Ends the current wait. `wait` names the wait an answer belongs to; a stale one is ignored.
    private func resume(throwing error: (any Error)?, wait: Int? = nil) {
        if let wait, wait != waitID { return }
        waiterTimeout?.cancel()
        waiterTimeout = nil
        // Settled: a send still in flight for this wait has nothing left to do.
        waiterSend?.cancel()
        waiterSend = nil
        guard let waiter else { return }
        self.waiter = nil
        if let error { waiter.resume(throwing: error) } else { waiter.resume() }
    }

    // MARK: - Messages from the server

    private func receive(_ json: [UInt8]) async {
        guard phase != .ended else { return }
        do {
            let message = try AuthMessageCodec.decode(json)
            // The listener starts the one session it uses; a handshake the server starts would
            // open a second one, so it is not answered.
            guard message.messageType != .initialRequest else {
                throw MessageBoxLiveError.closed
            }
            let actions = try await authenticator.receive(message)
            try await perform(actions)
            if case .handshaking = phase, let sessionID,
                await authenticator.session(sessionID)?.state == .authenticated
            {
                resume(throwing: nil)
            }
        } catch {
            // A message that fails BRC-103 cannot be trusted, and one the session cannot take
            // (a replay, a spent session) leaves it unusable: either way the connection ends.
            await end(error)
        }
    }

    private func perform(_ actions: [AuthPeerAction]) async throws {
        for action in actions {
            switch action {
            case .send(let message):
                try await socket.sendAuthMessage(AuthMessageCodec.encode(message))
            case .deliver(let received):
                // Only the session this listener opened speaks for the server.
                guard received.sessionID == sessionID else { break }
                event(received.payload)
            case .certificateRequest, .certificateResponse:
                // A MessageBox server asks for no certificates and sends none.
                break
            }
        }
    }

    /// One MessageBox event: the general message's payload, `{"eventName": …, "data": …}`.
    private func event(_ payload: [UInt8]) {
        guard let object = try? JSONSerialization.jsonObject(with: Data(payload)) as? [String: Any],
            let name = object["eventName"] as? String
        else { return }
        let data = object["data"]
        let reason = (data as? [String: Any])?["reason"] as? String ?? "no reason given"
        switch phase {
        case .handshaking where name == "authenticationSuccess":
            serverAccepted = true
        case .identifying where name == "authenticationSuccess":
            serverAccepted = true
            resume(throwing: nil)
        case .handshaking where name == "authenticationFailed",
            .identifying where name == "authenticationFailed":
            resume(throwing: MessageBoxLiveError.authenticationRefused(reason))
        case .joining where name == "joinedRoom":
            guard let room = (data as? [String: Any])?["roomId"] as? String,
                pendingJoins.remove(room) != nil
            else { return }
            if pendingJoins.isEmpty { resume(throwing: nil) }
        case .joining where name == "joinFailed":
            let room = (data as? [String: Any])?["roomId"] as? String ?? "unnamed room"
            resume(throwing: MessageBoxLiveError.joinRefused(room: room, reason: reason))
        case .joining, .live:
            guard let box = rooms[name], let row = data as? [String: Any] else { return }
            do {
                output?.yield(MessageBoxLiveMessage(messageBox: box, message: try MessageBoxMessage(row: row)))
            } catch {
                log("dropped an unreadable live message in \(box)")
            }
        default:
            break
        }
    }

    // MARK: - Sending

    private func emit(_ name: String, data: Any) async throws {
        guard let sessionID else { throw MessageBoxLiveError.closed }
        let payload = try JSONSerialization.data(
            withJSONObject: ["eventName": name, "data": data], options: [.sortedKeys, .withoutEscapingSlashes])
        let action = try await authenticator.makeGeneralMessage(payload: Array(payload), using: sessionID)
        try await perform([action])
    }

    // MARK: - Ending

    private func end(_ error: (any Error)?) async {
        guard phase != .ended else { return }
        phase = .ended
        if let error { log("closing: \(error.localizedDescription)") }
        resume(throwing: error ?? MessageBoxLiveError.closed)
        waiterSend?.cancel()
        waiterSend = nil
        reader?.cancel()
        reader = nil
        if let sessionID { await authenticator.close(sessionID) }
        output?.finish()
        output = nil
        await socket.disconnect()
    }

    private func log(_ message: String) {
        ToolboxLog.error("ToolboxWallet.MessageBoxLive", message)
    }
}
