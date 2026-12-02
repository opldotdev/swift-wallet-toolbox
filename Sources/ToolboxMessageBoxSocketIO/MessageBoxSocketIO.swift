#if canImport(SocketIO)
import Foundation
@preconcurrency import SocketIO
import ToolboxWallet

/// A ``MessageBoxLiveSocket`` over Socket.IO, as `@bsv/authsocket-client` connects: Socket.IO v4
/// at `/socket.io/` on the host's origin, with the host's path as the namespace, carrying each
/// BRC-103 message as the one argument of an `authMessage` event.
///
/// It opens one connection and never reconnects by itself: when the connection drops,
/// ``authMessages`` finishes and the listener built on it ends.
public final class MessageBoxSocketIO: MessageBoxLiveSocket, @unchecked Sendable {
    public let authMessages: AsyncStream<[UInt8]>

    // Socket.IO runs every handler and call on `queue`; everything below is touched only there.
    private let queue = DispatchQueue(label: "ToolboxMessageBoxSocketIO")
    private let continuation: AsyncStream<[UInt8]>.Continuation
    private let manager: SocketManager
    private let socket: SocketIOClient
    private let connectTimeout: Double
    private var opening: CheckedContinuation<Void, any Error>?
    /// One connection per instance: set by the first ``connect()``, and by ``disconnect()``.
    private var used = false
    private var closed = false

    /// `host` is the MessageBox server's URL, as ``MessageBoxClient`` takes it.
    public init(host: URL, connectTimeout: Duration = .seconds(15)) throws {
        guard var origin = URLComponents(url: host, resolvingAgainstBaseURL: false), origin.scheme == "https",
            origin.host?.isEmpty == false
        else { throw MessageBoxError.invalidHost }
        let namespace = origin.path.isEmpty ? "/" : origin.path
        origin.path = ""
        origin.query = nil
        origin.fragment = nil
        guard let originURL = origin.url else { throw MessageBoxError.invalidHost }
        (authMessages, continuation) = AsyncStream<[UInt8]>.makeStream()
        manager = SocketManager(socketURL: originURL, config: [
            .forceWebsockets(true),
            .reconnects(false),
            .path("/socket.io/"),
            .version(.three),
            .handleQueue(queue),
            .log(false),
        ])
        socket = manager.socket(forNamespace: namespace)
        let seconds = connectTimeout.components
        self.connectTimeout = Double(seconds.seconds) + Double(seconds.attoseconds) / 1e18
        socket.on(clientEvent: .connect) { [weak self] _, _ in self?.opened(nil) }
        socket.on(clientEvent: .error) { [weak self] data, _ in
            guard let self else { return }
            let reason = String(describing: data.first ?? "unknown error")
            if self.opening != nil {
                self.opened(MessageBoxSocketIOError.connectFailed(reason))
            } else {
                // An error once open ends the connection, so the listener ends now rather than
                // waiting out its timeout.
                self.close()
            }
        }
        socket.on(clientEvent: .disconnect) { [weak self] _, _ in
            self?.opened(MessageBoxSocketIOError.connectFailed("disconnected"))
            self?.continuation.finish()
        }
        socket.on("authMessage") { [weak self] data, _ in
            guard let self, let object = data.first,
                JSONSerialization.isValidJSONObject(object),
                let json = try? JSONSerialization.data(withJSONObject: object)
            else { return }
            self.continuation.yield(Array(json))
        }
    }

    public func connect() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async { [self] in
                guard !used, !closed else {
                    continuation.resume(throwing: MessageBoxSocketIOError.connectFailed("already used"))
                    return
                }
                used = true
                opening = continuation
                socket.connect(timeoutAfter: connectTimeout) { [weak self] in
                    self?.opened(MessageBoxSocketIOError.connectFailed("timed out"))
                }
            }
        }
    }

    public func sendAuthMessage(_ json: [UInt8]) async throws {
        guard (try JSONSerialization.jsonObject(with: Data(json))) is [String: Any] else {
            throw MessageBoxError.invalidMessage
        }
        queue.async { [self] in
            // Parsed again here: a `[String: Any]` cannot cross to the queue.
            guard let object = try? JSONSerialization.jsonObject(with: Data(json)) as? [String: Any] else { return }
            socket.emit("authMessage", object)
        }
    }

    /// Closes the connection, and returns once it is closed.
    public func disconnect() async {
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            queue.async { [self] in
                close()
                done.resume()
            }
        }
    }

    /// On `queue`: ends a pending open, drops the handlers, closes the socket and finishes
    /// ``authMessages``. Later calls do nothing.
    private func close() {
        guard !closed else { return }
        closed = true
        opened(MessageBoxSocketIOError.connectFailed("closed"))
        socket.removeAllHandlers()
        socket.disconnect()
        manager.disconnect()
        continuation.finish()
    }

    /// Ends a pending ``connect()``: with nothing when the socket opened, else with the error.
    private func opened(_ error: (any Error)?) {
        guard let opening else { return }
        self.opening = nil
        if let error { opening.resume(throwing: error) } else { opening.resume() }
    }
}

/// Why the Socket.IO connection could not open.
public enum MessageBoxSocketIOError: Error, LocalizedError, Sendable, Equatable {
    case connectFailed(String)

    public var errorDescription: String? {
        switch self {
        case .connectFailed(let reason): "Could not connect to the message server live: \(reason)"
        }
    }
}
#endif
