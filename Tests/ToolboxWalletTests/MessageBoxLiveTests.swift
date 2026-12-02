import XCTest
import Foundation
import BSVAuth
import BSVCore
import BSVKeys
import BSVWallet
@testable import ToolboxWallet

/// A MessageBox server's socket, as `@bopen-io/messagebox-server` runs it over
/// `@bsv/authsocket-server`: a BRC-103 peer built from the same SDK pieces, answering
/// `authenticated` and `joinRoom` as `@bsv/messagebox-server` 1.1.63 (ts-stack) does, and pushing
/// `sendMessage-<room>` when a test asks.
private actor FakeLiveServer: MessageBoxLiveSocket {
    enum Answer { case success, failure(String), silence, refuseJoins(String) }

    nonisolated let authMessages: AsyncStream<[UInt8]>
    private let toClient: AsyncStream<[UInt8]>.Continuation
    private let authenticator: PeerAuthenticator
    private let answer: Answer
    private var session: AuthSessionID?

    private(set) var connected = false
    private(set) var disconnected = false
    /// Every MessageBox event the client sent: its name and its `data` as JSON text.
    private(set) var events: [(name: String, data: String)] = []
    /// The raw `{eventName, data}` payloads, for wire checks.
    private(set) var payloads: [[UInt8]] = []
    /// Every event the server pushed, by name.
    private(set) var pushes: [String] = []

    init(key: PrivateKey, answer: Answer = .success) {
        authenticator = PeerAuthenticator(wallet: ProtoWallet(rootKey: key))
        self.answer = answer
        (authMessages, toClient) = AsyncStream<[UInt8]>.makeStream()
    }

    func connect() async throws { connected = true }

    func disconnect() async {
        disconnected = true
        toClient.finish()
    }

    func sendAuthMessage(_ json: [UInt8]) async throws {
        let actions = try await authenticator.receive(AuthMessageCodec.decode(json))
        for action in actions {
            switch action {
            case .send(let message):
                toClient.yield(try AuthMessageCodec.encode(message))
            case .deliver(let received):
                session = received.sessionID
                payloads.append(received.payload)
                let object = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(received.payload)) as? [String: Any])
                let name = try XCTUnwrap(object["eventName"] as? String)
                let data = try JSONSerialization.data(
                    withJSONObject: object["data"] ?? NSNull(), options: [.fragmentsAllowed, .sortedKeys])
                events.append((name, String(decoding: data, as: UTF8.self)))
                if name == "authenticated" {
                    switch answer {
                    case .success, .refuseJoins: try await push("authenticationSuccess", ["status": "success"])
                    case .failure(let reason): try await push("authenticationFailed", ["reason": reason])
                    case .silence: break
                    }
                }
                if name == "joinRoom", let room = object["data"] as? String {
                    if case .refuseJoins(let reason) = answer {
                        try await push("joinFailed", ["roomId": room, "reason": reason, "code": "ERR"])
                    } else {
                        try await push("joinedRoom", ["roomId": room])
                    }
                }
            default:
                break
            }
        }
    }

    /// Sends one event to the client as a signed general message.
    func push(_ name: String, _ data: Any) async throws {
        pushes.append(name)
        let session = try XCTUnwrap(session)
        let payload = try JSONSerialization.data(withJSONObject: ["eventName": name, "data": data])
        guard case .send(let message) = try await authenticator.makeGeneralMessage(
            payload: Array(payload), using: session)
        else { return XCTFail("a general message is sent") }
        toClient.yield(try AuthMessageCodec.encode(message))
    }

    /// Sends bytes that are not a signed BRC-103 message.
    func pushRaw(_ json: [UInt8]) { toClient.yield(json) }

    /// The server closes the socket.
    func close() { toClient.finish() }

    func eventNames() -> [String] { events.map(\.name) }
    func pushedNames() -> [String] { pushes }
    func eventData(_ name: String) -> [String] { events.filter { $0.name == name }.map(\.data) }
}

final class MessageBoxLiveTests: XCTestCase, @unchecked Sendable {
    private func key(_ value: UInt8) throws -> PrivateKey { try PrivateKey(Array(repeating: 0, count: 31) + [value]) }

    private func identityHex(_ key: PrivateKey) -> String { Hex.encode(key.publicKey.compressedBytes) }

    func test_startAuthenticatesThenJoinsEachRoomAndYieldsPushedMessages() async throws {
        let client = try key(1), server = FakeLiveServer(key: try key(9))
        let me = identityHex(client)
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: client), socket: server,
            messageBoxes: [MessageBoxClient.paymentInbox, "transaction-delivery", MessageBoxClient.paymentInbox])
        let stream = try await listener.start()

        let names = await server.eventNames()
        XCTAssertEqual(names, ["authenticated", "joinRoom", "joinRoom"])
        let pushed = await server.pushedNames()
        XCTAssertEqual(pushed, ["authenticationSuccess", "joinedRoom", "joinedRoom"])
        let identity = await server.eventData("authenticated")
        XCTAssertEqual(identity, [#"{"identityKey":"\#(me)"}"#])
        let rooms = await server.eventData("joinRoom")
        XCTAssertEqual(rooms, [#""\#(me)-payment_inbox""#, #""\#(me)-transaction-delivery""#])

        let sender = identityHex(try key(2))
        // Someone else's room: the server's io.emit reaches every socket; it is not ours.
        try await server.push("sendMessage-\(identityHex(try key(3)))-payment_inbox",
            ["sender": sender, "messageId": "other", "body": "x"])
        try await server.push("sendMessage-\(me)-payment_inbox",
            ["sender": sender, "messageId": "m1", "body": #"{"encryptedMessage":"AAAA"}"#])
        try await server.push("sendMessage-\(me)-transaction-delivery",
            ["sender": sender, "messageId": "m2", "body": "cbor"])

        var iterator = stream.makeAsyncIterator()
        let firstNext = await iterator.next()
        let first = try XCTUnwrap(firstNext)
        XCTAssertEqual(first.messageBox, "payment_inbox")
        XCTAssertEqual(first.message.messageId, "m1")
        XCTAssertEqual(first.message.sender, sender)
        XCTAssertEqual(first.message.body, #"{"encryptedMessage":"AAAA"}"#)
        let secondNext = await iterator.next()
        let second = try XCTUnwrap(secondNext)
        XCTAssertEqual(second.messageBox, "transaction-delivery")
        XCTAssertEqual(second.message.messageId, "m2")

        await listener.stop()
        let ended = await iterator.next()
        XCTAssertNil(ended)
        let disconnected = await server.disconnected
        XCTAssertTrue(disconnected)
    }

    func test_eventPayloadIsTheAuthSocketEnvelope() async throws {
        let client = try key(1), server = FakeLiveServer(key: try key(9))
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: client), socket: server, messageBoxes: ["payment_inbox"])
        _ = try await listener.start()
        // `AuthSocketClientImpl.encodeEventPayload`: UTF-8 JSON of `{eventName, data}`.
        let payloads = await server.payloads
        // The last payload is the second join's; the first is `authenticated`.
        let join = try XCTUnwrap(payloads.last)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(join)) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["eventName", "data"])
        XCTAssertEqual(object["eventName"] as? String, "joinRoom")
        XCTAssertEqual(object["data"] as? String, "\(identityHex(client))-payment_inbox")
        await listener.stop()
    }

    func test_refusedAuthenticationThrowsAndCloses() async throws {
        let server = FakeLiveServer(key: try key(9), answer: .failure("Invalid identity key format"))
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: server, messageBoxes: ["payment_inbox"])
        do {
            _ = try await listener.start()
            XCTFail("start throws")
        } catch let error as MessageBoxLiveError {
            XCTAssertEqual(error, .authenticationRefused("Invalid identity key format"))
        }
        let disconnected = await server.disconnected
        XCTAssertTrue(disconnected)
        let names = await server.eventNames()
        XCTAssertFalse(names.contains("joinRoom"))
    }

    func test_refusedJoinThrowsAndCloses() async throws {
        let server = FakeLiveServer(key: try key(9), answer: .refuseJoins("WebSocket room limit exceeded"))
        let client = try key(1)
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: client), socket: server, messageBoxes: ["payment_inbox"])
        do {
            _ = try await listener.start()
            XCTFail("start throws")
        } catch let error as MessageBoxLiveError {
            XCTAssertEqual(error, .joinRefused(
                room: "\(identityHex(client))-payment_inbox", reason: "WebSocket room limit exceeded"))
        }
        let disconnected = await server.disconnected
        XCTAssertTrue(disconnected)
    }

    func test_noAnswerToAuthenticatedTimesOut() async throws {
        let server = FakeLiveServer(key: try key(9), answer: .silence)
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: server, messageBoxes: ["payment_inbox"],
            timeout: .milliseconds(200))
        do {
            _ = try await listener.start()
            XCTFail("start throws")
        } catch let error as MessageBoxLiveError {
            XCTAssertEqual(error, .timedOut)
        }
        let disconnected = await server.disconnected
        XCTAssertTrue(disconnected)
    }

    func test_serverClosingFinishesTheStream() async throws {
        let server = FakeLiveServer(key: try key(9))
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: server, messageBoxes: ["payment_inbox"])
        let stream = try await listener.start()
        await server.close()
        var iterator = stream.makeAsyncIterator()
        let next = await iterator.next()
        XCTAssertNil(next)
    }

    func test_unsignedMessageEndsTheConnection() async throws {
        let server = FakeLiveServer(key: try key(9))
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: server, messageBoxes: ["payment_inbox"])
        let stream = try await listener.start()
        await server.pushRaw(Array(#"{"eventName":"sendMessage-x","data":{}}"#.utf8))
        var iterator = stream.makeAsyncIterator()
        let next = await iterator.next()
        XCTAssertNil(next)
        let disconnected = await server.disconnected
        XCTAssertTrue(disconnected)
    }

    func test_startingTwiceOrWithABadBoxThrows() async throws {
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: FakeLiveServer(key: try key(9)),
            messageBoxes: ["payment_inbox"])
        _ = try await listener.start()
        do {
            _ = try await listener.start()
            XCTFail("a second start throws")
        } catch let error as MessageBoxLiveError {
            XCTAssertEqual(error, .alreadyStarted)
        }
        await listener.stop()

        let empty = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: FakeLiveServer(key: try key(9)), messageBoxes: [])
        do {
            _ = try await empty.start()
            XCTFail("no boxes throws")
        } catch {}
    }

    func test_stopWhileConnectingEndsStartAndClosesTheSocket() async throws {
        let socket = HeldSocket()
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: socket, messageBoxes: ["payment_inbox"])
        let starting = Task { try await listener.start() }
        await socket.waitForConnect()
        await listener.stop()
        await socket.releaseConnect()
        do {
            _ = try await starting.value
            XCTFail("a start the listener was stopped during throws")
        } catch let error as MessageBoxLiveError {
            XCTAssertEqual(error, .closed)
        }
        let disconnected = await socket.disconnected
        XCTAssertTrue(disconnected)
        let sent = await socket.sent
        XCTAssertEqual(sent, 0, "nothing goes out after the stop")
    }

    func test_cancellingStartWhileConnectingClosesTheSocket() async throws {
        let socket = HeldSocket()
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: socket, messageBoxes: ["payment_inbox"])
        let starting = Task { try await listener.start() }
        await socket.waitForConnect()
        starting.cancel()
        for _ in 0..<100 {
            if await socket.disconnected { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        await socket.releaseConnect()
        do {
            _ = try await starting.value
            XCTFail("a cancelled start throws")
        } catch {}
        let disconnected = await socket.disconnected
        XCTAssertTrue(disconnected, "cancelling during connect closes the socket")
        let sent = await socket.sent
        XCTAssertEqual(sent, 0)
    }

    func test_aHandshakeTheServerStartsEndsTheConnection() async throws {
        let client = try key(1), server = FakeLiveServer(key: try key(9))
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: client), socket: server, messageBoxes: ["payment_inbox"])
        let stream = try await listener.start()
        // A second session, opened by the server's side, is not answered.
        let other = PeerAuthenticator(wallet: ProtoWallet(rootKey: try key(9)))
        let (_, actions) = try await other.beginAuthentication()
        guard case .send(let request) = try XCTUnwrap(actions.first) else { return XCTFail("a handshake is sent") }
        await server.pushRaw(try AuthMessageCodec.encode(request))
        var iterator = stream.makeAsyncIterator()
        let next = await iterator.next()
        XCTAssertNil(next)
        let disconnected = await server.disconnected
        XCTAssertTrue(disconnected)
    }

    func test_cancellingTheStreamClosesTheSocket() async throws {
        let server = FakeLiveServer(key: try key(9))
        let listener = MessageBoxLiveListener(
            wallet: ProtoWallet(rootKey: try key(1)), socket: server, messageBoxes: ["payment_inbox"])
        let stream = try await listener.start()
        let consumer = Task { for await _ in stream {} }
        consumer.cancel()
        _ = await consumer.value
        for _ in 0..<100 {
            if await server.disconnected { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let disconnected = await server.disconnected
        XCTAssertTrue(disconnected)
    }
}

/// A socket whose ``connect()`` waits until the test releases it.
private actor HeldSocket: MessageBoxLiveSocket {
    nonisolated let authMessages: AsyncStream<[UInt8]>
    private let input: AsyncStream<[UInt8]>.Continuation
    private var connecting: CheckedContinuation<Void, Never>?
    private var connectStarted: CheckedContinuation<Void, Never>?
    private var connectCalled = false
    private(set) var disconnected = false
    private(set) var sent = 0

    init() { (authMessages, input) = AsyncStream<[UInt8]>.makeStream() }

    func connect() async throws {
        connectCalled = true
        connectStarted?.resume()
        connectStarted = nil
        await withCheckedContinuation { connecting = $0 }
    }

    func waitForConnect() async {
        if connectCalled { return }
        await withCheckedContinuation { connectStarted = $0 }
    }

    func releaseConnect() {
        connecting?.resume()
        connecting = nil
    }

    func sendAuthMessage(_ json: [UInt8]) async throws { sent += 1 }

    func disconnect() async {
        disconnected = true
        input.finish()
    }
}
