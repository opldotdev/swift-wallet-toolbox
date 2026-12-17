import Foundation
import BSVCore
import BSVKeys
import BSVScript
import BSVTransaction
import BSVWallet
import ToolboxActions
import ToolboxAuth
import ToolboxBRC29
import ToolboxCore
import ToolboxPaymail
import ToolboxStorage
import ToolboxStorageClient
import XCTest
@testable import ToolboxWallet

final class RemoteWalletActionTests: XCTestCase {
    func testDeferredCreateDoesNotSignOrProcessAndSignIsOneUse() async throws {
        let fixture = try Fixture()
        let created = try await fixture.wallet.createAction(fixture.request(deferred: true))
        let signable = try XCTUnwrap(created.signableTransaction)
        let tx = try XCTUnwrap(signable.transaction.beef.transaction(
            for: signable.transaction.subjectTransactionID, limits: StorageLimits.transaction
        ))
        XCTAssertTrue(tx.inputs.allSatisfy { $0.unlockingScript.bytes.isEmpty })
        let before = await fixture.transport.methods
        XCTAssertEqual(before, ["createAction"])
        let request = try WalletSignActionRequest(reference: signable.reference, spends: [:])
        let result = try await fixture.wallet.signAction(request)
        XCTAssertNotNil(result.transactionID)
        let signed = try XCTUnwrap(result.transaction?.beef.transaction(
            for: try XCTUnwrap(result.transactionID), limits: StorageLimits.transaction
        ))
        XCTAssertFalse(signed.inputs[0].unlockingScript.bytes.isEmpty)
        do { _ = try await fixture.wallet.signAction(request); XCTFail("replayed sign") }
        catch { XCTAssertEqual(error as? WalletActionLifecycleError, .unknownReference) }
        let after = await fixture.transport.methods
        XCTAssertEqual(after, ["createAction", "processAction"])
    }

    func testNoSendAndDelayedOptionsReachStorage() async throws {
        let fixture = try Fixture()
        _ = try await fixture.wallet.createAction(fixture.request(noSend: true))
        let processed = await fixture.transport.processArguments()
        let args = try XCTUnwrap(processed)
        XCTAssertEqual(args["isNoSend"]?.boolValue, true)
        XCTAssertEqual(args["isDelayed"]?.boolValue, true)
        let bytes = try XCTUnwrap(args["rawTx"]?.arrayValue).map { UInt8($0.intValue!) }
        let transaction = try Transaction(bytes: bytes, limits: StorageLimits.transaction)
        XCTAssertEqual(args["txid"]?.stringValue, try transaction.transactionID(limits: StorageLimits.transaction).displayHex)
    }

    func testAbortInvalidatesPendingReference() async throws {
        let fixture = try Fixture()
        let created = try await fixture.wallet.createAction(fixture.request(deferred: true))
        let reference = try XCTUnwrap(created.signableTransaction?.reference)
        _ = try await fixture.wallet.abortAction(.init(reference: reference))
        do {
            _ = try await fixture.wallet.signAction(.init(reference: reference, spends: [:]))
            XCTFail("aborted action signed")
        } catch { XCTAssertEqual(error as? WalletActionLifecycleError, .unknownReference) }
    }

    func testConcurrentSigningProcessesOnlyOnce() async throws {
        let fixture = try Fixture()
        let created = try await fixture.wallet.createAction(fixture.request(deferred: true))
        let request = try WalletSignActionRequest(reference: XCTUnwrap(created.signableTransaction?.reference), spends: [:])
        let successes = await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<2 {
                group.addTask { (try? await fixture.wallet.signAction(request)) != nil }
            }
            var count = 0
            for await success in group { if success { count += 1 } }
            return count
        }
        XCTAssertEqual(successes, 1)
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods.filter { $0 == "processAction" }.count, 1)
    }

    func testCallerInputAndSequenceArePreserved() async throws {
        let fixture = try Fixture(foreign: true)
        let created = try await fixture.wallet.createAction(fixture.request(deferred: true))
        let reference = try XCTUnwrap(created.signableTransaction?.reference)
        let result = try await fixture.wallet.signAction(.init(
            reference: reference, spends: [0: try WalletSignActionSpend(unlockingScript: [], sequenceNumber: 42)]
        ))
        let tx = try XCTUnwrap(result.transaction?.beef.transaction(
            for: XCTUnwrap(result.transactionID), limits: StorageLimits.transaction
        ))
        XCTAssertEqual(tx.inputs[0].sequence, 42)
        XCTAssertTrue(tx.inputs[0].unlockingScript.bytes.isEmpty)
        XCTAssertFalse(tx.inputs[1].unlockingScript.bytes.isEmpty)
    }

    func testCannotReplaceWalletInputUnlockingScript() async throws {
        let fixture = try Fixture()
        let created = try await fixture.wallet.createAction(fixture.request(deferred: true))
        do {
            _ = try await fixture.wallet.signAction(.init(
                reference: XCTUnwrap(created.signableTransaction?.reference),
                spends: [0: try WalletSignActionSpend(unlockingScript: [0x51])]
            ))
            XCTFail("wallet input accepted as caller input")
        } catch { XCTAssertEqual(error as? WalletActionLifecycleError, .invalidSpend) }
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "abortAction"])
    }

    func testSubstitutedFundingAmountIsRejectedBeforeSigning() async throws {
        let fixture = try Fixture(wrongAmount: true)
        do { _ = try await fixture.wallet.createAction(fixture.request()); XCTFail("trusted false amount") }
        catch { XCTAssertFalse(error is UnreleasedActionError, "Released: the caller gets the failure itself") }
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "abortAction"])
    }

    /// Storage reserved the inputs, the wallet refused the funding, and the release did not get
    /// through. The caller gets the reference, so it can release the inputs later.
    func testAFailedCreateWhoseReleaseFailsKeepsTheReference() async throws {
        for abort in [ActionTransport.Abort.fails, .refuses] {
            let fixture = try Fixture(wrongAmount: true, abort: abort)
            do {
                _ = try await fixture.wallet.createAction(fixture.request(deferred: true))
                XCTFail("trusted false amount")
            } catch let error as UnreleasedActionError {
                XCTAssertEqual(error.reference.base64, "dGVzdA==", "\(abort)")
                XCTAssertFalse(error.underlying is UnreleasedActionError)
            }
            let methods = await fixture.transport.methods
            XCTAssertEqual(methods, ["createAction", "abortAction"], "\(abort)")
        }
    }

    /// The task is cancelled (a wallet lock) after storage reserved the inputs, and the release
    /// does not get through either. The reference survives, with the cancellation under it.
    func testACancelAfterFundingWhoseReleaseFailsKeepsTheReference() async throws {
        let fixture = try Fixture(abort: .fails, cancelsCallerOnCreate: true)
        do {
            _ = try await fixture.wallet.createAction(fixture.request(deferred: true))
            XCTFail("created after a cancel")
        } catch let error as UnreleasedActionError {
            XCTAssertEqual(error.reference.base64, "dGVzdA==")
            XCTAssertTrue(error.underlying is CancellationError, "\(error.underlying)")
        }
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "abortAction"])
    }

    func testACancelAfterFundingThatIsReleasedThrowsTheCancellation() async throws {
        let fixture = try Fixture(cancelsCallerOnCreate: true)
        do {
            _ = try await fixture.wallet.createAction(fixture.request(deferred: true))
            XCTFail("created after a cancel")
        } catch {
            XCTAssertTrue(error is CancellationError, "\(error)")
        }
    }

    /// Submitted for processing, then the answer was lost: it may have been broadcast. Storage
    /// declining to abort it is no sign the inputs are free, so the failure is thrown as it is.
    func testASubmittedActionWhoseAbortIsRefusedIsNotReportedAsUnreleased() async throws {
        let fixture = try Fixture(processFails: true, abort: .refuses)
        do {
            _ = try await fixture.wallet.createAction(fixture.request())
            XCTFail("processAction failed")
        } catch {
            XCTAssertFalse(error is UnreleasedActionError, "\(error)")
            XCTAssertEqual((error as? URLError)?.code, .networkConnectionLost)
        }
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "processAction", "abortAction"])
    }

    /// The fee guard runs after storage reserved the inputs. A release that does not get through
    /// keeps the reference, and the fee refusal stays readable under it.
    func testAFeeRefusalWhoseReleaseFailsKeepsTheReferenceAndTheFee() async throws {
        let fixture = try Fixture(abort: .fails, maximumFee: 5)
        do {
            _ = try await fixture.wallet.createAction(fixture.request(deferred: true))
            XCTFail("paid a fee over the maximum")
        } catch let error as UnreleasedActionError {
            XCTAssertEqual(error.reference.base64, "dGVzdA==")
            guard case ActionError.feeTooHigh(let paid, let maximum) = error.underlying else {
                return XCTFail("\(error.underlying)")
            }
            XCTAssertEqual(paid, 10)
            XCTAssertEqual(maximum, 5)
        }
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "abortAction"])
    }

    func testAFeeRefusalThatIsReleasedThrowsTheFeeRefusal() async throws {
        let fixture = try Fixture(maximumFee: 5)
        do {
            _ = try await fixture.wallet.createAction(fixture.request(deferred: true))
            XCTFail("paid a fee over the maximum")
        } catch ActionError.feeTooHigh(let paid, let maximum) {
            XCTAssertEqual(paid, 10)
            XCTAssertEqual(maximum, 5)
        }
    }

    /// A paymail host is told about the payment with its BEEF. When the funded graph cannot prove
    /// the payment, it is stopped before the broadcast and its inputs released, so no money moves
    /// that the host would never hear about.
    func testAPaymailPaymentWhoseBEEFCannotBeBuiltIsReleasedBeforeBroadcast() async throws {
        let fixture = try Fixture(omitsFunding: true, isPayment: true)
        let host = PaymailHost()
        do {
            _ = try await fixture.wallet.pay(
                to: "alice@example.com", satoshis: 42, description: "Paymail payment",
                paymail: Paymail(http: host)
            )
            XCTFail("paid without BEEF")
        } catch {
            guard case BEEFError.missingAncestor = error else {
                return XCTFail("expected missingAncestor, got \(error)")
            }
        }
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "abortAction"])
        let delivered = await host.delivered
        XCTAssertTrue(delivered.isEmpty)
    }

    func testAPaymailPaymentDeliversTheBEEFBuiltBeforeBroadcast() async throws {
        let fixture = try Fixture(isPayment: true)
        let host = PaymailHost()
        _ = try await fixture.wallet.pay(
            to: "alice@example.com", satoshis: 42, description: "Paymail payment",
            paymail: Paymail(http: host)
        )
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "processAction"])
        let delivered = await host.delivered
        XCTAssertEqual(delivered, [PaymailHost.beefURL])
    }

    // MARK: - Before broadcast

    /// The hook gets the txid and the paid output's index after signing and before storage sees
    /// the payment, so a caller knows from then on that the payment may be on chain.
    func testAnAddressPaymentRunsBeforeBroadcastWithTheTxidBeforeProcessAction() async throws {
        let fixture = try Fixture(isPayment: true)
        let transport = fixture.transport
        let log = HookLog()
        let sent = try await fixture.wallet.pay(
            to: try fixture.wallet.receiveAddress(), satoshis: 42, description: "Address payment",
            beforeBroadcast: { payment in await log.record(payment, methods: await transport.methods) }
        )
        let payments = await log.payments
        XCTAssertEqual(payments.map(\.transactionID), [sent.transactionID])
        XCTAssertEqual(payments.first?.outputIndex, 0)
        XCTAssertEqual(payments.first?.reference, sent.reference)
        let atHook = await log.methodsAtHook
        XCTAssertEqual(atHook, ["createAction"])
        let methods = await transport.methods
        XCTAssertEqual(methods, ["createAction", "processAction"])
    }

    /// A transport failure on `processAction` comes after the hook, so the caller already holds
    /// the txid of a payment that may have been broadcast. Nothing is aborted.
    func testAPaymentWhoseProcessActionFailsWasAnnouncedToTheHookFirst() async throws {
        let fixture = try Fixture(isPayment: true, processFails: true)
        let transport = fixture.transport
        let log = HookLog()
        do {
            _ = try await fixture.wallet.pay(
                to: try fixture.wallet.receiveAddress(), satoshis: 42, description: "Address payment",
                beforeBroadcast: { payment in await log.record(payment, methods: await transport.methods) }
            )
            XCTFail("a failed processAction returned a payment")
        } catch {}
        let payments = await log.payments
        XCTAssertEqual(payments.count, 1)
        let processed = await transport.processArguments()
        XCTAssertEqual(processed?["txid"]?.stringValue, payments.first?.transactionID.displayHex)
        let methods = await transport.methods
        XCTAssertEqual(methods, ["createAction", "processAction"])
    }

    /// A hook that throws stops the payment before anything is broadcast, and its inputs are
    /// released.
    func testAThrowingBeforeBroadcastHookAbortsAndBroadcastsNothing() async throws {
        let fixture = try Fixture(isPayment: true)
        let output = try WalletCreateActionOutput(
            lockingScript: [0x51], satoshis: 42, outputDescription: "Test recipient"
        )
        do {
            _ = try await fixture.wallet.pay(
                [output], description: "Plain payment",
                beforeBroadcast: { _ in throw HookRefusal() }
            )
            XCTFail("paid past a refusing hook")
        } catch {
            XCTAssertTrue(error is HookRefusal, "expected the hook's error, got \(error)")
        }
        let methods = await fixture.transport.methods
        XCTAssertEqual(methods, ["createAction", "abortAction"])
    }

    // MARK: - Failed sends

    func testAFailedSendOfAnAddressPaymentThrowsBroadcastFailedWithTheTxid() async throws {
        let fixture = try Fixture(isPayment: true, processStatus: "failed")
        let log = HookLog()
        do {
            _ = try await fixture.wallet.pay(
                to: try fixture.wallet.receiveAddress(), satoshis: 42, description: "Address payment",
                beforeBroadcast: { payment in await log.record(payment, methods: []) }
            )
            XCTFail("a failed send returned a payment")
        } catch {
            let announced = await log.payments.first?.transactionID.displayHex
            let txid = try XCTUnwrap(announced)
            XCTAssertEqual(error as? WalletError, .broadcastFailed(txid: txid))
        }
    }

    func testAFailedSendOfAPaymailPaymentThrowsBroadcastFailedAndDeliversNothing() async throws {
        let fixture = try Fixture(isPayment: true, processStatus: "failed")
        let host = PaymailHost()
        do {
            _ = try await fixture.wallet.pay(
                to: "alice@example.com", satoshis: 42, description: "Paymail payment",
                paymail: Paymail(http: host)
            )
            XCTFail("a failed send returned a payment")
        } catch {
            let processed = await fixture.transport.processArguments()
            let txid = try XCTUnwrap(processed?["txid"]?.stringValue)
            XCTAssertEqual(error as? WalletError, .broadcastFailed(txid: txid))
        }
        let delivered = await host.delivered
        XCTAssertTrue(delivered.isEmpty)
    }

    func testAFailedSendOfACounterpartyPaymentThrowsBroadcastFailedWithTheTxid() async throws {
        let fixture = try Fixture(isPayment: true, processStatus: "failed")
        let recipient = try PrivateKey([UInt8](repeating: 2, count: 32)).publicKey
        do {
            _ = try await fixture.wallet.payToCounterparty(
                recipient: recipient, satoshis: 42,
                derivationPrefix: "cHJlZml4", derivationSuffix: "c3VmZml4",
                description: "Counterparty payment"
            )
            XCTFail("a failed send returned a payment")
        } catch {
            let processed = await fixture.transport.processArguments()
            let txid = try XCTUnwrap(processed?["txid"]?.stringValue)
            XCTAssertEqual(error as? WalletError, .broadcastFailed(txid: txid))
        }
    }

    func testASendingResultIsNotAFailedSend() async throws {
        let fixture = try Fixture(isPayment: true, processStatus: "sending")
        let sent = try await fixture.wallet.pay(
            to: try fixture.wallet.receiveAddress(), satoshis: 42, description: "Address payment"
        )
        XCTAssertEqual(sent.results.map(\.status), [.sending])
    }

    private struct Fixture {
        let wallet: RemoteWallet
        let transport: ActionTransport
        let foreign: Transaction?

        init(
            foreign: Bool = false, wrongAmount: Bool = false, omitsFunding: Bool = false,
            isPayment: Bool = false, processStatus: String? = nil, processFails: Bool = false,
            abort: ActionTransport.Abort = .releases, maximumFee: Int64 = 100_000,
            cancelsCallerOnCreate: Bool = false
        ) throws {
            let key = try PrivateKey([UInt8](repeating: 1, count: 32))
            let spending = try BRC29.receivingPrivateKey(recipient: key, sender: key.publicKey, prefix: "Pr==", suffix: "Su==")
            let funding = Transaction(outputs: [TransactionOutput(
                satoshis: 100, lockingScript: try BRC29.lockingScript(for: spending.publicKey)
            )])
            self.foreign = foreign ? Transaction(outputs: [TransactionOutput(
                satoshis: 100, lockingScript: try Script(bytes: [0x51], maximumByteCount: 100)
            )]) : nil
            transport = ActionTransport(
                funding: funding, foreign: self.foreign, wrongAmount: wrongAmount, omitsFunding: omitsFunding,
                isPayment: isPayment, processStatus: processStatus, processFails: processFails, abort: abort,
                cancelsCallerOnCreate: cancelsCallerOnCreate
            )
            wallet = RemoteWallet(
                storage: StorageClient(endpoint: URL(string: "https://storage.example")!, transport: transport),
                identityKey: key,
                auth: AuthID(identityKey: key.publicKey.compressedBytes.map { String(format: "%02x", $0) }.joined()),
                maximumFee: maximumFee
            )
        }

        func request(deferred: Bool = false, noSend: Bool = false) throws -> WalletCreateActionRequest {
            let inputs: [WalletCreateActionInput]?
            let graph: BEEF?
            if let foreign {
                inputs = [try WalletCreateActionInput(
                    outpoint: Outpoint(transactionID: foreign.transactionID(limits: StorageLimits.transaction), outputIndex: 0),
                    inputDescription: "Caller input", unlockingScriptLength: 1, sequenceNumber: 7
                )]
                graph = try BEEF(merklePaths: [], transactions: [.raw(foreign)], limits: StorageLimits.beef)
            } else { inputs = nil; graph = nil }
            return try WalletCreateActionRequest(
                description: "Test spending", inputBEEF: graph, inputs: inputs,
                outputs: [WalletCreateActionOutput(
                    lockingScript: [0x51], satoshis: foreign == nil ? 90 : 190, outputDescription: "Test recipient"
                )],
                options: WalletCreateActionOptions(signAndProcess: !deferred, noSend: noSend)
            )
        }
    }
}

private actor ActionTransport: AuthenticatedTransport {
    let funding: Transaction
    let foreign: Transaction?
    let wrongAmount: Bool
    /// Leaves the funding transaction out of the returned `inputBeef`, as storage that lost it would.
    let omitsFunding: Bool
    /// `RemoteWallet.pay` funds through storage directly rather than the BRC-100 `createAction`.
    let isPayment: Bool
    /// The status `processAction` reports for the new transaction; none reported when nil.
    let processStatus: String?
    /// `processAction` fails in transport, after the request has left.
    let processFails: Bool
    /// How `abortAction` answers.
    let abort: Abort
    /// `createAction` reserves the inputs, then cancels the task that called it, as a wallet lock
    /// does mid-funding.
    let cancelsCallerOnCreate: Bool
    var methods: [String] = []

    enum Abort: Sendable {
        case releases
        /// Storage answers `aborted: false`.
        case refuses
        /// The connection drops after the request left.
        case fails
    }
    private var processed: JSONValue?

    init(
        funding: Transaction, foreign: Transaction?, wrongAmount: Bool, omitsFunding: Bool = false,
        isPayment: Bool = false, processStatus: String? = nil, processFails: Bool = false, abort: Abort = .releases,
        cancelsCallerOnCreate: Bool = false
    ) {
        self.cancelsCallerOnCreate = cancelsCallerOnCreate
        self.funding = funding; self.foreign = foreign; self.wrongAmount = wrongAmount
        self.omitsFunding = omitsFunding; self.isPayment = isPayment
        self.processStatus = processStatus; self.processFails = processFails; self.abort = abort
    }
    func processArguments() -> JSONValue? { processed }

    func send(method: String, path: String, query: String?, headers: [String: String], body: [UInt8]?) async throws -> AuthenticatedResponse {
        if let reply = ActiveStorageFixture.reply(to: body) { return reply }
        let rpc = try JSONDecoder().decode(JSONValue.self, from: Data(body ?? []))
        let name = rpc["method"]?.stringValue ?? ""
        methods.append(name)
        let args = try XCTUnwrap(rpc["params"]?.arrayValue?[1])
        let result: JSONValue
        switch name {
        case "createAction":
            if cancelsCallerOnCreate { withUnsafeCurrentTask { $0?.cancel() } }
            if !isPayment { XCTAssertEqual(args["includeAllSourceTransactions"]?.boolValue, true) }
            let transactions = (foreign.map { [$0] } ?? []) + [funding]
            let inputs = try transactions.enumerated().map { index, tx -> JSONValue in
                var row: [String: JSONValue] = [
                    "vin": .number(Double(index)),
                    "sourceTxid": .string(try tx.transactionID(limits: StorageLimits.transaction).displayHex),
                    "sourceVout": .number(0),
                    "sourceSatoshis": .number(wrongAmount ? 101 : 100),
                    "sourceLockingScript": .string(tx.outputs[0].lockingScript.bytes.map { String(format: "%02x", $0) }.joined()),
                    "unlockingScriptLength": .number(107)
                ]
                if index == transactions.count - 1 {
                    row["derivationPrefix"] = .string("Pr=="); row["derivationSuffix"] = .string("Su==")
                }
                return .object(row)
            }
            let outputs = (args["outputs"]?.arrayValue ?? []).enumerated().map { index, row -> JSONValue in
                var value = row.objectValue ?? [:]
                value["vout"] = .number(Double(index)); value["providedBy"] = .string("you")
                return .object(value)
            }
            let graphTransactions = omitsFunding ? Array(transactions.dropLast()) : transactions
            let graph = try BEEF(merklePaths: [], transactions: graphTransactions.map { .raw($0) }, limits: StorageLimits.beef)
            result = .object([
                "reference": .string("dGVzdA=="), "version": .number(1), "lockTime": .number(0),
                "inputs": .array(inputs.reversed()), "outputs": .array(outputs),
                "inputBeef": .array(try graph.serialized(limits: StorageLimits.beef).map { .number(Double($0)) })
            ])
        case "processAction":
            processed = args
            if processFails { throw URLError(.networkConnectionLost) }
            if let processStatus, let txid = args["txid"]?.stringValue {
                result = .object(["sendWithResults": .array([.object([
                    "txid": .string(txid), "status": .string(processStatus)
                ])])])
            } else {
                result = .object(["sendWithResults": .array([])])
            }
        case "abortAction":
            switch abort {
            case .releases: result = .object(["aborted": .bool(true)])
            case .refuses: result = .object(["aborted": .bool(false)])
            case .fails: throw URLError(.networkConnectionLost)
            }
        default: throw WalletActionLifecycleError.invalidFunding
        }
        return AuthenticatedResponse(statusCode: 200, headers: [:], body: Array(try JSONEncoder().encode(JSONValue.object([
            "jsonrpc": .string("2.0"), "id": rpc["id"]!, "result": result
        ]))))
    }
}

/// What a `beforeBroadcast` hook was handed, and which storage calls had been made by then.
private actor HookLog {
    private(set) var payments: [SignedPayment] = []
    private(set) var methodsAtHook: [String] = []

    func record(_ payment: SignedPayment, methods: [String]) {
        payments.append(payment)
        methodsAtHook = methods
    }
}

private struct HookRefusal: Error {}

/// A paymail host for `alice@example.com` with destination and receive-BEEF capabilities. It
/// records the delivery URLs it was posted to.
private actor PaymailHost: PaymailHTTP {
    static let dnsURL = "https://dns.google.com/resolve?name=_bsvalias._tcp.example.com&type=SRV&cd=0"
    static let capabilitiesURL = "https://example.com:443/.well-known/bsvalias"
    static let destinationURL = "https://pay.example.com/alice/example.com/destination"
    static let beefURL = "https://pay.example.com/alice/example.com/beef"

    private(set) var delivered: [String] = []

    func get(_ url: URL) async throws -> (status: Int, body: [UInt8]) {
        switch url.absoluteString {
        case Self.dnsURL:
            return (200, Array(#"{"Status":3}"#.utf8))
        case Self.capabilitiesURL:
            return (200, Array("""
                {"capabilities":{\
                "2a40af698840":"https://pay.example.com/{alias}/{domain.tld}/destination",\
                "5c55a7fdb7bb":"https://pay.example.com/{alias}/{domain.tld}/beef"}}
                """.utf8))
        default:
            throw URLError(.badURL)
        }
    }

    func post(_ url: URL, json: [UInt8]) async throws -> (status: Int, body: [UInt8]) {
        switch url.absoluteString {
        case Self.destinationURL:
            return (200, Array(#"{"reference":"payment-reference","outputs":[{"script":"51","satoshis":42}]}"#.utf8))
        case Self.beefURL:
            delivered.append(url.absoluteString)
            return (200, Array("{}".utf8))
        default:
            throw URLError(.badURL)
        }
    }
}
