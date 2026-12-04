import BSVScript
import BSVTransaction
import XCTest
@testable import ToolboxStorage

/// The wallet reads every transaction BSV consensus allows, as the TypeScript SDK does.
final class StorageLimitsTests: XCTestCase {
    func test_theBoundsAreConsensusSized() {
        XCTAssertEqual(StorageLimits.consensusMaximumTransactionByteCount, 1_000_000_000)
        XCTAssertEqual(StorageLimits.transaction.maximumTransactionByteCount, 1_000_000_000)
        XCTAssertEqual(StorageLimits.transaction.maximumScriptByteCount, 1_000_000_000)
        XCTAssertGreaterThanOrEqual(
            StorageLimits.beef.maximumByteCount, StorageLimits.transaction.maximumTransactionByteCount
        )
    }

    /// A 1-sat audio inscription with a 6,150,806-byte script, the size of the one that failed a
    /// migration under the old 1 MiB script bound, reads back and keeps its id.
    func test_aSixMegabyteInscriptionRoundTrips() throws {
        let script = try Script(bytes: [UInt8](repeating: 0x51, count: 6_150_806), maximumByteCount: 7_000_000)
        let tx = Transaction(version: 1, inputs: [], outputs: [
            TransactionOutput(satoshis: 1, lockingScript: script),
        ], lockTime: 0)
        let bytes = try tx.serialized(limits: StorageLimits.transaction)
        XCTAssertGreaterThan(bytes.count, 6_000_000)
        let read = try Transaction(bytes: bytes, limits: StorageLimits.transaction)
        XCTAssertEqual(read.outputs.first?.lockingScript.bytes.count, 6_150_806)
        XCTAssertEqual(
            try read.transactionID(limits: StorageLimits.transaction),
            try tx.transactionID(limits: StorageLimits.transaction)
        )
    }
}
