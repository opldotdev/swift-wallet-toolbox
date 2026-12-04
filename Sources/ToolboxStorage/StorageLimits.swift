import BSVTransaction

/// The decode and encode bounds this library applies to transactions and BEEF.
///
/// `swift-sdk` offers no defaults on purpose: it has no unbounded path and no opinion about what an
/// application should accept. A wallet does have an opinion, and it belongs low in the stack so
/// every layer that touches storage shares one set of bounds rather than each inventing its own.
///
/// The byte bounds follow consensus, not taste: a transaction, or one script in it, may be as large
/// as a block may carry since Genesis, 1 GB. The TypeScript SDK and toolbox read any length, so a
/// wallet that loads there must load here: a 6 MB audio inscription past an earlier 1 MiB script
/// bound failed a whole migration. The bounds are checked, never allocated.
public enum StorageLimits {

    /// The largest transaction BSV consensus accepts since Genesis (`maxtxsize`), in bytes.
    public static let consensusMaximumTransactionByteCount = 1_000_000_000

    public static let transaction: TransactionLimits = {
        // Constants that satisfy every check the initialiser makes.
        try! TransactionLimits(
            maximumTransactionByteCount: consensusMaximumTransactionByteCount,
            maximumInputCount: 100_000,
            maximumOutputCount: 100_000,
            maximumScriptByteCount: UInt64(consensusMaximumTransactionByteCount)
        )
    }()

    public static let merklePath: MerklePathLimits = {
        try! MerklePathLimits(
            maximumByteCount: 1 << 20,
            maximumLeavesPerLevel: 100_000,
            maximumTotalLeaves: 1_000_000
        )
    }()

    public static let beef: BEEFLimits = {
        // A whole transaction of the largest size, with room for its ancestors. Twice the
        // transaction bound, not more: `Int` is 32 bits on arm64_32 watchOS, and 2 GB still fits.
        try! BEEFLimits(
            maximumByteCount: 2 * consensusMaximumTransactionByteCount,
            maximumMerklePathCount: 10_000,
            maximumTransactionCount: 10_000,
            transactionLimits: transaction,
            merklePathLimits: merklePath
        )
    }()
}
