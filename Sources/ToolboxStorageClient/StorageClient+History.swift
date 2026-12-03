import Foundation
import BSVCore
import BSVTransaction
import BSVWallet
import ToolboxCore
import ToolboxStorage

/// The read and housekeeping calls: history, abandoning an action, and giving up an output.
///
/// None of these move money, so none need the signer. They round out the storage surface a wallet
/// application actually calls between payments.
extension StorageClient {

    /// The wallet's transaction history.
    public func listActions(
        _ auth: AuthID, _ request: WalletListActionsRequest
    ) async throws -> WalletListActionsResult {
        let result = try await call(
            "listActions", rawParams: [Self.authJSON(auth), try Self.listActionsArguments(request)]
        )
        return try Self.decodeActions(result)
    }

    /// Checks legacy outbox ownership without broadcasting. Read raw listActions rows so an
    /// unsigned action can still be identified by its storage-issued BRC-153 reference label.
    package func ownsLegacyPeerPayAction(_ auth: AuthID, txid: String, reference: String) async throws -> Bool {
        let referenceLabel = "reference " + Hex.encode(try WalletBase64Data(base64: reference).bytes)
        let limit: UInt32 = 100
        var offset: UInt32 = 0
        while true {
            try Task.checkCancellation()
            let request = try WalletListActionsRequest(labels: ["peerpay"], includeLabels: true,
                pagination: WalletPagination(limit: limit, offset: offset))
            let result = try await call("listActions",
                rawParams: [Self.authJSON(auth), try Self.listActionsArguments(request)])
            guard let rows = result["actions"]?.arrayValue,
                  let count = result["totalActions"]?.intValue, let total = UInt32(exactly: count),
                  rows.count <= limit else {
                throw StorageClientError.unreadableResponse(method: "listActions")
            }
            if rows.contains(where: { row in
                guard row["isOutgoing"]?.boolValue == true else { return false }
                if row["txid"]?.stringValue == txid { return true }
                return row["txid"]?.stringValue == "" && row["status"]?.stringValue == "unsigned"
                    && row["labels"]?.arrayValue?.contains(.string(referenceLabel)) == true
            }) { return true }
            let next = UInt64(offset) + UInt64(rows.count)
            guard next < total else { return false }
            guard !rows.isEmpty else { throw StorageClientError.unreadableResponse(method: "listActions") }
            offset = UInt32(next)
        }
    }

    /// `ValidListActionsArgs`, member for member as `validateListActionsArgs` builds it.
    ///
    /// Storage reads these without validating them again: an omitted `limit` or `offset` reached
    /// storage as "no limit" rather than ten, and the include flags it tests must be booleans.
    /// Labels are trimmed and lowercased as the reference does.
    static func listActionsArguments(_ request: WalletListActionsRequest) throws -> OrderedJSON {
        .record([
            "labels": .strings(try ActionBatchWire.identifiers(request.labels, name: "label")),
            "labelQueryMode": .string((request.labelQueryMode ?? .any).rawValue),
            "includeLabels": .bool(request.includeLabels ?? false),
            "includeInputs": .bool(request.includeInputs ?? false),
            "includeInputSourceLockingScripts": .bool(request.includeInputSourceLockingScripts ?? false),
            "includeInputUnlockingScripts": .bool(request.includeInputUnlockingScripts ?? false),
            "includeOutputs": .bool(request.includeOutputs ?? false),
            "includeOutputLockingScripts": .bool(request.includeOutputLockingScripts ?? false),
            "limit": .int(request.pagination.effectiveLimit),
            "offset": .int(request.pagination.effectiveOffset),
            "seekPermission": .bool(request.seekPermission ?? true),
        ])
    }

    /// TypeScript `listActionsKnex` returns unsigned leftovers as `txid: tx.txid || ''`.
    /// One such row used to fail the whole page, so a confirmed send on the same page
    /// never reached history. Skip a row that cannot be a `WalletAction`; keep the rest.
    static func decodeActions(_ result: JSONValue) throws -> WalletListActionsResult {
        guard let total = result["totalActions"]?.intValue,
              let totalActions = UInt32(exactly: total),
              let rows = result["actions"]?.arrayValue else {
            throw StorageClientError.unreadableResponse(method: "listActions")
        }
        return try WalletListActionsResult(
            totalActions: totalActions,
            actions: rows.compactMap(decodeActionRow)
        )
    }

    private static func decodeActionRow(_ row: JSONValue) -> WalletAction? {
        // A row that cannot be read is left out of the history; the log says which and why.
        let txidText = row["txid"]?.stringValue ?? ""
        guard let transactionID = try? TransactionID(displayHex: txidText) else {
            Self.log("listActions left out a row whose txid is not a transaction ID: \(txidText)")
            return nil
        }
        guard let statusText = row["status"]?.stringValue,
              let status = decodeActionStatus(statusText) else {
            Self.log("listActions left out \(txidText): unknown status \(row["status"]?.stringValue ?? "none")")
            return nil
        }
        let satoshis = row["satoshis"]?.intValue ?? 0
        let isOutgoing = row["isOutgoing"]?.boolValue ?? false
        let description = row["description"]?.stringValue ?? ""
        let version = row["version"]?.intValue.flatMap(UInt32.init(exactly:)) ?? 0
        let lockTime = row["lockTime"]?.intValue.flatMap(UInt32.init(exactly:)) ?? 0
        let labels: [String]? = Self.logged(txidText, "labels") { try stringArray(row["labels"], method: "listActions") }
        let inputs: [WalletActionInput]? = Self.logged(txidText, "inputs") { try decodeActionInputs(row["inputs"]) }
        let outputs: [WalletActionOutput]? = Self.logged(txidText, "outputs") { try decodeActionOutputs(row["outputs"]) }
        return Self.logged(txidText, "the action") { try WalletAction(
            transactionID: transactionID,
            satoshis: Int64(satoshis),
            status: status,
            isOutgoing: isOutgoing,
            description: description,
            labels: labels,
            version: version,
            lockTime: lockTime,
            inputs: inputs,
            outputs: outputs
        ) }
    }

    /// `body`'s value, or nil with the reason logged: a part of a history row that cannot be read
    /// is left out rather than failing the whole listing.
    private static func logged<T>(_ txid: String, _ part: String, _ body: () throws -> T?) -> T? {
        do {
            return try body()
        } catch {
            Self.log("listActions left out \(part) of \(txid): \(ErrorDetail.describe(error))")
            return nil
        }
    }

    /// Kept separate so unknown wire values fail closed instead of being flattened into a
    /// different history state. The pinned ABI represents every current BRC-100 status.
    private static func decodeActionStatus(_ text: String) -> WalletActionStatus? {
        WalletActionStatus(rawValue: text)
    }

    private static func decodeActionInputs(_ value: JSONValue?) throws -> [WalletActionInput]? {
        guard let rows = try optionalRows(value) else { return nil }
        return try rows.map { row in
            guard let outpointText = row["sourceOutpoint"]?.stringValue,
                  let sourceSatoshis = unsigned(row["sourceSatoshis"]),
                  let description = row["inputDescription"]?.stringValue,
                  let sequence = row["sequenceNumber"]?.intValue.flatMap(UInt32.init(exactly:)) else {
                throw StorageClientError.unreadableResponse(method: "listActions")
            }
            do {
                return try WalletActionInput(
                    sourceOutpoint: try Outpoint(outpointText),
                    sourceSatoshis: sourceSatoshis,
                    sourceLockingScript: try optionalHex(
                        row["sourceLockingScript"]
                    ),
                    unlockingScript: try optionalHex(row["unlockingScript"]),
                    inputDescription: description,
                    sequenceNumber: sequence
                )
            } catch let error as StorageClientError {
                throw error
            } catch {
                Self.log("listActions: a row could not be read: \(ErrorDetail.describe(error))")
                throw StorageClientError.unreadableResponse(method: "listActions")
            }
        }
    }

    private static func decodeActionOutputs(_ value: JSONValue?) throws -> [WalletActionOutput]? {
        guard let rows = try optionalRows(value) else { return nil }
        return try rows.map { row in
            guard let satoshis = unsigned(row["satoshis"]),
                  let spendable = row["spendable"]?.boolValue,
                  let tags = try requiredStrings(row["tags"]),
                  let outputIndex = row["outputIndex"]?.intValue.flatMap(UInt32.init(exactly:)),
                  let description = row["outputDescription"]?.stringValue,
                  let basket = row["basket"]?.stringValue else {
                throw StorageClientError.unreadableResponse(method: "listActions")
            }
            do {
                return try WalletActionOutput(
                    satoshis: satoshis,
                    lockingScript: try optionalHex(row["lockingScript"]),
                    spendable: spendable,
                    customInstructions: try optionalText(row["customInstructions"]),
                    tags: tags,
                    outputIndex: outputIndex,
                    outputDescription: description,
                    basket: basket
                )
            } catch let error as StorageClientError {
                throw error
            } catch {
                Self.log("listActions: a row could not be read: \(ErrorDetail.describe(error))")
                throw StorageClientError.unreadableResponse(method: "listActions")
            }
        }
    }

    private static func optionalRows(_ value: JSONValue?) throws -> [JSONValue]? {
        guard let value, value != .null else { return nil }
        guard let rows = value.arrayValue else {
            throw StorageClientError.unreadableResponse(method: "listActions")
        }
        return rows
    }

    private static func requiredStrings(_ value: JSONValue?) throws -> [String]? {
        guard let value, let rows = value.arrayValue else { return nil }
        var strings: [String] = []
        strings.reserveCapacity(rows.count)
        for row in rows {
            guard let string = row.stringValue else { return nil }
            strings.append(string)
        }
        return strings
    }

    private static func unsigned(_ value: JSONValue?) -> UInt64? {
        guard let integer = value?.intValue, integer >= 0 else { return nil }
        return UInt64(integer)
    }

    private static func optionalText(_ value: JSONValue?) throws -> String? {
        guard let value, value != .null else { return nil }
        guard let text = value.stringValue else {
            throw StorageClientError.unreadableResponse(method: "listActions")
        }
        return text
    }

    private static func optionalHex(_ value: JSONValue?) throws -> [UInt8]? {
        guard let text = try optionalText(value) else { return nil }
        guard let bytes = hexBytes(text) else {
            throw StorageClientError.unreadableResponse(method: "listActions")
        }
        return bytes
    }

    /// Abandons an unsigned action, releasing the inputs it reserved. Without this a cancelled
    /// payment leaves its coins locked until the store times them out.
    public func abortAction(
        _ auth: AuthID, _ request: WalletAbortActionRequest
    ) async throws -> WalletAbortActionResult {
        let result = try await call(
            "abortAction",
            [.object(auth.jsonObject), .object(["reference": .string(request.reference.base64)])]
        )
        guard let aborted = result["aborted"]?.boolValue else {
            throw StorageClientError.unreadableResponse(method: "abortAction")
        }
        return WalletAbortActionResult(aborted: aborted)
    }

    /// Gives up tracking an output — it stays on chain, the wallet just stops counting it.
    public func relinquishOutput(
        _ auth: AuthID, _ request: WalletRelinquishOutputRequest
    ) async throws -> WalletRelinquishOutputResult {
        let result = try await call("relinquishOutput", [
            .object(auth.jsonObject),
            .object([
                "basket": .string(request.basket),
                "output": .string(request.output.description),
            ]),
        ])
        // The storage contract returns its update count, while BRC-100 returns a boolean. The live
        // TypeScript wallet considers any successful storage call relinquished; the count is not
        // part of the public result. Still require the actual storage shape so a null or truncated
        // response cannot silently become success.
        guard let updated = result.intValue, updated >= 0 else {
            throw StorageClientError.unreadableResponse(method: "relinquishOutput")
        }
        return WalletRelinquishOutputResult(relinquished: true)
    }
}
