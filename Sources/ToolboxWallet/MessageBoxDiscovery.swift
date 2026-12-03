import Foundation
import BSVCore
import BSVKeys
import BSVOverlay
import BSVNetwork
import BSVScript
import BSVTransaction
import ToolboxStorage
import ToolboxCore

/// Matches MessageBoxClient.queryAdvertisements: resolve ls_messagebox and keep the first
/// advertisement the recipient signed. There is no fallback host: a recipient with no signed
/// advertisement has no host here (``MessageBoxError/recipientHasNoHost``), and a lookup that
/// fails throws its error. A BRC-169 handle names its own messagebox in its resolution.
public struct MessageBoxDiscovery: Sendable {
    /// `DEFAULT_SLAP_TRACKERS` in @bsv/sdk `src/overlay-tools/LookupResolver.ts`.
    public static let mainnetSLAPTrackers = ["https://overlay-us-1.bsvb.tech",
        "https://overlay-eu-1.bsvb.tech", "https://overlay-ap-1.bsvb.tech", "https://users.bapp.dev"]
    /// `DEFAULT_TESTNET_SLAP_TRACKERS` in @bsv/sdk `src/overlay-tools/LookupResolver.ts`.
    public static let testnetSLAPTrackers = ["https://testnet-users.bapp.dev"]

    /// The trackers `new LookupResolver({ networkPreset })` starts from for this network.
    public static func slapTrackers(for network: BitcoinNetwork) -> [String] {
        switch network {
        case .mainnet: mainnetSLAPTrackers
        case .testnet: testnetSLAPTrackers
        }
    }

    private let resolver: any OverlayLookupResolving
    public let network: BitcoinNetwork

    public init(resolver: any OverlayLookupResolving, network: BitcoinNetwork = .mainnet) {
        self.resolver = resolver
        self.network = network
    }

    /// As MessageBoxClient's `networkPreset`: a testnet wallet must look up
    /// advertisements on testnet trackers, or it would pay testnet BEEF to a
    /// mainnet host. The default stays mainnet, as in the reference client.
    public init(network: BitcoinNetwork = .mainnet) throws {
        try self.init(network: network, facilitator: HTTPSOverlayLookupFacilitator(configuration:
            OverlayHTTPConfiguration(beefLimits: StorageLimits.beef)))
    }

    init(network: BitcoinNetwork, facilitator: any LookupFacilitator) throws {
        self.network = network
        resolver = try LookupResolver(facilitator: MessageBoxLookupFacilitator(base: facilitator),
            slapTrackers: Self.slapTrackers(for: network).map { try OverlayHost(rawValue: $0) },
            beefLimits: StorageLimits.beef)
    }

    public func host(for recipient: PublicKey) async throws -> URL {
        let query = try JSONEncoder().encode(["identityKey": Hex.encode(recipient.compressedBytes)])
        let question = try LookupQuestion(
            service: OverlayService(rawValue: MessageBoxAdvertiser.lookupService), query: Array(query))
        let resolution = try await (resolver as? LookupResolver)?.resolveDetailed(question)
        let answer: LookupAnswer?
        if let resolution { answer = resolution.answer }
        else { answer = try await resolver.resolve(question) }
        if case .freeform? = answer { throw MessageBoxAdvertisementError.unexpectedLookupAnswer }
        if case .outputList(let outputs)? = answer {
            for output in outputs {
                try Task.checkCancellation()
                if let advertisement = await MessageBoxAdvertiser.advertisement(output, identity: recipient) {
                    return advertisement.host
                }
            }
        }
        try Task.checkCancellation()
        if let resolution {
            let failures = (resolution.trackerFailures + resolution.hostFailures).map {
                "\($0.host.rawValue): \(ErrorDetail.describe($0.error))"
            } + resolution.rejectedOutputs.map {
                "\($0.host.rawValue) returned an unreadable output: \(ErrorDetail.describe($0.error))"
            }
            if !failures.isEmpty || resolution.skippedHostCount > 0 {
                throw MessageBoxDiscoveryError.incompleteLookup(
                    failures: failures, skippedHosts: resolution.skippedHostCount)
            }
        }
        guard answer != nil else { throw OverlayPolicyError.noSuccessfulResponses }
        throw MessageBoxError.recipientHasNoHost
    }
}

/// Reject a wrong response type before the resolver merges answers and drops freeform replies.
private struct MessageBoxLookupFacilitator: LookupFacilitator {
    let base: any LookupFacilitator

    func lookup(question: LookupQuestion, at host: OverlayHost) async throws -> LookupAnswer {
        let answer = try await base.lookup(question: question, at: host)
        guard case .outputList = answer else { throw MessageBoxAdvertisementError.unexpectedLookupAnswer }
        return answer
    }
}

public enum MessageBoxDiscoveryError: Error, LocalizedError, Sendable, Equatable {
    case incompleteLookup(failures: [String], skippedHosts: Int)

    public var errorDescription: String? {
        switch self {
        case .incompleteLookup(let failures, let skippedHosts):
            let skipped = skippedHosts > 0 ? ["\(skippedHosts) overlay hosts were skipped."] : []
            return "MessageBox discovery was incomplete. " + (failures + skipped).joined(separator: " ")
        }
    }
}
