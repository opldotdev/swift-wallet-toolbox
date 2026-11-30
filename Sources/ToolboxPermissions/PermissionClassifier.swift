import BSVWallet
import ToolboxCore

public struct WalletPermissionPolicy: Hashable, Codable, Sendable {
    public let adminOriginator: CanonicalOriginator

    public init(adminOriginator: String) throws {
        self.adminOriginator = try CanonicalOriginator(adminOriginator)
    }
}

/// Keeps unsupported dispatch discriminators fail-closed alongside decoded BRC-100 requests.
public enum PermissionPolicyInput: Sendable {
    case wallet(WalletRequest)
    case unsupported(method: String)
}

/// Pure BRC-116 request classification. It performs no I/O and grants no permission.
public struct WalletPermissionClassifier: Sendable {
    public let policy: WalletPermissionPolicy

    public init(policy: WalletPermissionPolicy) {
        self.policy = policy
    }

    public func classify(
        _ input: PermissionPolicyInput,
        originator rawOriginator: String
    ) -> PermissionClassification {
        switch input {
        case .unsupported(let method):
            return denied(.unsupportedMethod(method))
        case .wallet(let request):
            return classify(request, originator: rawOriginator)
        }
    }

    public func classify(
        _ request: WalletRequest,
        originator rawOriginator: String
    ) -> PermissionClassification {
        if Self.isBootstrap(request.call) {
            return PermissionClassification(decision: .bootstrapNoPrompt)
        }

        guard let originator = try? CanonicalOriginator(rawOriginator) else {
            return denied(.missingOriginator)
        }
        if originator == policy.adminOriginator {
            return PermissionClassification(decision: .adminPassThrough)
        }

        switch request {
        case .action(let action):
            return classify(action, originator: originator)
        case .certificate(let certificate):
            return classify(certificate, originator: originator)
        case .keyQuery(let query):
            return classify(query, originator: originator)
        }
    }

    private func classify(
        _ request: WalletWireActionRequest,
        originator: CanonicalOriginator
    ) -> PermissionClassification {
        switch request {
        case .createAction(let request):
            return classifyCreateAction(request, originator: originator)
        case .signAction, .abortAction:
            return authenticated()
        case .listActions(let request):
            switch Self.ordinaryListActionLabels(request.labels.map(WalletIdentifierName.normalized)) {
            case .failure(let rejection): return denied(rejection)
            case .success(let labels):
                return requirementsForLabels(
                    labels,
                    usage: .actionLabelListing,
                    originator: originator,
                    seekPermission: request.seekPermission ?? true
                )
            }
        case .internalizeAction(let request):
            var requirements = [PermissionRequirement]()
            let missing = Self.missingBehavior(request.seekPermission ?? true)
            for output in request.outputs {
                guard case .basketInsertion(let insertion) = output.remittance else { continue }
                switch basketRequirement(
                    insertion.basket,
                    usage: .basketInsertion,
                    originator: originator,
                    missing: missing
                ) {
                case .success(let requirement): requirements.append(requirement)
                case .failure(let rejection): return denied(rejection)
                }
            }
            switch appendLabelRequirements(
                request.labels,
                usage: .actionLabelApplication,
                originator: originator,
                missing: missing,
                to: &requirements
            ) {
            case .success: break
            case .failure(let rejection): return denied(rejection)
            }
            return authorize(requirements, display: .init(reason: request.description))
        case .listOutputs(let request):
            return oneBasket(
                request.basket,
                usage: .basketListing,
                originator: originator,
                seekPermission: request.seekPermission ?? true
            )
        case .relinquishOutput(let request):
            return oneBasket(
                request.basket,
                usage: .basketRemoval,
                originator: originator,
                seekPermission: true
            )
        }
    }

    private func classifyCreateAction(
        _ request: WalletCreateActionRequest,
        originator: CanonicalOriginator
    ) -> PermissionClassification {
        var requirements = [PermissionRequirement]()
        for output in request.outputs ?? [] {
            guard let basket = output.basket else { continue }
            switch basketRequirement(
                basket,
                usage: .basketInsertion,
                originator: originator,
                missing: .promptUser
            ) {
            case .success(let requirement): requirements.append(requirement)
            case .failure(let rejection): return denied(rejection)
            }
        }
        switch appendLabelRequirements(
            request.labels ?? [],
            usage: .actionLabelApplication,
            originator: originator,
            missing: .promptUser,
            to: &requirements
        ) {
        case .success: break
        case .failure(let rejection): return denied(rejection)
        }

        let spending = SpendingAuthorizationSeed(
            scope: .init(originator: originator),
            inputOutpoints: (request.inputs ?? []).map { $0.outpoint.description },
            outputs: (request.outputs ?? []).map { .init(satoshis: $0.satoshis) }
        )
        let displayItems = (request.inputs ?? []).map {
            PermissionDisplayMetadata.LineItem(
                kind: .input,
                description: $0.inputDescription,
                satoshis: nil
            )
        } + (request.outputs ?? []).map {
            PermissionDisplayMetadata.LineItem(
                kind: .output,
                description: $0.outputDescription,
                satoshis: $0.satoshis
            )
        }
        return PermissionClassification(
            decision: .authorizationRequired(.init(requirements: requirements, spending: spending)),
            display: .init(reason: request.description, spendingLineItems: displayItems)
        )
    }

    private func classify(
        _ request: WalletWireCertificateRequest,
        originator: CanonicalOriginator
    ) -> PermissionClassification {
        switch request {
        case .revealCounterpartyKeyLinkage(let request):
            let disclosedCounterparty = CanonicalCounterparty(publicKey: request.counterparty).rawValue
            return syntheticProtocol(
                level: 2,
                name: "counterparty key linkage revelation \(disclosedCounterparty)",
                counterparty: CanonicalCounterparty(publicKey: request.verifier),
                privileged: request.privilege.privileged ?? false,
                usage: .linkageRevelation,
                originator: originator,
                reason: request.privilege.privilegedReason
            )
        case .revealSpecificKeyLinkage(let request):
            let suffix = request.protocolID.securityLevel == .everyAppAndCounterparty
                ? request.keyID.value
                : "all"
            return syntheticProtocol(
                level: 2,
                name: "specific key linkage revelation \(request.protocolID.name) \(suffix)",
                counterparty: CanonicalCounterparty(publicKey: request.verifier),
                privileged: request.privilege.privileged ?? false,
                usage: .linkageRevelation,
                originator: originator,
                reason: request.privilege.privilegedReason
            )
        case .acquireCertificate(let request):
            return syntheticProtocol(
                level: 1,
                name: "certificate acquisition \(request.type.base64)",
                counterparty: .selfCounterparty,
                privileged: request.privilege.privileged ?? false,
                usage: .certificateAcquisition,
                originator: originator,
                reason: request.privilege.privilegedReason
            )
        case .listCertificates(let request):
            return syntheticProtocol(
                level: 1,
                name: "certificate list",
                counterparty: .selfCounterparty,
                privileged: request.privilege.privileged ?? false,
                usage: .certificateListing,
                originator: originator,
                reason: request.privilege.privilegedReason
            )
        case .proveCertificate(let request):
            let scope = CertificatePermissionScope(
                originator: originator,
                privileged: request.privilege.privileged ?? false,
                certificateType: request.certificate.type.base64,
                verifier: .init(publicKey: request.verifier),
                fields: request.fieldsToReveal.map(\.value)
            )
            return authorize(
                [.init(scope: .certificateAccess(scope), usage: .certificateDisclosure, whenMissing: .promptUser)],
                display: .init(reason: request.privilege.privilegedReason)
            )
        case .relinquishCertificate(let request):
            return syntheticProtocol(
                level: 1,
                name: "certificate relinquishment \(request.type.base64)",
                counterparty: .selfCounterparty,
                privileged: false,
                usage: .certificateRelinquishment,
                originator: originator,
                reason: nil
            )
        case .discoverByIdentityKey(let request):
            return identityResolution(
                originator: originator,
                seekPermission: request.seekPermission ?? false
            )
        case .discoverByAttributes(let request):
            return identityResolution(
                originator: originator,
                seekPermission: request.seekPermission ?? false
            )
        }
    }

    private func classify(
        _ request: WalletWireKeyQueryRequest,
        originator: CanonicalOriginator
    ) -> PermissionClassification {
        switch request {
        case .getPublicKey(let request):
            let seek = request.access.seekPermission ?? true
            switch request.selection {
            case .identity:
                return syntheticProtocol(
                    level: 1,
                    name: "identity key retrieval",
                    counterparty: .selfCounterparty,
                    privileged: request.access.privileged,
                    usage: .identityKey,
                    originator: originator,
                    reason: request.access.privilegedReason,
                    seekPermission: seek
                )
            case .derived(let protocolID, _, let counterparty, _):
                return protocolUse(
                    protocolID,
                    counterparty: counterparty,
                    privileged: request.access.privileged,
                    usage: .publicKey,
                    originator: originator,
                    reason: request.access.privilegedReason,
                    seekPermission: seek
                )
            }
        case .encrypt(let request):
            return protocolUse(request.protocolID, counterparty: request.counterparty, privileged: request.access.privileged, usage: .encrypt, originator: originator, reason: request.access.privilegedReason, seekPermission: request.access.seekPermission ?? true)
        case .decrypt(let request):
            return protocolUse(request.protocolID, counterparty: request.counterparty, privileged: request.access.privileged, usage: .decrypt, originator: originator, reason: request.access.privilegedReason, seekPermission: request.access.seekPermission ?? true)
        case .createHMAC(let request):
            return protocolUse(request.protocolID, counterparty: request.counterparty, privileged: request.access.privileged, usage: .hmac, originator: originator, reason: request.access.privilegedReason, seekPermission: request.access.seekPermission ?? true)
        case .verifyHMAC(let request):
            return protocolUse(request.protocolID, counterparty: request.counterparty, privileged: request.access.privileged, usage: .hmac, originator: originator, reason: request.access.privilegedReason, seekPermission: request.access.seekPermission ?? true)
        case .createSignature(let request):
            return protocolUse(request.protocolID, counterparty: request.counterparty, privileged: request.access.privileged, usage: .signing, originator: originator, reason: request.access.privilegedReason, seekPermission: request.access.seekPermission ?? true)
        case .verifySignature(let request):
            return protocolUse(request.protocolID, counterparty: request.counterparty, privileged: request.access.privileged, usage: .signing, originator: originator, reason: request.access.privilegedReason, seekPermission: request.access.seekPermission ?? true)
        case .isAuthenticated, .waitForAuthentication, .getVersion:
            return PermissionClassification(decision: .bootstrapNoPrompt)
        case .getHeight, .getHeaderForHeight, .getNetwork:
            return authenticated()
        }
    }

    private func protocolUse(
        _ protocolID: WalletProtocolID,
        counterparty: WalletCounterparty,
        privileged: Bool,
        usage: PermissionUsage,
        originator: CanonicalOriginator,
        reason: String?,
        seekPermission: Bool
    ) -> PermissionClassification {
        syntheticProtocol(
            level: protocolID.securityLevel.rawValue,
            name: protocolID.name,
            counterparty: .init(counterparty),
            privileged: privileged,
            usage: usage,
            originator: originator,
            reason: reason,
            seekPermission: seekPermission
        )
    }

    private func syntheticProtocol(
        level: UInt8,
        name: String,
        counterparty: CanonicalCounterparty,
        privileged: Bool,
        usage: PermissionUsage,
        originator: CanonicalOriginator,
        reason: String?,
        seekPermission: Bool = true
    ) -> PermissionClassification {
        switch protocolRequirement(
            level: level,
            name: name,
            counterparty: counterparty,
            privileged: privileged,
            usage: usage,
            originator: originator,
            missing: Self.missingBehavior(seekPermission)
        ) {
        case .failure(let rejection): return denied(rejection)
        case .success(nil): return authenticated()
        case .success(let requirement?):
            return authorize([requirement], display: .init(reason: reason))
        }
    }

    private func protocolRequirement(
        level: UInt8,
        name: String,
        counterparty: CanonicalCounterparty,
        privileged: Bool,
        usage: PermissionUsage,
        originator: CanonicalOriginator,
        missing: MissingPermissionBehavior
    ) -> Result<PermissionRequirement?, PermissionPolicyRejection> {
        if Self.starts(name, with: "admin") { return .failure(.reservedProtocol(name)) }
        if Self.starts(name, with: "p ") {
            return .failure(.unsupportedPermissionScheme(kind: "protocol", scheme: Self.scheme(in: name)))
        }
        if level == 0 { return .success(nil) }
        guard let protectedLevel = ProtocolPermissionLevel(rawValue: level),
              let scope = try? ProtocolPermissionScope(
                originator: originator,
                privileged: privileged,
                securityLevel: protectedLevel,
                protocolName: name,
                counterparty: counterparty
              ) else {
            return .failure(.unsupportedSecurityLevel(level))
        }
        return .success(.init(scope: .protocolAccess(scope), usage: usage, whenMissing: missing))
    }

    private func identityResolution(
        originator: CanonicalOriginator,
        seekPermission: Bool
    ) -> PermissionClassification {
        syntheticProtocol(
            level: 1,
            name: "identity resolution",
            counterparty: .selfCounterparty,
            privileged: false,
            usage: .identityResolution,
            originator: originator,
            reason: nil,
            seekPermission: seekPermission
        )
    }

    private func oneBasket(
        _ basket: String,
        usage: PermissionUsage,
        originator: CanonicalOriginator,
        seekPermission: Bool
    ) -> PermissionClassification {
        switch basketRequirement(
            basket,
            usage: usage,
            originator: originator,
            missing: Self.missingBehavior(seekPermission)
        ) {
        case .success(let requirement): return authorize([requirement])
        case .failure(let rejection): return denied(rejection)
        }
    }

    private func basketRequirement(
        _ basket: String,
        usage: PermissionUsage,
        originator: CanonicalOriginator,
        missing: MissingPermissionBehavior
    ) -> Result<PermissionRequirement, PermissionPolicyRejection> {
        // Checked and granted on the name storage will use, so `"Default"` or `" p x"` is the
        // reserved or `p` basket it reaches, not an ordinary one.
        var basket = WalletIdentifierName.normalized(basket)
        // A `balance <basket>` listing is answered from `<basket>` (the wallet normalizes the
        // remainder again before it asks storage), so it is checked on that basket, and granted
        // under one spelling of it.
        if usage == .basketListing, Self.starts(basket, with: Self.balanceBasketPrefix) {
            let target = WalletIdentifierName.normalized(
                String(decoding: basket.utf8.dropFirst(Self.balanceBasketPrefix.utf8.count), as: UTF8.self)
            )
            if let rejection = Self.reservedBasketRejection(target) { return .failure(rejection) }
            basket = Self.balanceBasketPrefix + target
        } else if let rejection = Self.reservedBasketRejection(basket) {
            return .failure(rejection)
        }
        return .success(.init(
            scope: .basketAccess(.init(originator: originator, basket: basket)),
            usage: usage,
            whenMissing: missing
        ))
    }

    private static func reservedBasketRejection(_ basket: String) -> PermissionPolicyRejection? {
        if basket == "default" || starts(basket, with: "admin") || listOutputsSpecOpBaskets.contains(basket) {
            return .reservedBasket(basket)
        }
        if starts(basket, with: "p ") {
            return .unsupportedPermissionScheme(kind: "basket", scheme: scheme(in: basket))
        }
        return nil
    }

    /// `ListOutputsSpecOp.balanceBasketPrefix` in `ToolboxStorage`.
    static let balanceBasketPrefix = "balance "

    /// A prefix test on UTF-8 bytes, as TS `startsWith` tests code units. `hasPrefix` compares
    /// whole characters, so `"p \u{301}color x"` would not start with `"p "` there.
    private static func starts(_ value: String, with prefix: String) -> Bool {
        value.utf8.starts(with: prefix.utf8)
    }

    private func requirementsForLabels(
        _ labels: [String],
        usage: PermissionUsage,
        originator: CanonicalOriginator,
        seekPermission: Bool
    ) -> PermissionClassification {
        var requirements = [PermissionRequirement]()
        switch appendLabelRequirements(
            labels,
            usage: usage,
            originator: originator,
            missing: Self.missingBehavior(seekPermission),
            to: &requirements
        ) {
        case .success: return authorize(requirements)
        case .failure(let rejection): return denied(rejection)
        }
    }

    private func appendLabelRequirements(
        _ labels: [String],
        usage: PermissionUsage,
        originator: CanonicalOriginator,
        missing: MissingPermissionBehavior,
        to requirements: inout [PermissionRequirement]
    ) -> Result<Void, PermissionPolicyRejection> {
        for label in labels.map(WalletIdentifierName.normalized) {
            if Self.starts(label, with: "admin") || Self.listActionsSpecOpLabels.contains(label) {
                return .failure(.reservedLabel(label))
            }
            if Self.starts(label, with: "p ") {
                return .failure(.unsupportedPermissionScheme(kind: "label", scheme: Self.scheme(in: label)))
            }
            switch protocolRequirement(
                level: 1,
                name: "action label \(label)",
                counterparty: .selfCounterparty,
                privileged: false,
                usage: usage,
                originator: originator,
                missing: missing
            ) {
            case .success(let requirement?): requirements.append(requirement)
            case .success(nil): break
            case .failure(let rejection): return .failure(rejection)
            }
        }
        return .success(())
    }

    private static func ordinaryListActionLabels(
        _ labels: [String]
    ) -> Result<[String], PermissionPolicyRejection> {
        var ordinary = [String]()
        var from: UInt64?
        var to: UInt64?
        for label in labels {
            if starts(label, with: "action time from ") {
                guard from == nil,
                      let value = timestamp(after: "action time from ", in: label) else {
                    return .failure(.invalidActionTimeLabel(label))
                }
                from = value
            } else if starts(label, with: "action time to ") {
                guard to == nil,
                      let value = timestamp(after: "action time to ", in: label) else {
                    return .failure(.invalidActionTimeLabel(label))
                }
                to = value
            } else {
                ordinary.append(label)
            }
        }
        if let from, let to, from >= to {
            return .failure(.invalidActionTimeLabel("action time range"))
        }
        return .success(ordinary)
    }

    private static func timestamp(after prefix: String, in label: String) -> UInt64? {
        let text = String(decoding: label.utf8.dropFirst(prefix.utf8.count), as: UTF8.self)
        guard !text.isEmpty,
              text.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return UInt64(text)
    }

    /// The `listOutputs` special-operation basket names, `ListOutputsSpecOp.all` in
    /// `ToolboxStorage`, which this module does not import. Storage runs an operation for these
    /// instead of listing a basket, and each reaches past an ordinary basket grant: the wallet's
    /// change balance and change outputs (the `default` basket), marking change unspendable,
    /// changing the change settings, and every `p` basket in a namespace past that namespace's
    /// permission module. So all of them are admin-only. `@bsv/wallet-toolbox`'s
    /// `WalletPermissionsManager.isAdminBasket` reserves only the last.
    static let listOutputsSpecOpBaskets: Set<String> = [
        "893b7646de0e1c9f741bd6e9169b76a8847ae34adef7bef1e6a285371206d2e8", // walletBalance
        "284570a6213a74ba861c38b1cf790e1e400d9cf9324454b76ea98860b6031c1a", // walletManagedUtxos
        "5a76fd430a311f8bc0553859061710a4475c19fed46e2ff95969aa918e612e57", // invalidChange
        "a4979d28ced8581e9c1c92f1001cc7cb3aabf8ea32e10888ad898f0a509a3929", // setWalletChangeParams
        "b9184a72141e6a4d3d148c67a6d0ad92864a4d85290579ea5bef8bd62eb01b6f", // basketPrefixOutputs
    ]

    /// The `listActions` special-operation labels (`@bsv/wallet-toolbox` `src/sdk/types.ts`):
    /// storage lists the wallet's `nosend` or failed actions instead of the label, and with the
    /// `abort` or `unfail` label also changes them. Both reach every action in the wallet, so
    /// they are admin-only.
    static let listActionsSpecOpLabels: Set<String> = [
        "ac6b20a3bb320adafecd637b25c84b792ad828d3aa510d05dc841481f664277d", // specOpNoSendActions
        "97d4eb1e49215e3374cc2c1939a7c43a55e95c7427bf2d45ed63e3b4e0c88153", // specOpFailedActions
    ]

    private static func scheme(in name: String) -> String {
        // Split on the space byte: a space followed by a combining mark is one character.
        let parts = name.utf8.split(separator: 0x20, omittingEmptySubsequences: true)
        return parts.count > 1 ? String(decoding: parts[1], as: UTF8.self) : ""
    }

    private static func missingBehavior(_ seekPermission: Bool) -> MissingPermissionBehavior {
        seekPermission ? .promptUser : .denyWithoutPrompt
    }

    private static func isBootstrap(_ call: WalletCall) -> Bool {
        call == .isAuthenticated || call == .waitForAuthentication || call == .getVersion
    }

    private func authorize(
        _ requirements: [PermissionRequirement],
        display: PermissionDisplayMetadata = .init()
    ) -> PermissionClassification {
        guard !requirements.isEmpty else { return authenticated() }
        return PermissionClassification(
            decision: .authorizationRequired(.init(requirements: requirements)),
            display: display
        )
    }

    private func authenticated() -> PermissionClassification {
        PermissionClassification(decision: .authenticatedPassThrough)
    }

    private func denied(_ rejection: PermissionPolicyRejection) -> PermissionClassification {
        PermissionClassification(decision: .denied(rejection))
    }
}
