import Foundation
import XCTest
import BSVKeys
import BSVWallet
@testable import ToolboxPermissions

final class PermissionClassifierSemanticsTests: XCTestCase {
    private var originator: String { "HTTPS://Example.COM:443/app" }

    func testProtocolLevelsUseBRC43CounterpartySemantics() throws {
        let classifier = try makeClassifier()
        let key = try testKey(9)
        let cases: [(WalletSecurityLevel, PermissionDecision)] = [
            (.silent, .authenticatedPassThrough),
            (.everyApp, .authorizationRequired(.init(requirements: [
                .init(
                    scope: .protocolAccess(try .init(
                        originator: try CanonicalOriginator("example.com"),
                        privileged: false,
                        securityLevel: .application,
                        protocolName: "sample access",
                        counterparty: nil
                    )),
                    usage: .signing,
                    whenMissing: .promptUser
                ),
            ]))),
            (.everyAppAndCounterparty, .authorizationRequired(.init(requirements: [
                .init(
                    scope: .protocolAccess(try .init(
                        originator: try CanonicalOriginator("example.com"),
                        privileged: false,
                        securityLevel: .applicationAndCounterparty,
                        protocolName: "sample access",
                        counterparty: .init(publicKey: key)
                    )),
                    usage: .signing,
                    whenMissing: .promptUser
                ),
            ]))),
        ]

        for (level, expected) in cases {
            let request = WalletRequest.keyQuery(.createSignature(.init(
                protocolID: try .init(securityLevel: level, name: "Sample Access"),
                keyID: try .init("1"),
                counterparty: .publicKey(key),
                payload: .data([1])
            )))
            XCTAssertEqual(classifier.classify(request, originator: originator).decision, expected)
        }
    }

    func testSeekPermissionFalseProducesNoPromptMissingBehavior() throws {
        let classifier = try makeClassifier()
        let access = try WalletKeyAccess(seekPermission: false)
        let request = WalletRequest.keyQuery(.encrypt(.init(
            protocolID: try .init(securityLevel: .everyApp, name: "sample access"),
            keyID: try .init("1"),
            plaintext: [1],
            access: access
        )))
        let plan = try authorizationPlan(classifier.classify(request, originator: originator).decision)
        XCTAssertEqual(plan.requirements.map(\.whenMissing), [.denyWithoutPrompt])
    }

    func testIdentityDiscoveryDefaultsToNoPromptButCanOptIn() throws {
        let classifier = try makeClassifier()
        let key = try testKey(2)
        for explicit in [nil, false] as [Bool?] {
            let request = WalletRequest.certificate(.discoverByIdentityKey(.init(
                identityKey: key,
                seekPermission: explicit
            )))
            let plan = try authorizationPlan(classifier.classify(request, originator: originator).decision)
            XCTAssertEqual(plan.requirements.single?.whenMissing, .denyWithoutPrompt)
        }
        let optingIn = WalletRequest.certificate(.discoverByIdentityKey(.init(
            identityKey: key,
            seekPermission: true
        )))
        let plan = try authorizationPlan(classifier.classify(optingIn, originator: originator).decision)
        XCTAssertEqual(plan.requirements.single?.whenMissing, .promptUser)
    }

    func testLevelOneScopeIgnoresCounterpartyAndLevelTwoIncludesIt() throws {
        let origin = try CanonicalOriginator("example.com")
        let first = try testKey(2)
        let second = try testKey(3)
        let levelOneA = try ProtocolPermissionScope(originator: origin, privileged: false, securityLevel: .application, protocolName: "sample access", counterparty: .init(publicKey: first))
        let levelOneB = try ProtocolPermissionScope(originator: origin, privileged: false, securityLevel: .application, protocolName: "sample access", counterparty: .init(publicKey: second))
        XCTAssertEqual(levelOneA, levelOneB)
        XCTAssertNil(levelOneA.counterparty)
        XCTAssertNotEqual(
            try ProtocolPermissionScope(originator: origin, privileged: false, securityLevel: .applicationAndCounterparty, protocolName: "sample access", counterparty: .init(publicKey: first)),
            try ProtocolPermissionScope(originator: origin, privileged: false, securityLevel: .applicationAndCounterparty, protocolName: "sample access", counterparty: .init(publicKey: second))
        )
    }

    func testCertificateFieldSetIdentityIsOrderIndependentAndVerifierSpecific() throws {
        let origin = try CanonicalOriginator("example.com")
        let first = CertificatePermissionScope(
            originator: origin,
            privileged: false,
            certificateType: "type",
            verifier: .init(publicKey: try testKey(2)),
            fields: ["email", "name", "email"]
        )
        let reordered = CertificatePermissionScope(
            originator: origin,
            privileged: false,
            certificateType: "type",
            verifier: .init(publicKey: try testKey(2)),
            fields: ["name", "email"]
        )
        XCTAssertEqual(first, reordered)
        XCTAssertEqual(first.fields, ["email", "name"])
        XCTAssertNotEqual(first, .init(
            originator: origin,
            privileged: false,
            certificateType: "type",
            verifier: .init(publicKey: try testKey(3)),
            fields: ["name", "email"]
        ))
    }

    func testCertificateScopeDecodeRestoresExactSetCanonicalization() throws {
        let canonical = CertificatePermissionScope(
            originator: try .init("example.com"),
            privileged: false,
            certificateType: "type",
            verifier: .init(publicKey: try testKey(2)),
            fields: ["email", "name"]
        )
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(canonical)) as? [String: Any]
        )
        object["fields"] = ["name", "email", "name"]
        let decoded = try JSONDecoder().decode(
            CertificatePermissionScope.self,
            from: JSONSerialization.data(withJSONObject: object)
        )
        XCTAssertEqual(decoded, canonical)
        XCTAssertEqual(decoded.fields, ["email", "name"])
    }

    func testProtocolScopeDecodeEnforcesLevelInvariants() throws {
        let counterparty = CanonicalCounterparty(publicKey: try testKey(2))
        let levelTwo = try ProtocolPermissionScope(
            originator: .init("example.com"),
            privileged: false,
            securityLevel: .applicationAndCounterparty,
            protocolName: "sample access",
            counterparty: counterparty
        )
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(levelTwo)) as? [String: Any]
        )
        object["securityLevel"] = 1
        let levelOne = try JSONDecoder().decode(
            ProtocolPermissionScope.self,
            from: JSONSerialization.data(withJSONObject: object)
        )
        XCTAssertNil(levelOne.counterparty)

        object["securityLevel"] = 3
        XCTAssertThrowsError(try JSONDecoder().decode(
            ProtocolPermissionScope.self,
            from: JSONSerialization.data(withJSONObject: object)
        ))

        object["securityLevel"] = 2
        object.removeValue(forKey: "counterparty")
        XCTAssertThrowsError(try JSONDecoder().decode(
            ProtocolPermissionScope.self,
            from: JSONSerialization.data(withJSONObject: object)
        ))
    }

    func testAuthorizationPlanDecodePreservesRequirementDeduplication() throws {
        let scope = try ProtocolPermissionScope(
            originator: .init("example.com"),
            privileged: false,
            securityLevel: .application,
            protocolName: "sample access",
            counterparty: nil
        )
        let requirement = PermissionRequirement(
            scope: .protocolAccess(scope),
            usage: .encrypt,
            whenMissing: .promptUser
        )
        let plan = PermissionAuthorizationPlan(requirements: [requirement])
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(plan)) as? [String: Any]
        )
        let requirements = try XCTUnwrap(object["requirements"] as? [Any])
        object["requirements"] = requirements + requirements
        let decoded = try JSONDecoder().decode(
            PermissionAuthorizationPlan.self,
            from: JSONSerialization.data(withJSONObject: object)
        )
        XCTAssertEqual(decoded, plan)
        XCTAssertEqual(decoded.requirements.count, 1)
    }

    func testBRC114ControlsAreExcludedButOtherActionTimeLabelsAreScoped() throws {
        let classifier = try makeClassifier()
        let request = WalletRequest.action(.listActions(try .init(labels: [
            "action time from 100",
            "orders",
            "action time to 200",
            "action time 150",
        ])))
        let plan = try authorizationPlan(classifier.classify(request, originator: originator).decision)
        let names = plan.requirements.compactMap { requirement -> String? in
            guard case .protocolAccess(let scope) = requirement.scope else { return nil }
            return scope.protocolName
        }
        XCTAssertEqual(names, ["action label orders", "action label action time 150"])
    }

    func testInvalidBRC114ControlsFailClosed() throws {
        let classifier = try makeClassifier()
        for labels in [
            ["action time from nope"],
            ["action time from 2", "action time to 2"],
            ["action time to 2", "action time to 3"],
        ] {
            let request = WalletRequest.action(.listActions(try .init(labels: labels)))
            guard case .denied(.invalidActionTimeLabel) = classifier.classify(request, originator: originator).decision else {
                return XCTFail("expected invalid time-label denial for \(labels)")
            }
        }
    }

    /// `@bsv/wallet-toolbox` `src/sdk/types.ts`: every `listOutputs` special operation.
    static let listOutputsSpecOps = [
        "893b7646de0e1c9f741bd6e9169b76a8847ae34adef7bef1e6a285371206d2e8",
        "284570a6213a74ba861c38b1cf790e1e400d9cf9324454b76ea98860b6031c1a",
        "5a76fd430a311f8bc0553859061710a4475c19fed46e2ff95969aa918e612e57",
        "a4979d28ced8581e9c1c92f1001cc7cb3aabf8ea32e10888ad898f0a509a3929",
        "b9184a72141e6a4d3d148c67a6d0ad92864a4d85290579ea5bef8bd62eb01b6f",
    ]

    /// `@bsv/wallet-toolbox` `src/sdk/types.ts`: every `listActions` special operation.
    static let listActionsSpecOps = [
        "ac6b20a3bb320adafecd637b25c84b792ad828d3aa510d05dc841481f664277d",
        "97d4eb1e49215e3374cc2c1939a7c43a55e95c7427bf2d45ed63e3b4e0c88153",
    ]

    func testSpecialOperationsAreAdminOnlyForOrdinaryApps() throws {
        let classifier = try makeClassifier()
        for specOp in Self.listOutputsSpecOps {
            for basket in [specOp, " \(specOp.uppercased()) ", "balance \(specOp)"] {
                let request = WalletRequest.action(.listOutputs(try .init(basket: basket)))
                XCTAssertEqual(
                    classifier.classify(request, originator: originator).decision,
                    .denied(.reservedBasket(specOp)),
                    basket
                )
            }
        }
        for specOp in Self.listActionsSpecOps {
            for labels in [[specOp], ["orders", specOp.uppercased()], [specOp, "abort"]] {
                let request = WalletRequest.action(.listActions(try .init(labels: labels)))
                XCTAssertEqual(
                    classifier.classify(request, originator: originator).decision,
                    .denied(.reservedLabel(specOp)),
                    "\(labels)"
                )
            }
        }
    }

    func testReservedAndUnsupportedNamespacesFailClosed() throws {
        let classifier = try makeClassifier()
        let outpoint = try testOutpoint()
        let basketCases: [(String, PermissionPolicyRejection)] = [
            ("default", .reservedBasket("default")),
            ("admin tokens", .reservedBasket("admin tokens")),
            ("p btms tokens", .unsupportedPermissionScheme(kind: "basket", scheme: "btms")),
        ] + Self.listOutputsSpecOps.map { ($0, .reservedBasket($0)) }
        for (basket, expected) in basketCases {
            let request = WalletRequest.action(.relinquishOutput(try .init(basket: basket, output: outpoint)))
            XCTAssertEqual(classifier.classify(request, originator: originator).decision, .denied(expected))
        }

        let adminProtocol = try WalletProtocolID.walletInternalAdmin(
            securityLevel: .silent,
            name: "admin secret"
        )
        let adminRequest = WalletRequest.keyQuery(.encrypt(.init(
            protocolID: adminProtocol,
            keyID: try .init("1"),
            plaintext: [1]
        )))
        XCTAssertEqual(
            classifier.classify(adminRequest, originator: originator).decision,
            .denied(.reservedProtocol("admin secret"))
        )

        let pProtocol = try WalletProtocolID(securityLevel: .silent, name: "p btms private")
        let pRequest = WalletRequest.keyQuery(.encrypt(.init(
            protocolID: pProtocol,
            keyID: try .init("1"),
            plaintext: [1]
        )))
        XCTAssertEqual(
            classifier.classify(pRequest, originator: originator).decision,
            .denied(.unsupportedPermissionScheme(kind: "protocol", scheme: "btms"))
        )
    }

    /// Storage trims and lowercases a basket or label before it stores or matches it, so the
    /// reserved and `p` checks are made on that name: a case or whitespace variant reaches the
    /// same basket and is refused the same way.
    func testReservedAndUnsupportedNamespacesFailClosedForCaseAndWhitespaceVariants() throws {
        let classifier = try makeClassifier()
        let outpoint = try testOutpoint()
        let specOp = "B9184A72141E6A4D3D148C67A6D0AD92864A4D85290579EA5BEF8BD62EB01B6F"
        let basketCases: [(String, PermissionPolicyRejection)] = [
            ("Default", .reservedBasket("default")),
            (" default\t", .reservedBasket("default")),
            ("ADMIN tokens", .reservedBasket("admin tokens")),
            (specOp, .reservedBasket(specOp.lowercased())),
            ("P btms tokens", .unsupportedPermissionScheme(kind: "basket", scheme: "btms")),
            ("\u{3000}p color assets", .unsupportedPermissionScheme(kind: "basket", scheme: "color")),
        ]
        for (basket, expected) in basketCases {
            let relinquish = WalletRequest.action(.relinquishOutput(try .init(basket: basket, output: outpoint)))
            XCTAssertEqual(classifier.classify(relinquish, originator: originator).decision, .denied(expected), basket)
            let list = WalletRequest.action(.listOutputs(try .init(basket: basket)))
            XCTAssertEqual(classifier.classify(list, originator: originator).decision, .denied(expected), basket)
            let create = WalletRequest.action(.createAction(try .init(
                description: "insert",
                outputs: [try .init(lockingScript: [0x51], satoshis: 1, outputDescription: "o", basket: basket)]
            )))
            XCTAssertEqual(classifier.classify(create, originator: originator).decision, .denied(expected), basket)
        }

        for (label, expected) in [
            ("Admin x", PermissionPolicyRejection.reservedLabel("admin x")),
            (" P btms x", .unsupportedPermissionScheme(kind: "label", scheme: "btms")),
        ] {
            let create = WalletRequest.action(.createAction(try .init(description: "label", labels: [label])))
            XCTAssertEqual(classifier.classify(create, originator: originator).decision, .denied(expected), label)
            let list = WalletRequest.action(.listActions(try .init(labels: [label])))
            XCTAssertEqual(classifier.classify(list, originator: originator).decision, .denied(expected), label)
        }
    }

    /// Prefixes are tested on UTF-8 bytes, as storage's TS reference does: a combining mark
    /// after the prefix joins it into one character, which `hasPrefix` would not match.
    func testPrefixesMatchWhenACombiningMarkFollows() throws {
        let classifier = try makeClassifier()
        let outpoint = try testOutpoint()
        for (basket, expected) in [
            ("p \u{301}color x", PermissionPolicyRejection.unsupportedPermissionScheme(kind: "basket", scheme: "\u{301}color")),
            ("admin\u{301} x", .reservedBasket("admin\u{301} x")),
        ] {
            let request = WalletRequest.action(.relinquishOutput(try .init(basket: basket, output: outpoint)))
            XCTAssertEqual(classifier.classify(request, originator: originator).decision, .denied(expected), basket)
        }
        let label = WalletRequest.action(.createAction(try .init(description: "label", labels: ["admin\u{301} x"])))
        XCTAssertEqual(
            classifier.classify(label, originator: originator).decision,
            .denied(.reservedLabel("admin\u{301} x"))
        )
        let time = WalletRequest.action(.listActions(try .init(labels: ["action time from \u{301}5"])))
        guard case .denied(.invalidActionTimeLabel) = classifier.classify(time, originator: originator).decision else {
            return XCTFail("expected invalid time-label denial")
        }
    }

    /// `balance <basket>` lists `<basket>`'s balance, so it is checked on `<basket>` and granted
    /// under one spelling, whatever spaces or case the app used.
    func testBalanceListingIsCheckedOnItsBasket() throws {
        let classifier = try makeClassifier()
        for (basket, expected) in [
            ("balance default", PermissionPolicyRejection.reservedBasket("default")),
            ("Balance  Admin x", .reservedBasket("admin x")),
            ("balance p color x", .unsupportedPermissionScheme(kind: "basket", scheme: "color")),
        ] {
            let request = WalletRequest.action(.listOutputs(try .init(basket: basket)))
            XCTAssertEqual(classifier.classify(request, originator: originator).decision, .denied(expected), basket)
        }
        for basket in ["balance tokens", " Balance  Tokens"] {
            let request = WalletRequest.action(.listOutputs(try .init(basket: basket)))
            let plan = try authorizationPlan(classifier.classify(request, originator: originator).decision)
            guard case .basketAccess(let scope) = plan.requirements.single?.scope else {
                return XCTFail("expected basket access for \(basket)")
            }
            XCTAssertEqual(scope.basket, "balance tokens", basket)
        }
    }

    /// A grant is asked for and kept under the name storage uses, so `" Tokens"` and `"tokens"`
    /// are one basket and one grant.
    func testBasketAndLabelScopesUseTheNormalizedName() throws {
        let classifier = try makeClassifier()
        let list = WalletRequest.action(.listOutputs(try .init(basket: " Tokens")))
        let basketPlan = try authorizationPlan(classifier.classify(list, originator: originator).decision)
        guard case .basketAccess(let scope) = basketPlan.requirements.single?.scope else {
            return XCTFail("expected basket access")
        }
        XCTAssertEqual(scope.basket, "tokens")

        let labels = WalletRequest.action(.listActions(try .init(labels: ["Orders", "Action Time From 100"])))
        let labelPlan = try authorizationPlan(classifier.classify(labels, originator: originator).decision)
        let names = labelPlan.requirements.compactMap { requirement -> String? in
            guard case .protocolAccess(let scope) = requirement.scope else { return nil }
            return scope.protocolName
        }
        XCTAssertEqual(names, ["action label orders"])
    }

    func testAdminOriginatorBypassesReservedNamespaces() throws {
        let classifier = try makeClassifier(admin: "wallet.example")
        let request = WalletRequest.action(.listOutputs(try .init(basket: "admin tokens")))
        XCTAssertEqual(classifier.classify(request, originator: "HTTPS://WALLET.EXAMPLE:443").decision, .adminPassThrough)
    }

    func testUnknownMethodFailsClosed() throws {
        let classifier = try makeClassifier()
        XCTAssertEqual(
            classifier.classify(.unsupported(method: "futureWalletCall"), originator: originator).decision,
            .denied(.unsupportedMethod("futureWalletCall"))
        )
    }

    func testDescriptionsAreNotPartOfDecisionIdentity() throws {
        let classifier = try makeClassifier()
        let protocolID = try WalletProtocolID(securityLevel: .everyApp, name: "sample access")
        let first = WalletRequest.keyQuery(.encrypt(.init(
            protocolID: protocolID,
            keyID: try .init("1"),
            plaintext: [1],
            access: try .init(privileged: true, privilegedReason: "first untrusted reason")
        )))
        let second = WalletRequest.keyQuery(.encrypt(.init(
            protocolID: protocolID,
            keyID: try .init("1"),
            plaintext: [1],
            access: try .init(privileged: true, privilegedReason: "different untrusted reason")
        )))
        let a = classifier.classify(first, originator: originator)
        let b = classifier.classify(second, originator: originator)
        XCTAssertEqual(a.decision, b.decision)
        XCTAssertNotEqual(a.display.reason, b.display.reason)
    }

    func testCanonicalScopeCodableAndHashIdentityAreDeterministic() throws {
        let scope = PermissionScopeKey.certificateAccess(.init(
            originator: try .init("HTTPS://EXAMPLE.COM:443/path"),
            privileged: true,
            certificateType: "type",
            verifier: .init(publicKey: try testKey(2)),
            fields: ["name", "email"]
        ))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let first = try encoder.encode(scope)
        let second = try encoder.encode(scope)
        XCTAssertEqual(first, second)
        XCTAssertEqual(try JSONDecoder().decode(PermissionScopeKey.self, from: first), scope)
        XCTAssertEqual(Set([scope, scope]).count, 1)
    }

    func testCreateActionCarriesAuthoritativeSpendingSeedSeparateFromDisplayText() throws {
        let classifier = try makeClassifier()
        let output = try WalletCreateActionOutput(
            lockingScript: [0x51],
            satoshis: 42,
            outputDescription: "untrusted forty two"
        )
        let request = WalletRequest.action(.createAction(try .init(
            description: "untrusted action",
            outputs: [output]
        )))
        let classification = classifier.classify(request, originator: originator)
        let plan = try authorizationPlan(classification.decision)
        XCTAssertEqual(plan.spending?.scope.originator.rawValue, "example.com")
        XCTAssertEqual(plan.spending?.outputs.map(\.satoshis), [42])
        XCTAssertEqual(classification.display.reason, "untrusted action")
        XCTAssertEqual(classification.display.spendingLineItems.single?.description, "untrusted forty two")
    }

    private func makeClassifier(admin: String = "wallet.example") throws -> WalletPermissionClassifier {
        try .init(policy: .init(adminOriginator: admin))
    }

    private func authorizationPlan(_ decision: PermissionDecision) throws -> PermissionAuthorizationPlan {
        guard case .authorizationRequired(let plan) = decision else {
            throw TestError.expectedAuthorization(decision)
        }
        return plan
    }

    private enum TestError: Error {
        case expectedAuthorization(PermissionDecision)
    }
}

private extension Collection {
    var single: Element? { count == 1 ? first : nil }
}
