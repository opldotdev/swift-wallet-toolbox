<div align="center">

# BSV Blockchain | Swift Wallet Toolbox

**Storage, actions and services for a BRC-100 wallet in Swift.**

<a href="https://www.swift.org/"><img src="https://img.shields.io/badge/Swift-6.1%2B-F05138?style=flat-square&logo=swift&logoColor=white" alt="Swift 6.1 or later"></a>
<a href="Package.swift"><img src="https://img.shields.io/badge/platforms-Apple%20%7C%20Linux-lightgrey?style=flat-square" alt="Apple and Linux platforms"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License"></a>

</div>

## What this is

[`swift-sdk`](https://github.com/opldotdev/swift-sdk) carries the BRC-100 **contract** — the wallet
interface, BEEF, SPV proof verification, BRC-42/43 key derivation, certificates. It carries no
implementation, and no storage of any kind.

This library is that implementation. The split mirrors the TypeScript one exactly:

| TypeScript | Swift |
|---|---|
| `@bsv/sdk` — primitives and interfaces | `swift-sdk` |
| `@bsv/wallet-toolbox` — storage, actions, services | `swift-wallet-toolbox` |

It follows the TypeScript toolbox in [`bsv-blockchain/ts-stack`](https://github.com/bsv-blockchain/ts-stack)
and the Go toolbox in [`bsv-blockchain/go-wallet-toolbox`](https://github.com/bsv-blockchain/go-wallet-toolbox).

## Status

The send path works end to end against a real BRC-103 storage server: authenticated handshake,
JSON-RPC transport, `makeAvailable` / `listOutputs` / `createAction` / `processAction`, BRC-29 key
derivation (cross-checked against the Go toolbox's vectors), transaction assembly, signing, and
Atomic BEEF packaging. An adversarial review of 2026-08-11 raised 20 findings; all are resolved —
see [`docs/reviews/2026-08-11-adversarial.md`](docs/reviews/2026-08-11-adversarial.md).

`RemoteWallet` composes the whole wallet: `restore(fromPhrase:)`, `connect`, `balance`,
`history`, `receiveAddress`, `pay`, `abort`, and the `createAction` / `signAction` lifecycle. Recovery-phrase restore matches Yours Wallet; receive-address
derivation matches the live @1sat deposit convention's paths, checked against vectors from the reference libraries.

Not yet built: the `Services` provider chains and the monitor tasks. See
[`docs/DESIGN.md`](docs/DESIGN.md) §4.

See [`docs/DESIGN.md`](docs/DESIGN.md) for what v1 covers, what it defers, and why.

### Transaction approval integration

Permission-aware hosts call `createAction` with `signAndProcess: false`, obtain authoritative
amounts with `reviewAction(reference:)`, and call `signAction` only after consent. Prepared
actions retain no keys and signing references are consumed once. Caller inputs, source amounts,
recipient outputs, wallet change, fees, and unlocking scripts are checked before finalization.
`abortAction` invalidates the pending reference. Pending actions are local to the wallet instance;
they are not restored across restart. Hosts must additionally bind consent to their authenticated
originator, account, and session (as the desktop app does).

`noSend` is preserved. Batch-only actions and nonempty `sendWith` are explicitly rejected by
this lifecycle until an originator-owned batch ledger is implemented; they never trigger an
implicit broadcast. Standing monthly spending grants are not inferred from one-time approval.
Storage finalization sends raw transaction bytes plus the matching txid, as required by both
reference toolboxes; wallet results and PeerPay delivery continue to use Atomic BEEF.

## Modules

| Module | Responsibility |
|---|---|
| `ToolboxCore` | Shared vocabulary: the wire error taxonomy, decode limits |
| `ToolboxAuth` | BRC-103 mutual authentication over HTTP, and BRC-105 paid requests |
| `ToolboxPortable` | BRC-38 canonical wallet data and BRC-39 envelope validation |
| `ToolboxStorage` | The storage contract and its record types |
| `ToolboxStorageClient` | Remote storage over JSON-RPC |
| `ToolboxServices` | Broadcast, output status, block headers, exchange rate |
| `ToolboxBRC29` | BRC-29 payment derivation |
| `ToolboxActions` | Building, funding and signing transactions |
| `ToolboxPermissions` | BRC-116 policy, permission tokens, and veto-only module preflight ([details](docs/PERMISSION-MODULES.md)) |
| `ToolboxWallet` | The concrete BRC-100 wallet |
| `ToolboxMonitor` | Scheduled background work |
| `WalletToolbox` | Umbrella, re-exporting all of the above |

Import the umbrella for everything, or one module for a narrower dependency.

```swift
.package(url: "https://github.com/opldotdev/swift-wallet-toolbox.git", branch: "main")
```

## Two decisions worth knowing before you read the code

**Storage is remote-first.** There is no on-device storage engine, and that is deliberate. The
TypeScript toolbox's mobile build exports none either — it ships the remote JSON-RPC client alone.
An engine can be added later against the same `WalletStorageProvider` contract.

**Storage is not trusted with output values.** Before signing, the signer re-verifies that storage
returned the caller's exact requested outputs. Without that check a storage operator can alter an
output and have the wallet sign it. This is advisory GHSA-36f9-7rg5-cpf8 in the TypeScript toolbox.

## Building

### MessageBox identity-key payments

`ToolboxWallet` includes the HTTP PeerPay sending path from
[`@bsv/message-box-client`](https://github.com/bsv-blockchain/ts-stack/tree/main/packages/messaging/message-box-client).
It reuses SDK cryptography and overlay lookup, authenticated HTTP, and BRC-29 payments.
The recipient's host is the one its signed `ls_messagebox` advertisement names. There is no
default server. A complete lookup with no valid advertisement throws
`MessageBoxError.recipientHasNoHost`. An incomplete lookup reports the discovery failure.

```swift
let outbox = MessageBoxOutbox(directory: applicationSupport.appendingPathComponent("MessageBoxOutbox"))
let txid = try await outbox.send(
    wallet: wallet, to: recipientIdentityKey, satoshis: 1_000,
    description: "PeerPay payment"
)
```

`MessageBoxOutbox(directory:)` selects overlay trackers from the wallet's storage chain.
An explicit network or prebuilt `MessageBoxDiscovery` must match that chain.
For a BRC-169 payment, use the accounts host from the manifest to resolve and verify the handle
certificate. Pass its identity key and messagebox as a `MessageBoxVerifiedDestination` to the
same `send(wallet:to:satoshis:description:)` method.

Keep one outbox instance per directory. Signed BEEF and the encrypted delivery envelope are
saved, and offered to the recipient's server, before broadcast. A server that refuses the
delivery (`MessageBoxError.recipientAccountRequired` when the recipient has no account there,
a block, a fee, another 4xx) leaves nothing on chain: the funded action is aborted, as
`@1sat/actions` keeps a handle payment `noSend` until it is delivered. On
`MessageBoxOutboxError.notDelivered`, use `outbox.retry(wallet:recipient:)`, not another `send`:
retry reuses the saved transaction and message ID, including after an app restart, and reads a
server's `ERR_DUPLICATE_MESSAGE` for that ID as delivered. A saved payment blocks another
payment to the same recipient and can only be retried with storage on its own chain. For a legacy
record, retry checks that connected storage owns the payment and resolves a fresh advertisement
before using the saved envelope.

Each saved payment records how far delivery got (`MessageBoxDelivery`), saved as offered before
every request leaves. A payment offered to a server is never aborted, because the recipient can
broadcast the signed transaction by accepting it: `discard` throws `.offered` and retry
broadcasts it, then delivers again. `outbox.discard(wallet:recipient:)` aborts only a payment no
server holds and storage never broadcast, and drops it once storage confirms the abort; once a
payment is on chain, it drops the saved delivery, which is the only way the recipient learns how
to claim it. A payment no server holds is never offered again (`retry` throws `.neverSent`),
because storage may already have released its action; Discard is its way out. When storage
refuses a broadcast for good, because it failed the action, the payment is marked
`broadcastRefused`, `retry` throws `.broadcastRefused`, and `discard` forgets it as `.abandoned`:
its coins are spendable again, though the recipient's server may still hold the transaction.
The recipient must understand standard PeerPay payment tokens. Server acceptance is not proof
that the recipient has internalized the payment.

This slice supports zero-fee delivery. Blocked recipients or quotes requiring an additional
delivery payment are refused before transaction creation. It does not poll inboxes or silently
pay delivery fees. Configured endpoints must use HTTPS.

### Advertising the receiving host

Identity-key delivery requires a valid recipient-signed advertisement in `ls_messagebox`
and fails when no valid advertisement is found. `MessageBoxAdvertiser` publishes the host a wallet
reads, as the reference
`MessageBoxClient.anointHost`, `revokeHostAdvertisement` and `queryAdvertisements` do:

```swift
let advertiser = try MessageBoxAdvertiser(network: .mainnet)
let mine = try await advertiser.advertisements(of: identityKey)
if !mine.contains(where: { $0.names(host) }) {
    _ = try await advertiser.anoint(host, wallet: wallet)   // creates and broadcasts a transaction
}
```

The advertisement is a 1-satoshi PushDrop in the `overlay advertisements` basket, submitted to
`tm_messagebox`. `anoint` spends every earlier advertisement the overlay lists and the wallet holds
as spendable; `revoke` spends one without replacing it. Each creates a transaction, so call them
only on an explicit user action. As TS `TopicBroadcaster` does, the submission succeeds once one
interested SHIP host admits the transaction; the result lists the hosts that took it and those
that failed. A signing failure or a cancellation before the wallet signed aborts the action.
Unlike TS, a failed lookup throws rather than reading as "not advertised", and `anoint` refuses
to go on without it.

`MessageBoxDiscovery` takes a recipient's host only from an advertisement the recipient signed,
as TS 2.7.0 `queryAdvertisements` checks it.

### MessageBox incoming payments

`MessageBoxClient.accept(_:wallet:beforeAcknowledge:)` takes a PeerPay token, then any envelope
payment the message carried, then acknowledges. `internalizeEnvelopePayment(of:wallet:)` runs the
envelope step alone. When the envelope payment is not taken, the step throws
`recipientPaymentFailed(reason)` and `accept` throws `envelopePaymentNotTaken`, whose `reason`
is a `MessageBoxPaymentError.RecipientPaymentFailure`:

| Reason | Meaning | What to do with the message |
|---|---|---|
| `.unreadable` | The payment cannot be read, or does not pay this wallet. | Acknowledge it; nothing is lost. |
| `.refused` | The wallet declined: another identity, past `StorageLimits`, `accepted: false`, or storage rejected the internalize. | Keep it. Offer to drop it only on the user's word. |
| `.unavailable(error)` | The wallet did not decide; may be transient: network, timeout, transport or authentication failures, a storage server error, or a key that could not be read. | Keep it and retry. It can repeat, so after several failed retries offer to drop it, as for `.refused`. |

`.unavailable` does not promise that a retry succeeds. TS storage reports some failures that will
repeat for this payment as `WERR_INTERNAL` (for example "Could not determine transaction index"),
and `WERR_REVIEW_ACTIONS` covers a double spend as well as a broadcaster outage. The error is
carried as thrown, so `if case .unavailable(let error) = reason, error is WireError` tells a
storage error from a network one.

Two details of the classification: an HTTP 4xx from storage counts as `.refused`, but a proxy's
error page has no auth frame and arrives as `AuthTransportError.responseNotAuthenticated`, which
is `.unavailable`; and a key that could not be read only happens with a custom wallet, because
`RemoteWallet` derives keys in memory.

A cancellation is thrown as `CancellationError`, never as a reason: `CancellationError` itself,
or any wallet failure while the task is cancelled, such as the `URLError(.cancelled)` a cancelled
request throws. `URLError(.cancelled)` in a task that was not cancelled (a rejected authentication
challenge, an invalidated session) is `.unavailable`. After a cancellation the wallet may or may
not have taken the payment, so keep the message and retry; storage merges a repeat internalize.

Breaking change: `.unavailable` is new. Network, transport and authentication failures, storage
server errors, `WERR_UNAUTHORIZED`, `WERR_REVIEW_ACTIONS` and key failures used to be `.refused`,
and a cancelled request could be too. `accept` now checks the wallet is the client's identity
before the envelope step, as the step alone does.

### Tests

```bash
swift build
swift test
```

## License

[MIT](LICENSE)
