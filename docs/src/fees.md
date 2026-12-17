---
sidebar_position: 5.1
---

# Fees

Miden transactions pay a fee by creating a public TX_FEE note (see the [note documentation](note.md#tx_fee)) that whoever builds the batch collects as compensation. The note is created by the account's authentication procedure as part of authorizing the transaction. Its script leaves the assets in the note for the collecting account's own code to move out. The standard collector is the `AuthTxFeeCollector` auth component: its transactions consume fee notes and forward their assets into a single P2ID note without changing the account.

## How fees are computed

- The fee depends on the number of VM cycles the transaction executes and grows logarithmically with that count.
- The `compute_fee` transaction kernel procedure estimates the number of verification cycles by taking log2 of the estimated total execution cycles (rounded up). The result is then multiplied by the `verification_base_fee` from the reference block’s fee parameters.
- Since `compute_fee` runs before the transaction finishes, callers pass an estimate of the cycles that will still be spent after the call (e.g. for signature verification and the kernel epilogue). Standard components use conservative per-signature-scheme estimates; because of the logarithmic fee formula, overestimation costs at most a small number of base fee units.

## Which asset is used to pay fees

There are two distinct quantities involved in paying a fee:

- **The computed fee**: what the `compute_fee` kernel procedure returns. It is always denominated in the chain’s native fee asset, defined by the protocol config that the current reference block commits to. The native asset is chosen once as part of the genesis block and then copied to every newly created block, which means it stays consistent for a given network.
- **The paid amount**: what actually ends up in the TX_FEE note. The standard `pay_fee` procedure requires it to be the computed fee itself: the payment asset is the native fee asset and the conversion rate is 1/1. The payment asset and rate are committed as part of the conversion info via the transaction’s auth args (the auth args are the hash of the conversion info - a fungible faucet ID and a rate - together with a salt, with the preimage in the advice map), so a signature covers them, but `pay_fee` asserts that the committed info matches the reference block’s fee asset at rate 1/1.

Nothing at the protocol level validates the fee note. The authentication procedure (via `pay_fee`) is currently the only place the paid amount is checked against the computed fee.

`pay_fee` takes `serial_number_block` and `initial_nonce` arguments and passes them to `create_and_fund_fee_note` to derive the fee note's serial number. Multisig accounts pass the block bound by the signed summary; other standard auth components pass the execution reference block. The nonce is the account's nonce at the start of the transaction, read by the caller before it is incremented. This lets multisig approvals execute against a newer reference block when the account nonce, fee amount, and other signed effects remain unchanged. Fee computation and foreign account reads still use the execution reference block.

## How fees are paid

- The account’s authentication procedure computes the fee via `compute_fee` and creates a TX_FEE note funded from the account’s vault with the native fee asset, before the transaction summary is created - so the fee note and the vault withdrawal are covered by the transaction signature. Standard auth components do this automatically via the pay_fee procedures in the `miden::standards::fee` module. The multisig components are the exception: they pay the fee after verifying the approver signatures and instead bind a fee cap into the summary: the `max_fee` of their auth args or, if none is set, the fee they estimate on the unsigned execution (without creating notes), which the client may scale by a margin before signing. A transaction whose fee and network note sponsorships together exceed the cap is rejected, so approvals collected over a long period stay valid when the fee changes. Since the summary binds the cap and not the paid amount, the multisig components emit the total of the fee and the sponsorships as the last [transaction log](transaction.md#transaction-logs) of the transaction. A party that holds the summary but did not execute the transaction reads that log from the proven transaction to derive the new account state.
- Users should ensure their account’s vault holds sufficient balance of the native fee asset to cover the fee. If it does not, or if the conversion info committed for a non-zero fee is missing or is not the native one, the transaction fails during the authentication procedure.
- On chains with a zero `verification_base_fee`, no fee note is created and no conversion info is required.

## Fees for network transactions

A [network transaction](transaction.md#network-transaction) is executed by the operator, but the fee is still paid by out of the network account's vault itself.

To recover that cost, a network account charges for the notes it consumes. Its **fee policy** prices each note, and senders can read a price ahead of time by calling `estimate_note_fee` through FPI.

## Sponsoring fees

A network account rejects a transaction unless every note it consumes has its price prepaid. The prepayment travels in a separate FEE_SPONSORSHIP note (see the [note documentation](note.md#fee_sponsorship)):

- It carries the fee as a single asset and names the note it pays for by note ID. Coverage is checked per note, so several sponsorships may top up the same one.
- Its script releases the assets only in a transaction that also consumes the bound note, so a sponsor need not trust the consumer; the account’s authentication procedure enforces the note binding and collects the sponsorships into its vault.
- The only other consumption path is via an opt-in reclaim.

The sponsorship are created automatically for users via the standard tx creation path: creating a note targeted at a network account also creates a matching FEE_SPONSORSHIP note, funded from the user's vault and priced through the network account's fee policy.

Network accounts sponsor their outgoing notes the same way, chaining fees along a multi-hop flow: what is collected on the way in, funds the sponsorships on the way out. Since that spends the account’s own vault, its **sponsorship policy**, fixed at deployment, decides whether it may sponsor more than it collected. The default forbids it, so the account only forwards value it collected.
