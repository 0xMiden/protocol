[BREAKING] `TransactionArgs` now holds an `AccountUpgrade`, set via `with_account_upgrade`, instead of a separate code and storage upgrade, and `UpgradeNote` can be built from it via `account_upgrade`, which replaces `code_upgrade`.
`native_account::upgrade` treats a storage upgrade that creates no slots as a no-op, like a code upgrade that results in the current code.
[BREAKING] `AccountStorageUpgrade` now carries the full created slots and computes its commitment and advice map entries, and an empty `AccountCodeUpgrade` now has the empty word as its commitment.
[BREAKING] `AccountCodeUpgrade::from_code_diff` is now `AccountCodeUpgrade::compute_diff`, and `AccountStorageUpgrade` has the equivalent `compute_diff`.
