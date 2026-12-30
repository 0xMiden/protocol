[BREAKING] `native_account::upgrade` can now create storage slots of an existing account.
[BREAKING] `native_account::get_code_upgrade_commitment` is replaced by `native_account::get_upgrade_commitments`, which also returns the pending storage upgrade, and `native_account::has_state_changed` now also counts a pending storage upgrade.
[BREAKING] A call to `native_account::upgrade` with two empty commitments no longer fails while an upgrade is pending, and `ERR_ACCOUNT_UPGRADE_CODE_ALREADY_SET` is now `ERR_ACCOUNT_UPGRADE_ALREADY_PENDING`.
[BREAKING] `ERR_PROLOGUE_CALLBACK_SLOT_REQUIRES_ENABLED_ASSET_CALLBACK_FLAG` is now `ERR_ACCOUNT_CALLBACK_SLOT_REQUIRES_ENABLED_ASSET_CALLBACK_FLAG`.
