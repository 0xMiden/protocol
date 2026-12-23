---
sidebar_position: 8
---

# Miden Protocol Library

The Miden protocol library provides a set of procedures that wrap transaction kernel procedures to provide a more convenient interface for common operations. These can be invoked by account code, note scripts, and transaction scripts, though some have restriction from where they can be called. The procedures are organized into modules corresponding to different functional areas.

## Contexts

Here and in other places we use the notion of _active account_: it is the account which is currently being accessed.

The Miden VM contexts from which procedures can be called are:

- **Account**: Can only be called from native or foreign accounts.
  - **Native**: Can only be called when the active account is the native account.
  - **Auth**: Can only be called from the authentication procedure. Since it is called on the native account, it implies **Native** and **Account**.
  - **Faucet**: Can only be called when the active account is a faucet.
- **Note**: Can only be called from a note script.
- **Any**: Can be called from any context.

If a procedure has multiple context requirements they are combined using `&`. For instance, "Native & Account" means the procedure can only be called when the active account is the native one _and_ only from the account context.

## Implementation

Most procedures in the Miden protocol library are implemented as wrappers around underlying kernel procedures. They handle the necessary stack padding and cleanup operations required by the kernel interface, providing a more convenient API for developers.

The procedures maintain the same security and context restrictions as the underlying kernel procedures. When invoking these procedures, ensure that the calling context matches the requirements.

## Account ID Procedures (`miden::protocol::account_id`)

Account ID procedures can be used to validate and compare account IDs.

| Procedure                 | Description                                                                                                                                                                                                                   | Context |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `is_equal`                | Returns whether two account IDs are equal.<br/><br/>**Inputs:** `[account_id_suffix, account_id_prefix, other_account_id_suffix, other_account_id_prefix]`<br/>**Outputs:** `[is_id_equal]`                                  | Any     |
| `validate`                | Validates the provided account ID.<br/><br/>**Inputs:** `[account_id_suffix, account_id_prefix]`<br/>**Outputs:** `[]`                                                                                                       | Any     |
| `shape_suffix`            | Shapes a digest suffix into an account ID suffix by clearing the lower 8 bits.<br/><br/>**Inputs:** `[seed_digest_suffix]`<br/>**Outputs:** `[account_id_suffix]`                                                            | Any     |

## Active account Procedures (`miden::protocol::active_account`)

Active account procedures can be used to read from storage, fetch or compute commitments or obtain other internal data of the active account. 

| Procedure                        | Description                   | Context                       |
| -------------------------------- | ----------------------------- | ----------------------------- |
| `get_id`                         | Returns the ID of the active account.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[account_id_suffix, account_id_prefix]`                                                                                | Any              |
| `get_nonce`                      | Returns the nonce of the active account. Always returns the initial nonce as it can only be incremented in auth procedures.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[nonce]`                         | Account          |
| `get_code_commitment`            | Gets the account code commitment of the active account.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[CODE_COMMITMENT]`                                                                                   | Account          |
| `compute_storage_commitment`     | Computes the latest account storage commitment of the active account.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[STORAGE_COMMITMENT]`                                                                  | Account          |
| `get_item`                       | Gets an item from the account storage.<br/><br/>**Inputs:** `[slot_id_suffix, slot_id_prefix]`<br/>**Outputs:** `[VALUE]`                                                                                                          | Account          |
| `get_map_item`                   | Returns the VALUE located under the specified KEY within the map contained in the given account storage slot.<br/><br/>**Inputs:** `[slot_id_suffix, slot_id_prefix, KEY]`<br/>**Outputs:** `[VALUE]`                              | Account          |
| `get_asset`                      | Returns the asset associated with the provided asset ID in the active account's vault.<br/><br/>**Inputs:** `[ASSET_ID]`<br/>**Outputs:** `[ASSET_VALUE]` | Account          |
| `has_asset`                      | Returns a boolean indicating whether the asset with the provided asset ID is present in the active account's vault.<br/><br/>**Inputs:** `[ASSET_ID]`<br/>**Outputs:** `[has_asset]`                       | Account          |
| `get_vault_root`                 | Returns the vault root of the active account.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[VAULT_ROOT]`                                                                                                  | Account          |
| `get_num_procedures`             | Returns the number of procedures in the active account.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[num_procedures]`                                                                                     | Account          |
| `get_procedure_root`             | Returns the procedure root for the procedure at the specified index.<br/><br/>**Inputs:** `[index]`<br/>**Outputs:** `[PROC_ROOT]`                                                                         | Account          |
| `has_procedure`                  | Returns the binary flag indicating whether the procedure with the provided root is available on the active account.<br/><br/>**Inputs:** `[PROC_ROOT]`<br/>**Outputs:** `[is_procedure_available]`                           | Account          |

## Native account Procedures (`miden::protocol::native_account`)

Native account procedures can be used to write to storage, add or remove assets from the vault and compute the state and delta commitments of the native account. They also expose the initial (beginning-of-transaction) state of the native account.

Notice that the initial-state getters can only be executed against the native account: invoking them against the foreign account (during FPI) panics. Foreign accounts are immutable, so in order to read their (initial) values, the corresponding getters from the `active_account` module should be used.

The asset getters (`get_asset`, `get_initial_asset` and `has_initial_asset`) are the exception: they always read the native account's vault, and a foreign account can call them for the assets it issued.

| Procedure                      | Description                    | Context                        |
| ------------------------------ | ------------------------------ | ------------------------------ |
| `get_id`                       | Returns the ID of the native account of the transaction.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[account_id_suffix, account_id_prefix]`                                                              | Any              |
| `incr_nonce`                   | Increments the nonce of the native account by one and returns the new nonce. Can only be called from auth procedures.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[final_nonce]`                                        | Auth             |
| `compute_commitment`           | Computes and returns the native account's current state commitment.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[ACCOUNT_COMMITMENT]` | Native & Account |
| `compute_delta_commitment`     | Computes the commitment to the native account's delta. Can only be called from auth procedures.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[DELTA_COMMITMENT]`                                           | Auth             |
| `has_state_changed`            | Returns whether the native account's current commitment differs from its initial commitment or a code or storage upgrade is pending. Unlike `compute_delta_commitment`, this can be called before the nonce is incremented.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[has_state_changed]` | Native & Account |
| `set_item`                     | Sets an item in the native account storage.<br/><br/>**Inputs:** `[slot_id_suffix, slot_id_prefix, VALUE]`<br/>**Outputs:** `[OLD_VALUE]`                                                                                                 | Native & Account |
| `set_map_item`                 | Sets VALUE under the specified KEY within the map contained in the given native account storage slot.<br/><br/>**Inputs:** `[slot_id_suffix, slot_id_prefix, KEY, VALUE]`<br/>**Outputs:** `[OLD_VALUE]`                | Native & Account |
| `add_asset`                    | Adds the specified asset to the vault. For fungible assets, returns the total after addition.<br/><br/>**Inputs:** `[ASSET_ID, ASSET_VALUE]`<br/>**Outputs:** `[ASSET_VALUE']`                                                  | Native & Account |
| `remove_asset`                 | Removes the specified asset from the vault and returns the remaining asset value.<br/><br/>**Inputs:** `[ASSET_ID, ASSET_VALUE]`<br/>**Outputs:** `[REMAINING_ASSET_VALUE]`                                                                                                     | Native & Account |
| `upgrade`                      | Initializes an upgrade of the native account's code and storage. The code upgrade removes, adds and replaces procedures, and the storage upgrade can create storage slots. The advice map provides `[REMOVED_ROOTS_COMMITMENT, ADDED_ROOTS_COMMITMENT, NEW_AUTH_ROOT]` under `CODE_UPGRADE_COMMITMENT` and each list of procedure roots under its commitment. The upgraded code must use the storage layout that the upgrade results in. Otherwise, the account can become unusable.<br/><br/>**Inputs:** `[CODE_UPGRADE_COMMITMENT, STORAGE_UPGRADE_COMMITMENT]`<br/>**Outputs:** `[]`                | Native & Account |
| `compute_code_upgrade_commitment` | Computes the commitment to a code upgrade, which `upgrade` takes as its `CODE_UPGRADE_COMMITMENT`, from the sequential hashes of the sorted removed and added procedure roots and the new auth procedure root (or the empty word).<br/><br/>**Inputs:** `[REMOVED_ROOTS_COMMITMENT, ADDED_ROOTS_COMMITMENT, NEW_AUTH_ROOT]`<br/>**Outputs:** `[CODE_UPGRADE_COMMITMENT]` | Any |
| `get_upgrade_commitments`     | Returns the commitments to the pending code and storage upgrades of the native account. Each is the empty word if no such upgrade is pending.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[NEW_CODE_COMMITMENT, STORAGE_UPGRADE_COMMITMENT]`                | Native & Account |
| `get_initial_commitment`       | Returns the native account commitment at the beginning of the transaction.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[INIT_COMMITMENT]`                                                                 | Native & Account |
| `get_initial_storage_commitment` | Returns the storage commitment of the native account at the beginning of the transaction.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[INIT_STORAGE_COMMITMENT]`                                          | Native & Account |
| `get_initial_item`             | Gets the initial item from the native account storage slot as it was at the beginning of the transaction.<br/><br/>**Inputs:** `[slot_id_suffix, slot_id_prefix]`<br/>**Outputs:** `[VALUE]`                                              | Native & Account |
| `get_initial_map_item`         | Gets the initial VALUE from the native account storage map as it was at the beginning of the transaction.<br/><br/>**Inputs:** `[slot_id_suffix, slot_id_prefix, KEY]`<br/>**Outputs:** `[VALUE]`                                         | Native & Account |
| `get_asset`                    | Returns the asset associated with the provided asset ID in the native account's vault. A foreign account can only read assets it issued.<br/><br/>**Inputs:** `[ASSET_ID]`<br/>**Outputs:** `[ASSET_VALUE]` | Account          |
| `get_initial_asset`            | Returns the asset associated with the provided asset ID in the native account's vault at the beginning of the transaction. A foreign account can only read assets it issued.<br/><br/>**Inputs:** `[ASSET_ID]`<br/>**Outputs:** `[ASSET_VALUE]` | Account          |
| `has_initial_asset`            | Returns a boolean indicating whether the native account's vault contained an asset with the provided asset ID at the beginning of the transaction. A foreign account can only check assets it issued.<br/><br/>**Inputs:** `[ASSET_ID]`<br/>**Outputs:** `[has_asset]` | Account          |
| `get_initial_vault_root`       | Returns the vault root of the native account at the beginning of the transaction.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[INIT_VAULT_ROOT]`                                                          | Native & Account |
| `was_procedure_called`         | Returns 1 if a native account procedure was called during transaction execution, and 0 otherwise. Call tracking is suppressed while the epilogue runs the authentication procedure, so procedures it invokes are not recorded as called (`was_procedure_called`-based policies must exclude the auth procedure itself).<br/><br/>**Inputs:** `[PROC_ROOT]`<br/>**Outputs:** `[was_called]`                                                     | Native & Account |

## Active Note Procedures (`miden::protocol::active_note`)

Active note procedures can be used to fetch data from the note that is currently being processed by the transaction kernel.

| Procedure               | Description                                                                                                                                                     | Context |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `get_initial_assets`    | Writes the initial [assets](note.md#assets) of the active note, i.e. the assets the note was created with, into memory starting at the specified address. Unaffected by asset removal.<br/><br/>**Inputs:** `[dest_ptr]`<br/>**Outputs:** `[num_assets]` | Note    |
| `get_initial_assets_info` | Returns the initial [assets](note.md#assets) information of the active note, i.e. the assets the note was created with. Unaffected by asset removal.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[ASSETS_COMMITMENT, num_assets]` | Note    |
| `get_initial_num_assets` | Returns the number of [assets](note.md#assets) the active note was created with. Unaffected by asset removal.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[num_assets]` | Note    |
| `get_asset`             | Returns the [asset](note.md#assets) at the specified index in the active note as it currently is; a removed asset is returned as two empty words.<br/><br/>**Inputs:** `[asset_index]`<br/>**Outputs:** `[ASSET_ID, ASSET_VALUE]` | Note    |
| `remove_asset`          | Removes an [asset](note.md#assets) from the active note and returns the value remaining in the note, which is the empty word if the entire asset was removed.<br/><br/>**Inputs:** `[ASSET_ID, ASSET_VALUE]`<br/>**Outputs:** `[FINAL_ASSET_VALUE]` | Note    |
| `remove_all_assets`     | Removes all remaining [assets](note.md#assets) from the active note and writes them into memory starting at the specified address.<br/><br/>**Inputs:** `[dest_ptr]`<br/>**Outputs:** `[num_assets]` | Note    |
| `get_recipient`         | Returns the [recipient](note.md#note-recipient-restricting-consumption) of the active note.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[RECIPIENT]`                                                              | Note    |
| `get_storage_info`       | Returns the [inputs](note.md#storage) commitment and length of the active note without loading the storage itself.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[NOTE_STORAGE_COMMITMENT, num_storage_items]` | Note    |
| `get_storage`            | Writes the note's [inputs](note.md#storage) to the specified memory address.<br/><br/>**Inputs:** `[dest_ptr]`<br/>**Outputs:** `[num_storage_items, dest_ptr]`                           | Note    |
| `get_bounded_storage`    | Writes the note's [inputs](note.md#storage) to the specified memory address, provided the note carries at most the specified number of items. Rejects a longer note before its storage is loaded.<br/><br/>**Inputs:** `[dest_ptr, max_num_storage_items]`<br/>**Outputs:** `[num_storage_items]` | Note    |
| `get_metadata`          | Returns the [metadata](note.md#metadata) of the active note.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[METADATA]`                                                              | Note    |
| `get_sender`            | Returns the sender of the active note.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[sender_id_suffix, sender_id_prefix]`                                        | Note    |
| `get_serial_number`     | Returns the [serial number](note.md#serial-number) of the active note.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[SERIAL_NUMBER]`                                                      | Note    |
| `get_note_id`           | Returns the ID of the active note, cached by the transaction prologue.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[NOTE_ID]`                                                      | Note    |
| `get_script_root`       | Returns the [script root](note.md#script) of the active note.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[SCRIPT_ROOT]`                                                          | Note    |
| `get_attachments_commitment` | Returns the commitment over all attachments of the active note.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[ATTACHMENTS_COMMITMENT]` | Note    |
| `write_attachment_commitments_to_memory` | Writes the attachment commitments of the active note to the specified memory address.<br/><br/>**Inputs:** `[dest_ptr]`<br/>**Outputs:** `[num_attachments]` | Note    |
| `write_attachment_to_memory` | Writes the attachment with the provided index from the active note to the specified memory address.<br/><br/>**Inputs:** `[dest_ptr, attachment_idx]`<br/>**Outputs:** `[num_words]` | Note    |
| `find_attachment`       | Searches the metadata of the active note for the specified attachment scheme and returns the index of the first matching slot.<br/><br/>**Inputs:** `[attachment_scheme]`<br/>**Outputs:** `[is_found, attachment_idx]` | Note    |

## Input Note Procedures (`miden::protocol::input_note`)

Input note procedures can be used to fetch data on input notes consumed by the transaction.

| Procedure           | Description                                                                                                                                                                                                                    | Context |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------- |
| `get_initial_assets` | Writes the initial [assets](note.md#assets) of the input note with the specified index, i.e. the assets the note was created with, into memory starting at the specified address. Unaffected by asset removal.<br/><br/>**Inputs:** `[dest_ptr, note_idx]`<br/>**Outputs:** `[num_assets]` | Any     |
| `get_initial_assets_info` | Returns the initial [assets](note.md#assets) information of the input note with the specified index, i.e. the assets the note was created with. Unaffected by asset removal.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[ASSETS_COMMITMENT, num_assets]` | Any     |
| `get_initial_num_assets` | Returns the number of [assets](note.md#assets) the input note with the specified index was created with. Unaffected by asset removal.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[num_assets]` | Any     |
| `get_asset`         | Returns the [asset](note.md#assets) at the specified index in the input note with the specified index as it currently is; a removed asset is returned as two empty words.<br/><br/>**Inputs:** `[asset_index, note_idx]`<br/>**Outputs:** `[ASSET_ID, ASSET_VALUE]` | Any     |
| `remove_asset`      | Removes an [asset](note.md#assets) from the input note with the specified index and returns the value remaining in the note, which is the empty word if the entire asset was removed.<br/><br/>**Inputs:** `[ASSET_ID, ASSET_VALUE, note_idx]`<br/>**Outputs:** `[FINAL_ASSET_VALUE]` | Native & Account |
| `remove_all_assets` | Removes all remaining [assets](note.md#assets) from the input note with the specified index and writes them into memory starting at the specified address.<br/><br/>**Inputs:** `[dest_ptr, note_idx]`<br/>**Outputs:** `[num_assets]` | Native & Account |
| `get_recipient`     | Returns the [recipient](note.md#note-recipient-restricting-consumption) of the input note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[RECIPIENT]`                                            | Any     |
| `get_metadata`      | Returns the [metadata](note.md#metadata) of the input note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[METADATA]`                                                                            | Any     |
| `get_sender`        | Returns the sender of the input note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[sender_id_suffix, sender_id_prefix]`                                                                      | Any     |
| `get_storage_info`   | Returns the [inputs](note.md#storage) commitment and length of the input note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[NOTE_STORAGE_COMMITMENT, num_storage_items]`                                | Any     |
| `get_script_root`   | Returns the [script root](note.md#script) of the input note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[SCRIPT_ROOT]`                                                                        | Any     |
| `get_serial_number` | Returns the [serial number](note.md#serial-number) of the input note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[SERIAL_NUMBER]`                                                             | Any     |
| `get_note_id`       | Returns the ID of the input note with the specified index, cached by the transaction prologue.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[NOTE_ID]`                                                                   | Any     |
| `find_note`         | Finds an input note by ID using a host-provided index hint. A reported match is authenticated against the ID cached by the transaction prologue; a reported miss is validated by scanning all input notes.<br/><br/>**Inputs:** `[NOTE_ID]`<br/>**Outputs:** `[is_found, note_idx]` | Any     |
| `get_attachments_commitment` | Returns the commitment over all attachments of the input note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[ATTACHMENTS_COMMITMENT]` | Any     |
| `write_attachment_commitments_to_memory` | Writes the attachment commitments of the input note with the specified index to the specified memory address.<br/><br/>**Inputs:** `[dest_ptr, note_idx]`<br/>**Outputs:** `[num_attachments]` | Any     |
| `write_attachment_to_memory` | Writes the attachment with the provided index from the input note with the specified index to the specified memory address.<br/><br/>**Inputs:** `[dest_ptr, attachment_idx, note_idx]`<br/>**Outputs:** `[num_words]` | Any     |
| `find_attachment`   | Searches the metadata of the input note for the specified attachment scheme and returns the index of the first matching slot.<br/><br/>**Inputs:** `[attachment_scheme, note_idx]`<br/>**Outputs:** `[is_found, attachment_idx]` | Any     |

## Output Note Procedures (`miden::protocol::output_note`)

Output note procedures can be used to fetch data on output notes created by the transaction.

| Procedure         | Description                                                                                                                                                                                                      | Context          |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `create`          | Creates a new output note and returns its index.<br/><br/>**Inputs:** `[tag, note_type, RECIPIENT]`<br/>**Outputs:** `[note_idx]`                                                           | Native & Account |
| `get_assets_info` | Returns the information about assets in the output note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[ASSETS_COMMITMENT, num_assets]`                                         | Any              |
| `get_assets`      | Writes the assets of the output note with the specified index into memory starting at the specified address.<br/><br/>**Inputs:** `[dest_ptr, note_idx]`<br/>**Outputs:** `[num_assets]` | Any              |
| `seal`           | Invokes the `on_before_note_sealed` callback of each distinct faucet with callbacks enabled among an existing output note's assets, appending the attachments each callback returns, and then prevents further asset and attachment changes to the note for the rest of the transaction. Every output note must be sealed before the transaction ends. Sealing is idempotent.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[]` | Native           |
| `is_sealed`      | Returns whether the specified output note is sealed against asset and attachment changes.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[is_sealed]` | Any              |
| `add_asset`       | Adds the asset to the output note specified by the index.<br/><br/>**Inputs:** `[ASSET_ID, ASSET_VALUE, note_idx]`<br/>**Outputs:** `[]`                                                                        | Native           |
| `add_attachment`  | Adds an attachment to the note specified by the index. There must be an advice map entry for ATTACHMENT_COMMITMENT that maps to the raw attachment elements.<br/><br/>**Inputs:**<br/>`Operand Stack: [attachment_scheme, ATTACHMENT_COMMITMENT, note_idx]`<br/>`Advice map: { ATTACHMENT_COMMITMENT: [[ATTACHMENT_ELEMENTS]] }`<br/>**Outputs:** `[]`                                                                        | Native           |
| `add_word_attachment` | Adds a single-word attachment to the note specified by the note index. Hashes the raw attachment word to produce the commitment, inserts the raw elements into the advice map, then delegates to `add_attachment`.<br/><br/>**Inputs:** `[attachment_scheme, ATTACHMENT, note_idx]`<br/>**Outputs:** `[]`                             | Native           |
| `add_attachment_from_memory` | Adds a multi-word attachment to the note specified by the note index. Hashes the raw attachment words to produce the commitment, inserts the raw elements into the advice map, then delegates to `add_attachment`.<br/><br/>**Inputs:** `[attachment_scheme, num_words, attachment_ptr, note_idx]`<br/>**Outputs:** `[]`                             | Native           |
| `single_attachment_list` | Returns the attachment list that holds the provided attachment, as an `on_before_note_sealed` callback returns it, and inserts the list into the advice map. Scheme 0 with the empty word as commitment returns no attachment, `[0, EMPTY_WORD]`.<br/><br/>**Inputs:** `[attachment_scheme, ATTACHMENT_COMMITMENT]`<br/>**Outputs:** `[num_attachments, ATTACHMENT_LIST_COMMITMENT]` | Any              |
| `attachment_list_from_memory` | Returns the attachment list held in memory, two words `[attachment_scheme, 0, 0, 0, ATTACHMENT_COMMITMENT]` per attachment, as an `on_before_note_sealed` callback returns it, and inserts the list into the advice map.<br/><br/>**Inputs:** `[num_attachments, attachment_list_ptr]`<br/>**Outputs:** `[num_attachments, ATTACHMENT_LIST_COMMITMENT]` | Any              |
| `get_attachments_commitment` | Returns the commitment over all attachments of the output note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[ATTACHMENTS_COMMITMENT]` | Any              |
| `write_attachment_commitments_to_memory` | Writes the attachment commitments of the output note with the specified index to the specified memory address.<br/><br/>**Inputs:** `[dest_ptr, note_idx]`<br/>**Outputs:** `[num_attachments]` | Any              |
| `write_attachment_to_memory` | Writes the attachment with the provided index from the output note with the specified index to the specified memory address.<br/><br/>**Inputs:** `[dest_ptr, attachment_idx, note_idx]`<br/>**Outputs:** `[num_words]` | Any              |
| `find_attachment` | Searches the metadata of the output note for the specified attachment scheme and returns the index of the first matching slot.<br/><br/>**Inputs:** `[attachment_scheme, note_idx]`<br/>**Outputs:** `[is_found, attachment_idx]` | Any              |
| `get_recipient`   | Returns the [recipient](note#note-recipient-restricting-consumption) of the output note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[RECIPIENT]`                             | Any              |
| `get_metadata`    | Returns the [metadata](note#metadata) of the output note with the specified index.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[METADATA]`                                                             | Any              |
| `compute_note_id` | Computes the ID of a fully constructed output note from its metadata, attachments, recipient, and assets commitments.<br/><br/>**Inputs:** `[note_idx]`<br/>**Outputs:** `[NOTE_ID]` | Any              |

## Note Utility Procedures (`miden::protocol::note`)

Note utility procedures can be used to compute the required utility data or write note data to memory.

| Procedure                   | Description                                                                                                                                                                                                             | Context |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `compute_storage_commitment` | Computes the commitment to the output note storage starting at the specified memory address.<br/><br/>**Inputs:** `[storage_ptr, num_storage_items]`<br/>**Outputs:** `[STORAGE_COMMITMENT]`                                      | Any     |
| `write_assets_to_memory`    | Writes the assets data stored in the advice map to the memory specified by the provided destination pointer.<br/><br/>**Inputs:** `[ASSETS_COMMITMENT, num_assets, dest_ptr]`<br/>**Outputs:** `[num_assets, dest_ptr]` | Any     |
| `write_attachments_to_memory` | Writes the attachment commitments stored in the advice map to the memory specified by the provided destination pointer.<br/><br/>**Inputs:**<br/>`Operand Stack: [ATTACHMENTS_COMMITMENT, dest_ptr]`<br/>`Advice map: { ATTACHMENTS_COMMITMENT: [[ATTACHMENT_COMMITMENT]] }`<br/>**Outputs:** `[num_attachments]` | Any     |
| `write_attachment_to_memory` | Writes a single attachment's data stored in the advice map to the memory specified by the provided destination pointer.<br/><br/>**Inputs:**<br/>`Operand Stack: [ATTACHMENT_COMMITMENT, dest_ptr]`<br/>`Advice map: { ATTACHMENT_COMMITMENT: [[ATTACHMENT_ELEMENTS]] }`<br/>**Outputs:** `[num_words]` | Any     |
| `write_indexed_attachment_to_memory` | Writes the attachment with the provided index from the provided attachment commitments to the specified memory address.<br/><br/>**Inputs:** `[num_attachments, attachment_commitments_ptr, attachment_idx, dest_ptr]`<br/>**Outputs:** `[num_words]` | Any     |
| `find_attachment_idx` | Searches the metadata for the specified attachment scheme and returns the index of the first matching slot.<br/><br/>**Inputs:** `[attachment_scheme, METADATA]`<br/>**Outputs:** `[is_found, attachment_idx]` | Any     |
| `compute_recipient`         | Returns the `RECIPIENT` for a specified `SERIAL_NUM`, `SCRIPT_ROOT`, and storage commitment.<br/><br/>**Inputs:** `[SERIAL_NUM, SCRIPT_ROOT, STORAGE_COMMITMENT]`<br/>**Outputs:** `[RECIPIENT]`                              | Any     |
| `compute_and_store_recipient` | Computes the recipient from note storage, script root, and serial number, and stores the recipient preimages in advice inputs.<br/><br/>**Inputs:** `[storage_ptr, num_storage_items, SERIAL_NUM, SCRIPT_ROOT]`<br/>**Outputs:** `[RECIPIENT]` | Any     |
| `metadata_into_sender` | Extracts the sender ID from the provided metadata word.<br/><br/>**Inputs:** `[METADATA]`<br/>**Outputs:** `[sender_id_suffix, sender_id_prefix]` | Any     |
| `metadata_into_attachment_schemes` | Extracts the attachment schemes from the provided metadata.<br/><br/>**Inputs:** `[METADATA]`<br/>**Outputs:** `[attachment_0_scheme, attachment_1_scheme, attachment_2_scheme, attachment_3_scheme]` | Any     |
| `metadata_into_note_type` | Extracts the note type from the provided metadata. The note type is encoded as a single bit (0 = Private, 1 = Public).<br/><br/>**Inputs:** `[METADATA]`<br/>**Outputs:** `[note_type]` | Any     |

## Transaction Procedures (`miden::protocol::tx`)

Transaction procedures manage transaction-level operations including note creation, context switching, and reading transaction metadata.

| Procedure                       | Description                                                                                                                                                                                                    | Context |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `get_reference_block_number`    | Returns the block number of the transaction reference block.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[num]`                                                                                                | Any     |
| `get_reference_block_commitment` | Returns the block commitment of the transaction reference block.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[BLOCK_COMMITMENT]`                                                                              | Any     |
| `get_block_commitment`          | Returns the commitment of the block with the provided block number, which must not exceed the reference block number.<br/><br/>**Inputs:** `[block_number]`<br/>**Outputs:** `[BLOCK_COMMITMENT]`              | Any     |
| `get_block_timestamp`           | Returns the timestamp of the reference block for this transaction.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[timestamp]`                                                                                    | Any     |
| `get_input_notes_commitment`    | Returns the input notes commitment hash.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[INPUT_NOTES_COMMITMENT]`                                                                                                 | Any     |
| `get_output_notes_commitment`   | Returns the output notes commitment hash.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[OUTPUT_NOTES_COMMITMENT]`                                                                                               | Any     |
| `get_num_input_notes`           | Returns the total number of input notes consumed by this transaction.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[num_input_notes]`                                                                           | Any     |
| `get_num_output_notes`          | Returns the current number of output notes created in this transaction.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[num_output_notes]`                                                                        | Any     |
| `execute_foreign_procedure`     | Executes the provided procedure against the foreign account. Values read from the foreign account are authenticated for the transaction reference block, not for the inclusion block.<br/><br/>**Inputs:** `[foreign_account_id_suffix, foreign_account_id_prefix, FOREIGN_PROC_ROOT, <inputs>, pad(n)]`<br/>**Outputs:** `[<outputs>]` | Any     |
| `get_expiration_block_delta`    | Returns the expiration delta, or 0 if not set.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[block_height_delta]`                                                                                               | Any     |
| `update_expiration_block_delta` | Updates the expiration delta.<br/><br/>**Inputs:** `[block_height_delta]`<br/>**Outputs:** `[]`                                                                                                                | Any     |
| `compute_fee`                   | Computes the fee required for the current transaction.<br/><br/>**Inputs:** `[num_extra_cycles, EXCLUDE_NOTES_COMMITMENT]`<br/>**Outputs:** `[fee_amount]`                                                                                                    | Any     |
| `get_fee_asset_id`              | Returns the ID of the asset that fees are paid in.<br/><br/>**Inputs:** `[]`<br/>**Outputs:** `[FEE_ASSET_ID]`                                                                                                 | Any     |
| `add_log`                       | Emits a transaction log from the active authenticated account. The advice map must contain the content under its commitment.<br/><br/>**Inputs:** `[topic_suffix, topic_prefix, CONTENT_COMMITMENT]`<br/>**Outputs:** `[]` | Account |
| `add_log_from_memory`           | Emits a transaction log from content in memory, computing its commitment and inserting the content into the advice map.<br/><br/>**Inputs:** `[topic_suffix, topic_prefix, num_words, content_ptr]`<br/>**Outputs:** `[]` | Account |

### Foreign procedure invocation and expiration

`execute_foreign_procedure` reads the foreign account's state at the transaction reference block, which is chosen by the executor. The foreign account commitment is not a transaction public input and is not revalidated against the foreign account's current on-chain state at inclusion, so a foreign read may be outdated.

Any FPI-callable procedure that reads mutable, security-sensitive state must set an expiration delta in the execution path that reads that state. For the full rule and rationale, see [Foreign procedure invocation (FPI) and expiration](transaction#foreign-procedure-invocation-fpi-and-expiration).

## Faucet Procedures (`miden::protocol::faucet`)

Faucet procedures allow reading and writing to faucet accounts to mint and burn assets.

| Procedure                      | Description                                                                                                                                                                | Context                   |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| `mint`                         | Mint an asset from the faucet the transaction is being executed against.<br/><br/>**Inputs:** `[ASSET_ID, ASSET_VALUE]`<br/>**Outputs:** `[]`                                         | Native & Account & Faucet |
| `burn`                         | Burn an asset from the faucet the transaction is being executed against.<br/><br/>**Inputs:** `[ASSET_ID, ASSET_VALUE]`<br/>**Outputs:** `[]`                                         | Native & Account & Faucet |

## Asset Procedures (`miden::protocol::asset`)

Asset procedures provide utilities for creating fungible and non-fungible assets.

| Procedure                  | Description                                                                                                                                                          | Context |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `create_fungible_asset`     | Builds a fungible asset for the specified fungible faucet and amount.<br/><br/>**Inputs:** `[faucet_id_suffix, faucet_id_prefix, amount]`<br/>**Outputs:** `[ASSET_ID, ASSET_VALUE]` | Any     |

## Encryption Procedures (`miden::protocol::ies::ecgfp5_eidos`)

Encryption procedures encrypt data to an EcGFp5 public key with the EcGFp5/Eidos integrated encryption scheme. The host derives the ephemeral secret of each encryption from the IES seal seed in the transaction arguments, the index of the request in the transaction, the public key, the context and the plaintext. Use a fresh seed for every transaction and reuse it only to re-execute or prove that same transaction, which reproduces its envelopes if the execution makes the same seal requests in the same order. With a reused seed, the same request index, public key, context and plaintext give the same secret in any transaction, so never reuse a seed for a different transaction. Anyone who knows the seed can check guesses of the encrypted plaintexts. A transaction can make at most 512 seal requests (`MAX_IES_SEAL_REQUESTS_PER_TX`).

| Procedure | Description | Context |
| --------- | ----------- | ------- |
| `seal`    | Encrypts the plaintext to the public key and writes the envelope `[ephemeral_public_key(5), auth_tag(2), plaintext_len, ciphertext(2*plaintext_len)]` to `envelope_ptr`, where `ephemeral_public_key` is the sender's ephemeral public key `R = rG` and `auth_tag` is the AEAD authentication tag. The context is authenticated but not encrypted.<br/><br/>**Inputs:** `[public_key(5), plaintext_ptr, plaintext_len, context_ptr, context_len, envelope_ptr]`<br/>**Outputs:** `[]` | Any     |
