use alloc::string::String;
use alloc::vec::Vec;

use miden_protocol::WORD_SIZE;
use miden_protocol::account::AccountId;
use miden_protocol::asset::Asset;
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::note::{Note, NoteType};
use miden_standards::code_builder::CodeBuilder;
use miden_standards::testing::note::NoteBuilder;
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

// CONSTANTS
// ================================================================================================

/// The default expiration delta of `miden::standards::expiration`, which standard procedures that
/// read mutable account state through FPI apply to the transaction.
pub const DEFAULT_EXPIRATION_BLOCK_DELTA: u32 = 20;

/// The memory address to which the script of a `SPAWN` note writes the words of an attachment.
const ATTACHMENT_PTR: usize = 0;

// HELPER MACROS
// ================================================================================================

/// Asserts that a `Result<_, ExecError>` failed as expected.
///
/// Two forms:
/// - `..., matches <pat> [if <guard>]` — matches the inner `ProcessorError` against `<pat>`. Use
///   this for variants other than `FailedAssertion`, or to assert on a specific `err_code`.
/// - `..., $expected` — delegates to `MasmError::matches_execution_error` (e.g. a `MasmError` error
///   code).
#[macro_export]
macro_rules! assert_execution_error {
    ($execution_result:expr, matches $pat:pat $(if $guard:expr)? $(,)?) => {
        match $execution_result {
            Err($crate::ExecError(actual)) => match actual.into_kind() {
                $pat $(if $guard)? => {},
                actual => ::core::panic!(
                    "Execution error did not match:\nexpected: {}\nactual: {}",
                    ::core::stringify!($pat),
                    actual,
                ),
            },
            Ok(_) => ::core::panic!(
                "Execution was unexpectedly successful\nexpected error: {}",
                ::core::stringify!($pat),
            ),
        }
    };

    ($execution_result:expr, $expected:expr $(,)?) => {
        match $execution_result {
            Err($crate::ExecError(actual)) => {
                if !$expected.matches_execution_error(&actual) {
                    ::core::panic!(
                        "Execution error did not match:\nexpected: {}\nactual: {}",
                        $expected,
                        actual,
                    );
                }
            },
            Ok(_) => ::core::panic!(
                "Execution was unexpectedly successful\nexpected error: {}",
                $expected,
            ),
        }
    };
}

/// Same as [`assert_execution_error!`], but for `TransactionExecutorError`.
/// The `matches` and `$expected` arms unwrap
/// `TransactionProgramExecutionFailed(_)` and match against the inner
/// `ProcessorError`.
#[macro_export]
macro_rules! assert_transaction_executor_error {
    ($execution_result:expr, matches $pat:pat $(if $guard:expr)? $(,)?) => {
        match $execution_result {
            Err(miden_tx::TransactionExecutorError::TransactionProgramExecutionFailed(actual)) => {
                match actual.into_kind() {
                    $pat $(if $guard)? => {},
                    actual => ::core::panic!(
                        "Execution error did not match:\nexpected: {}\nactual: {}",
                        ::core::stringify!($pat),
                        actual,
                    ),
                }
            },
            Ok(_) => ::core::panic!(
                "Execution was unexpectedly successful\nexpected error: {}",
                ::core::stringify!($pat),
            ),
            Err(err) => ::core::panic!(
                "Execution error did not match:\nexpected: {}\nactual: {}",
                ::core::stringify!($pat),
                err,
            ),
        }
    };

    ($execution_result:expr, $expected:expr $(,)?) => {
        match $execution_result {
            Err(miden_tx::TransactionExecutorError::TransactionProgramExecutionFailed(actual)) => {
                if !$expected.matches_execution_error(&actual) {
                    ::core::panic!(
                        "Execution error did not match:\nexpected: {}\nactual: {}",
                        $expected,
                        actual,
                    );
                }
            },
            Ok(_) => ::core::panic!(
                "Execution was unexpectedly successful\nexpected error: {}",
                $expected,
            ),
            Err(err) => ::core::panic!(
                "Execution error did not match:\nexpected: {}\nactual: {}",
                $expected,
                err,
            ),
        }
    };
}

// HELPER NOTES
// ================================================================================================

/// Creates a public `P2ANY` note.
///
/// A `P2ANY` note carries `assets` and a script that moves the assets into the executing account's
/// vault.
///
/// The created note does not require authentication and can be consumed by any account.
pub fn create_public_p2any_note(
    sender: AccountId,
    assets: impl IntoIterator<Item = Asset>,
) -> Note {
    let mut rng = EidosRandomCoin::new(Default::default());
    create_p2any_note(sender, NoteType::Public, assets, &mut rng)
}

/// Creates a `P2ANY` note.
///
/// A `P2ANY` note carries `assets` and a script that moves the assets into the executing account's
/// vault.
///
/// The created note does not require authentication and can be consumed by any account.
pub fn create_p2any_note(
    sender: AccountId,
    note_type: NoteType,
    assets: impl IntoIterator<Item = Asset>,
    rng: &mut EidosRandomCoin,
) -> Note {
    let serial_number = rng.random();
    let assets: Vec<_> = assets.into_iter().collect();
    let mut code_body = String::new();
    for asset_idx in 0..assets.len() {
        code_body.push_str(&format!(
            "
                # => [dest_ptr]

                # current_asset_ptr = dest_ptr + ASSET_SIZE * asset_idx
                dup push.ASSET_SIZE mul.{asset_idx}
                # => [current_asset_ptr, dest_ptr]

                padw dup.4 add.ASSET_VALUE_MEMORY_OFFSET mem_loadw_le
                # => [ASSET_VALUE, current_asset_ptr, dest_ptr]

                padw movup.8 mem_loadw_le
                # => [ASSET_ID, ASSET_VALUE, current_asset_ptr, dest_ptr]

                padw padw swapdw
                # => [ASSET_ID, ASSET_VALUE, pad(12), dest_ptr]

                call.wallet::receive_asset
                # => [pad(16), dest_ptr]

                dropw dropw dropw dropw
                # => [dest_ptr]
                ",
        ));
    }
    code_body.push_str("dropw dropw dropw dropw");

    let code = format!(
        r#"
        use mock::account
        use miden::protocol::active_note
        use {{ASSET_SIZE, ASSET_VALUE_MEMORY_OFFSET}} from miden::protocol::asset
        use miden::standards::wallets::basic as wallet

        @note_script
        pub proc main
            # fetch pointer & number of assets
            push.0 exec.active_note::remove_all_assets     # [num_assets]

            # runtime-check we got the expected count
            push.{num_assets} assert_eq.err="unexpected number of assets"             # []

            push.0                                                       # [dest_ptr]

            {code_body}
            dropw dropw dropw dropw
        end
        "#,
        num_assets = assets.len(),
    );

    NoteBuilder::new(sender, SmallRng::from_seed([0; 32]))
        .add_assets(assets.iter().copied())
        .note_type(note_type)
        .serial_number(serial_number)
        .code(code)
        .dynamically_linked_packages(CodeBuilder::mock_packages())
        .build()
        .expect("generated note script should compile")
}

/// Creates a `SPAWN` note.
///
///  A `SPAWN` note contains a note script that creates all `output_notes` that get passed as a
///  parameter.
///
/// # Errors
///
/// Returns an error if:
/// - the sender account ID of the provided output notes is not consistent or does not match the
///   transaction's sender.
pub fn create_spawn_note<'note, I>(
    output_notes: impl IntoIterator<Item = &'note Note, IntoIter = I>,
) -> anyhow::Result<Note>
where
    I: ExactSizeIterator<Item = &'note Note>,
{
    let mut output_notes = output_notes.into_iter().peekable();
    if output_notes.len() == 0 {
        anyhow::bail!("at least one output note is needed to create a SPAWN note");
    }

    let sender_id = output_notes
        .peek()
        .expect("at least one output note should be present")
        .metadata()
        .sender();

    let note_code = note_script_that_creates_notes(sender_id, output_notes)?;

    let note = NoteBuilder::new(sender_id, SmallRng::from_rng(&mut rand::rng()))
        .code(note_code)
        .dynamically_linked_packages(CodeBuilder::mock_packages())
        .build()?;

    Ok(note)
}

/// Returns the code for a note that creates all notes in `output_notes`.
fn note_script_that_creates_notes<'note>(
    sender_id: AccountId,
    output_notes: impl Iterator<Item = &'note Note>,
) -> anyhow::Result<String> {
    let mut out = String::from("use miden::protocol::output_note\n\n@note_script\npub proc main\n");

    for (idx, note) in output_notes.into_iter().enumerate() {
        anyhow::ensure!(
            note.metadata().sender() == sender_id,
            "sender IDs of output notes passed to SPAWN note are inconsistent"
        );

        // Make sure that the transaction's native account matches the note sender.
        out.push_str(&format!(
            r#"exec.::miden::protocol::native_account::get_id
             # => [native_account_id_suffix, native_account_id_prefix]
             push.{sender_suffix} assert_eq.err="sender ID suffix does not match native account ID's suffix"
             # => [native_account_id_prefix]
             push.{sender_prefix} assert_eq.err="sender ID prefix does not match native account ID's prefix"
             # => []
        "#,
          sender_prefix = sender_id.prefix().as_felt(),
          sender_suffix = sender_id.suffix()
        ));

        if idx == 0 {
            out.push_str("padw padw\n");
        } else {
            out.push_str("dropw dropw dropw\n");
        }
        // Note creation must originate from the account context, so the note script delegates to
        // the mock account's `create_note` procedure (the consuming account is the mock account).
        out.push_str(&format!(
            "
            push.{recipient}
            push.{note_type}
            push.{tag}
            call.::mock::account::create_note
            # drop the 15 pad elements the account-procedure call convention leaves
            repeat.15 swap drop end\n",
            recipient = note.recipient().digest(),
            note_type = note.metadata().note_type() as u8,
            tag = note.metadata().tag(),
        ));

        for attachment in note.attachments().iter() {
            let attachment_scheme = attachment.attachment_scheme().as_u16();

            for (word_idx, word) in attachment.content().as_words().iter().enumerate() {
                out.push_str(&format!(
                    "
                      push.{word}
                      push.{word_ptr} mem_storew_le dropw
                      # => [note_idx]
                    ",
                    word_ptr = ATTACHMENT_PTR + word_idx * WORD_SIZE,
                ));
            }

            out.push_str(&format!(
                "
                      dup
                      push.{ATTACHMENT_PTR}
                      push.{num_words}
                      push.{attachment_scheme}
                      # => [attachment_scheme, num_words, attachment_ptr, note_idx, note_idx]
                      exec.output_note::add_attachment_from_memory
                      # => [note_idx]
                    ",
                num_words = attachment.num_words(),
            ));
        }

        for asset in note.assets().iter() {
            out.push_str(&format!(
                " dup
                  push.{ASSET_VALUE}
                  push.{ASSET_ID}
                  # => [ASSET_ID, ASSET_VALUE, note_idx, note_idx]
                  call.::miden::standards::wallets::basic::move_asset_to_note
                  # => [note_idx]
                ",
                ASSET_ID = asset.to_id_word(),
                ASSET_VALUE = asset.to_value_word(),
            ));
        }

        out.push_str(
            "dup exec.output_note::seal
            # => [note_idx]
            ",
        );
    }

    out.push_str("repeat.5 dropw end\nend");

    Ok(out)
}
