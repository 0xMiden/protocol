//! Tests for the [`miden_standards::account::policies::TokenRestrictionManager`] component, the
//! `TOKEN_RESTRICTION_CONFIG` standard note that dispatches its admin procedures, and the
//! [`miden_standards::account::policies::TokenRestrictionPolicy`] send policy.
//!
//! The tests of the component and the policies run against both ways a faucet's authority can
//! change restrictions (see [`Restrictor`]).

use miden_protocol::account::auth::AuthScheme;
use miden_protocol::account::{Account, AccountBuilder, AccountId, AccountType, StorageMapKey};
use miden_protocol::asset::{Asset, AssetClass, FungibleAsset, NonFungibleAsset, TokenSymbol};
use miden_protocol::errors::MasmError;
use miden_protocol::note::{Note, NoteAssets, NoteTag, NoteType, PartialNoteMetadata};
use miden_protocol::transaction::{ExecutedTransaction, RawOutputNote};
use miden_protocol::{Felt, Word};
use miden_standards::account::access::{Authority, Ownable2Step, Pausable};
use miden_standards::account::faucets::{AssetStatus, NonFungibleFaucet, TokenName};
use miden_standards::account::policies::{
    BurnPolicy,
    MintPolicy,
    ReceivePolicy,
    SendPolicy,
    TokenPolicyManager,
    TokenRestriction,
    TokenRestrictionManager,
    TokenRestrictionStorage,
};
use miden_standards::code_builder::CodeBuilder;
use miden_standards::errors::standards::{
    ERR_NFT_ALREADY_ISSUED,
    ERR_NFT_NOT_ISSUED,
    ERR_NOTE_ACTIVE_ACCOUNT_IS_NOT_NETWORK_TARGET_ACCOUNT,
    ERR_PAUSABLE_IS_PAUSED,
    ERR_SENDER_NOT_OWNER,
    ERR_TOKEN_RESTRICTION_CONFIG_NOTE_IS_NOT_PUBLIC,
    ERR_TOKEN_RESTRICTION_CONFIG_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
    ERR_TOKEN_RESTRICTION_CONFIG_UNKNOWN_VARIANT,
    ERR_TOKEN_RESTRICTION_CONFISCATE_TOKEN_IS_CONFISCATED,
    ERR_TOKEN_RESTRICTION_FREEZE_TOKEN_IS_RESTRICTED,
    ERR_TOKEN_RESTRICTION_POLICY_SENT_TOKEN_IS_RESTRICTED,
    ERR_TOKEN_RESTRICTION_UNFREEZE_TOKEN_IS_NOT_FROZEN,
};
use miden_standards::note::config::{
    ReplacementNote,
    TokenRestrictionConfig,
    TokenRestrictionConfigNote,
};
use miden_standards::note::{
    BurnNote,
    MintNote,
    MintNoteStorage,
    NetworkAccountTarget,
    NoteExecutionHint,
    P2idNote,
};
use miden_standards::testing::note::NoteBuilder;
use miden_testing::{AccountState, Auth, MockChain, assert_transaction_executor_error};
use miden_tx::TransactionExecutorError;
use rand::RngExt;
use rstest::rstest;

use super::rbac::test_account_id;
use crate::into_private_note;

// CONSTANTS
// ================================================================================================

/// Note storage variant of the token restriction config note that freezes a token.
const VARIANT_FREEZE: u32 = 0;

/// Note storage variant of the token restriction config note that confiscates a token.
const VARIANT_CONFISCATE: u32 = 2;

// HELPERS
// ================================================================================================

fn owner() -> AccountId {
    AccountId::mock_private(9)
}

/// How the faucet's authority changes the restrictions of its tokens.
#[derive(Debug, Clone, Copy)]
enum Restrictor {
    /// The faucet is gated by [`owner`] via `Authority::OwnerControlled` and consumes the owner's
    /// `TOKEN_RESTRICTION_CONFIG` notes, which anyone can execute, as for a network account.
    OwnerNotes,
    /// The faucet is gated by its own signature via `Authority::AuthControlled`, and its
    /// authority calls the `TokenRestrictionManager` procedures in transactions it signs.
    SignedCalls,
}

/// What to commit to the chain when building a [`TestFaucet`], so that later transactions can be
/// committed too.
#[derive(Default)]
struct Setup {
    /// Notes that the faucet or the holder consume later, returned by [`TestFaucet::new`].
    notes: Vec<Note>,
    /// Restriction changes that the faucet's authority applies later with
    /// [`TestFaucet::restrict_and_commit`].
    ///
    /// Only [`Restrictor::OwnerNotes`] needs them planned, for their config notes to be committed,
    /// but both restrictors require it so that a test runs unchanged against either.
    restrictions: Vec<TokenRestrictionConfig>,
}

impl Setup {
    /// Returns the setup that commits the given notes.
    fn notes(notes: Vec<Note>) -> Self {
        Self { notes, ..Default::default() }
    }

    /// Returns the setup that plans the given restriction changes.
    fn restrictions(restrictions: Vec<TokenRestrictionConfig>) -> Self {
        Self { restrictions, ..Default::default() }
    }
}

/// A non-fungible faucet carrying the [`TokenRestrictionManager`] component, gated as given by
/// its [`Restrictor`], and the token restriction send policy, on a mock chain with a
/// holder of its tokens.
struct TestFaucet {
    mock_chain: MockChain,
    faucet_id: AccountId,
    holder_id: AccountId,
    restrictor: Restrictor,
    /// The restriction changes planned at setup and not applied yet, each with the committed
    /// config note that applies it under [`Restrictor::OwnerNotes`].
    planned_restrictions: Vec<(TokenRestrictionConfig, Note)>,
}

impl TestFaucet {
    /// Builds the faucet with the token restriction send policy, and issues a token for
    /// each of the given seeds. The holder holds the issued tokens and [`foreign_asset`].
    ///
    /// The `setup` for the tokens and the holder ID is committed to the chain, so the faucet and
    /// the holder can consume its notes, and the faucet's authority can apply its restriction
    /// changes, in committed transactions.
    async fn new<const NUM_TOKENS: usize>(
        restrictor: Restrictor,
        seeds: [u32; NUM_TOKENS],
        setup: impl FnOnce(&[NonFungibleAsset; NUM_TOKENS], AccountId) -> anyhow::Result<Setup>,
    ) -> anyhow::Result<(Self, [NonFungibleAsset; NUM_TOKENS], Vec<Note>)> {
        let mut builder = MockChain::builder();
        let (auth, account_builder) = faucet_account_builder(restrictor)?;
        let faucet: Account =
            builder.add_account_from_builder(auth, account_builder, AccountState::Exists)?;

        let tokens = seeds.map(|seed| token(faucet.id(), seed));

        // the holder holds the tokens from the start, while the faucet issues them below
        let mut holder = builder.add_existing_mock_account(Auth::IncrNonce)?;
        for token in tokens {
            holder.vault_mut().add_asset(token.into())?;
        }
        holder.vault_mut().add_asset(foreign_asset())?;
        let holder_id = holder.id();
        builder.add_account(holder)?;
        let mint_notes = tokens
            .iter()
            .map(|token| mint_note(*token))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let Setup { notes: setup_notes, restrictions } = setup(&tokens, holder_id)?;
        let planned_restrictions = restrictions
            .into_iter()
            .map(|config| {
                let note = token_restriction_config_note(owner(), faucet.id(), config.clone())?;
                Ok((config, note))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let config_notes = planned_restrictions.iter().map(|(_, note)| note);
        for note in mint_notes.iter().chain(&setup_notes).chain(config_notes) {
            builder.add_output_note(RawOutputNote::Full(note.clone()));
        }

        let mut faucet = Self {
            mock_chain: builder.build()?,
            faucet_id: faucet.id(),
            holder_id,
            restrictor,
            planned_restrictions,
        };
        for note in mint_notes {
            faucet.consume_and_commit(note).await?;
        }

        Ok((faucet, tokens, setup_notes))
    }

    /// Executes a transaction in which the faucet consumes the unauthenticated `note`.
    async fn consume(
        &self,
        note: Note,
    ) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
        self.mock_chain.consume_notes(self.faucet_id, [note]).await
    }

    /// Executes a transaction in which the faucet consumes the committed `note`, and commits it.
    async fn consume_and_commit(&mut self, note: Note) -> anyhow::Result<ExecutedTransaction> {
        self.mock_chain.consume_notes_and_commit(self.faucet_id, [note]).await
    }

    /// Executes a transaction in which the holder moves the `tokens` from its vault to a new note.
    async fn send(
        &self,
        tokens: &[NonFungibleAsset],
    ) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
        let assets: Vec<Asset> = tokens.iter().copied().map(Asset::from).collect();
        self.send_assets(&assets).await
    }

    /// Executes a transaction in which the holder moves the `assets` from its vault to a new note,
    /// in the given order.
    ///
    /// Sealing the note invokes the faucet's send policy, so the faucet is a foreign account of
    /// the transaction.
    async fn send_assets(
        &self,
        assets: &[Asset],
    ) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
        let move_tokens: String = assets
            .iter()
            .map(|asset| {
                format!(
                    "push.{} push.{} dup.8 movdn.8 exec.util::move_asset_to_note\n",
                    asset.to_value_word(),
                    asset.to_id_word()
                )
            })
            .collect();
        let tx_script = CodeBuilder::with_mock_packages().compile_tx_script(format!(
            "
            use miden::protocol::output_note
            use mock::util

            @transaction_script
            pub proc main
                exec.util::create_default_note
                # => [note_idx]

                {move_tokens}
                # => [note_idx]

                exec.output_note::seal
                # => []
            end
            "
        ))?;

        Ok(self
            .mock_chain
            .build_transaction(self.holder_id)
            .tx_script(tx_script)
            .foreign_accounts(vec![self.mock_chain.get_foreign_account_inputs(self.faucet_id)?])
            .build()?
            .execute()
            .await)
    }

    /// Executes a transaction in which the holder consumes the committed `note`, and commits it.
    async fn receive(&mut self, note: Note) -> anyhow::Result<()> {
        let tx = self
            .mock_chain
            .build_transaction(self.holder_id)
            .authenticated_input_notes([note])
            .foreign_accounts(vec![self.mock_chain.get_foreign_account_inputs(self.faucet_id)?])
            .build()?
            .execute()
            .await?;
        self.mock_chain.add_pending_executed_transaction(&tx)?;
        self.mock_chain.prove_next_block()?;
        Ok(())
    }

    /// Executes a transaction in which the faucet's authority applies `config`, as given by the
    /// faucet's [`Restrictor`]: the faucet consumes the owner's unauthenticated config note, or
    /// runs the call signed by the faucet.
    async fn restrict(
        &self,
        config: TokenRestrictionConfig,
    ) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
        match self.restrictor {
            Restrictor::OwnerNotes => {
                self.consume(token_restriction_config_note(owner(), self.faucet_id, config)?)
                    .await
            },
            Restrictor::SignedCalls => self.call_manager(config).await,
        }
    }

    /// Executes a transaction in which the faucet's authority applies `config`, which was planned
    /// in the setup, and commits it.
    async fn restrict_and_commit(
        &mut self,
        config: TokenRestrictionConfig,
    ) -> anyhow::Result<ExecutedTransaction> {
        let position = self
            .planned_restrictions
            .iter()
            .position(|(planned, _)| *planned == config)
            .ok_or_else(|| anyhow::anyhow!("{config:?} was not planned in the setup"))?;
        let (config, config_note) = self.planned_restrictions.remove(position);

        match self.restrictor {
            Restrictor::OwnerNotes => self.consume_and_commit(config_note).await,
            Restrictor::SignedCalls => {
                let tx = self.call_manager(config).await??;
                self.mock_chain.add_pending_executed_transaction(&tx)?;
                self.mock_chain.prove_next_block()?;
                Ok(tx)
            },
        }
    }

    /// Executes a transaction of the faucet, signed by it, that applies `config` by calling the
    /// corresponding `TokenRestrictionManager` procedure.
    async fn call_manager(
        &self,
        config: TokenRestrictionConfig,
    ) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
        let manager = "::miden::standards::components::faucets::policies::transfer::token_restriction::manager";
        let mut expected_output_note = None;
        let call = match config {
            TokenRestrictionConfig::Freeze { token_id } => {
                restrict_call(manager, "freeze", token_id)
            },
            TokenRestrictionConfig::Unfreeze { token_id } => {
                restrict_call(manager, "unfreeze", token_id)
            },
            TokenRestrictionConfig::Confiscate { token_id, salt, replacement_note } => {
                let (recipient_digest, note_type, tag) = match replacement_note {
                    ReplacementNote::Private { recipient_digest, tag } => {
                        (recipient_digest, NoteType::Private, tag)
                    },
                    ReplacementNote::Public { recipient, tag } => {
                        // the executor needs the recipient details to output the public note
                        let replacement = TokenRestrictionManager::replacement_token(
                            self.faucet_id,
                            token_id,
                            salt,
                        );
                        let metadata = PartialNoteMetadata::new(self.faucet_id, NoteType::Public)
                            .with_tag(tag);
                        let note = Note::new(
                            NoteAssets::new(vec![replacement.into()])?,
                            metadata,
                            recipient.clone(),
                        );
                        expected_output_note = Some(RawOutputNote::Full(note));
                        (recipient.digest(), NoteType::Public, tag)
                    },
                };
                format!(
                    "
                    push.{recipient_digest} push.{note_type} push.{tag} push.{salt}
                    push.{prefix} push.{suffix}
                    # => [token_id_suffix, token_id_prefix, SALT, tag, note_type, RECIPIENT]

                    call.{manager}::confiscate
                    # => [note_idx, pad(15), pad(12)]

                    exec.output_note::seal
                    # => [pad(27)]
                    ",
                    note_type = note_type as u8,
                    prefix = token_id.prefix(),
                    suffix = token_id.suffix(),
                )
            },
        };
        let tx_script = CodeBuilder::default()
            .with_dynamically_linked_package(TokenRestrictionManager::code())?
            .compile_tx_script(format!(
                "
                use miden::protocol::output_note

                @transaction_script
                pub proc main
                    {call}

                    exec.::miden::core::sys::truncate_stack
                    # => [pad(16)]
                end
                "
            ))?;

        let mut tx = self.mock_chain.build_transaction(self.faucet_id).tx_script(tx_script);
        if let Some(note) = expected_output_note {
            tx = tx.expected_output_note(note);
        }
        Ok(tx.build()?.execute().await)
    }

    /// Returns the status of `token` in the faucet's latest committed asset-status registry.
    fn status(&self, token: NonFungibleAsset) -> anyhow::Result<AssetStatus> {
        let faucet = self.mock_chain.committed_account(self.faucet_id)?;
        Ok(NonFungibleFaucet::get_asset_status(faucet.storage(), token.to_value_word())?)
    }

    /// Returns the restriction of `token` in the faucet's latest committed state.
    fn restriction(&self, token: NonFungibleAsset) -> anyhow::Result<TokenRestriction> {
        let faucet = self.mock_chain.committed_account(self.faucet_id)?;
        Ok(TokenRestrictionStorage::get_restriction(faucet.storage(), token_id(token))?)
    }
}

/// Returns the authentication and the builder of the faucet account: a non-fungible faucet
/// carrying the [`TokenRestrictionManager`] component, gated as given by `restrictor`, and the
/// token restriction send policy.
fn faucet_account_builder(restrictor: Restrictor) -> anyhow::Result<(Auth, AccountBuilder)> {
    let faucet = NonFungibleFaucet::builder()
        .name(TokenName::new("NFT")?)
        .symbol(TokenSymbol::new("NFT")?)
        .build()?;
    let (auth, account_builder) = match restrictor {
        Restrictor::OwnerNotes => (
            Auth::IncrNonce,
            AccountBuilder::new([43u8; 32])
                .with_component(Ownable2Step::new(owner()))
                .with_component(Authority::OwnerControlled),
        ),
        Restrictor::SignedCalls => (
            Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
            AccountBuilder::new([43u8; 32]).with_component(Authority::AuthControlled),
        ),
    };
    let account_builder = account_builder
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_components(
            TokenPolicyManager::builder()
                .active_mint_policy(MintPolicy::allow_all())
                .active_burn_policy(BurnPolicy::allow_all())
                .active_send_policy(SendPolicy::token_restriction())
                .active_receive_policy(ReceivePolicy::allow_all())
                .build(),
        )
        .with_component(TokenRestrictionManager);
    Ok((auth, account_builder))
}

/// Returns a fungible asset of another faucet, which the holder holds next to the tokens.
fn foreign_asset() -> Asset {
    FungibleAsset::mock(100)
}

/// Returns the token of the faucet derived from `seed`.
fn token(faucet_id: AccountId, seed: u32) -> NonFungibleAsset {
    let value = NonFungibleFaucet::compute_asset_commitment(b"token", Word::from([seed; 4]));
    NonFungibleAsset::from_parts(faucet_id, value)
}

/// Returns the token ID of `token`.
fn token_id(token: NonFungibleAsset) -> AssetClass {
    token.id().asset_class()
}

/// Returns the transaction script code that calls the `procedure` of the `manager` module, which
/// takes the token ID, for the token with `token_id`.
fn restrict_call(manager: &str, procedure: &str, token_id: AssetClass) -> String {
    format!(
        "
        push.{prefix} push.{suffix}
        # => [token_id_suffix, token_id_prefix]

        call.{manager}::{procedure}
        # => [pad(16), pad(2)]
        ",
        prefix = token_id.prefix(),
        suffix = token_id.suffix(),
    )
}

/// Returns the config that freezes `token`.
fn freeze(token: NonFungibleAsset) -> TokenRestrictionConfig {
    TokenRestrictionConfig::Freeze { token_id: token_id(token) }
}

/// Returns the config that unfreezes `token`.
fn unfreeze(token: NonFungibleAsset) -> TokenRestrictionConfig {
    TokenRestrictionConfig::Unfreeze { token_id: token_id(token) }
}

/// Returns the salt derived from `seed`.
fn salt(seed: u32) -> Word {
    Word::from([seed; 4])
}

/// Returns the replacement token that confiscating `token` with `salt` issues.
fn replacement(token: NonFungibleAsset, salt: Word) -> NonFungibleAsset {
    TokenRestrictionManager::replacement_token(token.faucet_id(), token_id(token), salt)
}

/// Returns the config that confiscates `token` with the salt derived from seed 1 and issues its
/// replacement token to a private note.
fn confiscate(token: NonFungibleAsset) -> TokenRestrictionConfig {
    confiscate_with_salt(token, salt(1))
}

/// Returns the config that confiscates `token` with `salt` and issues its replacement token to a
/// private note.
fn confiscate_with_salt(token: NonFungibleAsset, salt: Word) -> TokenRestrictionConfig {
    TokenRestrictionConfig::Confiscate {
        token_id: token_id(token),
        salt,
        replacement_note: ReplacementNote::Private {
            recipient_digest: Word::from([1u32; 4]),
            tag: NoteTag::default(),
        },
    }
}

/// Returns the setup that plans freezing `token` if `is_frozen`, and nothing otherwise.
fn freeze_setup(is_frozen: bool, token: NonFungibleAsset) -> anyhow::Result<Setup> {
    let restrictions = if is_frozen { vec![freeze(token)] } else { vec![] };
    Ok(Setup::restrictions(restrictions))
}

/// Returns a `BURN` note that returns `token` to its faucet for burning.
fn burn_note(token: NonFungibleAsset) -> anyhow::Result<Note> {
    let note = BurnNote::builder()
        .sender(owner())
        .asset(token)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    Ok(note)
}

/// Returns a `MINT` note that makes the token's faucet issue the token into a private note.
fn mint_note(token: NonFungibleAsset) -> anyhow::Result<Note> {
    let note = MintNote::builder()
        .sender(owner())
        .mint_storage(MintNoteStorage::new_private_output(
            Word::from([1u32; 4]),
            token,
            NoteTag::default(),
        ))
        .serial_number(rand::rng().random())
        .build()?
        .into();
    Ok(note)
}

/// Builds a [`TokenRestrictionConfigNote`] for `config`, sent by `sender` and targeting the
/// faucet of `token`.
fn config_note(
    sender: AccountId,
    token: NonFungibleAsset,
    config: TokenRestrictionConfig,
) -> anyhow::Result<Note> {
    token_restriction_config_note(sender, token.faucet_id(), config)
}

/// Builds a [`TokenRestrictionConfigNote`] for `config`, sent by `sender` and targeting
/// `faucet_id`.
fn token_restriction_config_note(
    sender: AccountId,
    faucet_id: AccountId,
    config: TokenRestrictionConfig,
) -> anyhow::Result<Note> {
    let note = TokenRestrictionConfigNote::builder()
        .sender(sender)
        .target(faucet_id)
        .config(config)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    Ok(note)
}

/// Builds a note carrying the TokenRestrictionConfig script with hand-crafted storage, bypassing
/// the builder so malformed inputs can be exercised.
///
/// It carries a `NetworkAccountTarget` for the consuming account, like a real config note, so
/// the note passes the script's target check and reaches the guard under test.
fn malformed_token_restriction_config_note(
    target: AccountId,
    storage: Vec<Felt>,
) -> anyhow::Result<Note> {
    let note = NoteBuilder::new(owner(), rand::rng())
        .script(TokenRestrictionConfigNote::script())
        .note_storage(storage)?
        .attachment(NetworkAccountTarget::new(target, NoteExecutionHint::Always)?)
        .build()?;
    Ok(note)
}

// TESTS
// ================================================================================================

/// The authority freezes and unfreezes a token, and other tokens are unaffected.
#[rstest]
#[tokio::test]
async fn freeze_and_unfreeze(
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, [token, other_token], _) =
        TestFaucet::new(restrictor, [1, 2], |[token, _], _| {
            Ok(Setup::restrictions(vec![freeze(*token), unfreeze(*token)]))
        })
        .await?;
    assert_eq!(faucet.restriction(token)?, TokenRestriction::Unrestricted);

    faucet.restrict_and_commit(freeze(token)).await?;
    assert_eq!(faucet.restriction(token)?, TokenRestriction::Frozen);
    assert_eq!(faucet.restriction(other_token)?, TokenRestriction::Unrestricted);

    faucet.restrict_and_commit(unfreeze(token)).await?;
    assert_eq!(faucet.restriction(token)?, TokenRestriction::Unrestricted);

    Ok(())
}

/// Freezing requires an issued, unrestricted token, and unfreezing requires a frozen token.
#[rstest]
#[case::freeze_not_issued_token(false, false, freeze, ERR_NFT_NOT_ISSUED)]
#[case::freeze_frozen_token(true, true, freeze, ERR_TOKEN_RESTRICTION_FREEZE_TOKEN_IS_RESTRICTED)]
#[case::unfreeze_unfrozen_token(
    true,
    false,
    unfreeze,
    ERR_TOKEN_RESTRICTION_UNFREEZE_TOKEN_IS_NOT_FROZEN
)]
#[tokio::test]
async fn invalid_restriction_change_fails(
    #[case] is_issued: bool,
    #[case] is_frozen: bool,
    #[case] action: fn(NonFungibleAsset) -> TokenRestrictionConfig,
    #[case] expected_error: MasmError,
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, [issued_token], _) =
        TestFaucet::new(restrictor, [1], |[token], _| freeze_setup(is_frozen, *token)).await?;
    if is_frozen {
        faucet.restrict_and_commit(freeze(issued_token)).await?;
    }
    let token = if is_issued {
        issued_token
    } else {
        token(faucet.faucet_id, 2)
    };

    let result = faucet.restrict(action(token)).await?;

    assert_transaction_executor_error!(result, expected_error);

    Ok(())
}

/// A burned token cannot be frozen.
#[rstest]
#[tokio::test]
async fn freeze_burned_token_fails(
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, [token], setup_notes) =
        TestFaucet::new(restrictor, [1], |[token], _| Ok(Setup::notes(vec![burn_note(*token)?])))
            .await?;
    for note in setup_notes {
        faucet.consume_and_commit(note).await?;
    }

    let result = faucet.restrict(freeze(token)).await?;

    assert_transaction_executor_error!(result, ERR_NFT_NOT_ISSUED);

    Ok(())
}

/// A sender other than the owner cannot dispatch any action.
#[rstest]
#[case::freeze(false, freeze)]
#[case::unfreeze(true, unfreeze)]
#[case::confiscate(false, confiscate)]
#[tokio::test]
async fn non_owner_cannot_restrict(
    #[case] is_frozen: bool,
    #[case] action: fn(NonFungibleAsset) -> TokenRestrictionConfig,
) -> anyhow::Result<()> {
    let (mut faucet, [token], _) =
        TestFaucet::new(Restrictor::OwnerNotes, [1], |[token], _| freeze_setup(is_frozen, *token))
            .await?;
    if is_frozen {
        faucet.restrict_and_commit(freeze(token)).await?;
    }

    let result = faucet.consume(config_note(test_account_id(63), token, action(token))?).await?;

    assert_transaction_executor_error!(result, ERR_SENDER_NOT_OWNER);

    Ok(())
}

/// A note whose variant matches no known action is rejected by the script's dispatch guard.
#[tokio::test]
async fn unknown_variant_fails() -> anyhow::Result<()> {
    let (faucet, [token], _) =
        TestFaucet::new(Restrictor::OwnerNotes, [1], |_, _| Ok(Setup::default())).await?;

    // variant 99 is not a known action
    let token_id = token_id(token);
    let note = malformed_token_restriction_config_note(
        faucet.faucet_id,
        vec![Felt::from(99u32), token_id.suffix(), token_id.prefix()],
    )?;
    let result = faucet.consume(note).await?;

    assert_transaction_executor_error!(result, ERR_TOKEN_RESTRICTION_CONFIG_UNKNOWN_VARIANT);

    Ok(())
}

/// A note whose storage item count does not match the layout is rejected by the count guard.
#[rstest]
// Freeze variant but the token ID prefix is missing
#[case::freeze(&[VARIANT_FREEZE, 1])]
// Confiscate variant with a private replacement note but its tag is missing
#[case::confiscate_private(&[VARIANT_CONFISCATE, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])]
// Confiscate variant with a public replacement note but its storage is truncated
#[case::confiscate_public(&[VARIANT_CONFISCATE, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14])]
#[tokio::test]
async fn wrong_storage_item_count_fails(#[case] storage: &[u32]) -> anyhow::Result<()> {
    let (faucet, ..) =
        TestFaucet::new(Restrictor::OwnerNotes, [1], |_, _| Ok(Setup::default())).await?;

    let note = malformed_token_restriction_config_note(
        faucet.faucet_id,
        storage.iter().copied().map(Felt::from).collect(),
    )?;
    let result = faucet.consume(note).await?;

    assert_transaction_executor_error!(
        result,
        ERR_TOKEN_RESTRICTION_CONFIG_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS
    );

    Ok(())
}

/// The note is bound to its target faucet, so a decoy faucet with the same owner cannot consume
/// a note meant for another one.
#[tokio::test]
async fn decoy_faucet_cannot_consume_note_of_another_faucet() -> anyhow::Result<()> {
    let (decoy, [token], _) =
        TestFaucet::new(Restrictor::OwnerNotes, [1], |_, _| Ok(Setup::default())).await?;

    // The note's intended target. It need not be built: the note only references its ID.
    let target = AccountId::mock_public(9);
    let note = token_restriction_config_note(owner(), target, freeze(token))?;
    let result = decoy.consume(note).await?;

    assert_transaction_executor_error!(
        result,
        ERR_NOTE_ACTIVE_ACCOUNT_IS_NOT_NETWORK_TARGET_ACCOUNT
    );

    Ok(())
}

/// A private note carrying the same script and storage as a legitimate config note is rejected
/// before any restriction changes.
#[tokio::test]
async fn private_note_cannot_dispatch_the_action() -> anyhow::Result<()> {
    let (faucet, [token], _) =
        TestFaucet::new(Restrictor::OwnerNotes, [1], |_, _| Ok(Setup::default())).await?;

    let note = config_note(owner(), token, freeze(token))?;
    let result = faucet.consume(into_private_note(note)).await?;

    assert_transaction_executor_error!(result, ERR_TOKEN_RESTRICTION_CONFIG_NOTE_IS_NOT_PUBLIC);

    Ok(())
}

// POLICY TESTS
// ================================================================================================

/// A note holding a frozen token cannot be created, also if it holds unrestricted tokens or
/// assets of other faucets too. Tokens that are not frozen can be sent. Assets of other faucets
/// are not checked.
///
/// The tokens are indices into the faucet's tokens, of which the token at index 1 is frozen. The
/// foreign asset is placed first in the note.
#[rstest]
#[case::unrestricted_token(false, &[0], true)]
#[case::unrestricted_tokens(false, &[0, 2], true)]
#[case::frozen_token(false, &[1], false)]
#[case::frozen_token_among_unrestricted_tokens(false, &[0, 1, 2], false)]
#[case::foreign_asset_and_unrestricted_token(true, &[0], true)]
#[case::foreign_asset_and_frozen_token(true, &[1], false)]
#[tokio::test]
async fn frozen_token_cannot_be_sent(
    #[case] sends_foreign_asset: bool,
    #[case] sent_tokens: &[usize],
    #[case] is_accepted: bool,
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, tokens, _) =
        TestFaucet::new(restrictor, [1, 2, 3], |[_, token, _], _| freeze_setup(true, *token))
            .await?;
    faucet.restrict_and_commit(freeze(tokens[1])).await?;

    let sent_assets: Vec<Asset> = sends_foreign_asset
        .then(foreign_asset)
        .into_iter()
        .chain(sent_tokens.iter().map(|index| tokens[*index].into()))
        .collect();
    let result = faucet.send_assets(&sent_assets).await?;

    if is_accepted {
        let tx = result?;
        let note_assets: Vec<Asset> =
            tx.output_notes().get_note(0).assets().iter().copied().collect();
        assert_eq!(note_assets, sent_assets, "the note should hold the assets in the sent order");
    } else {
        assert_transaction_executor_error!(
            result,
            ERR_TOKEN_RESTRICTION_POLICY_SENT_TOKEN_IS_RESTRICTED
        );
    }

    Ok(())
}

/// An unfrozen token can be sent again.
#[rstest]
#[tokio::test]
async fn unfrozen_token_can_be_sent(
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, [token], _) = TestFaucet::new(restrictor, [1], |[token], _| {
        Ok(Setup::restrictions(vec![freeze(*token), unfreeze(*token)]))
    })
    .await?;
    faucet.restrict_and_commit(freeze(token)).await?;
    faucet.restrict_and_commit(unfreeze(token)).await?;

    faucet.send(&[token]).await??;

    Ok(())
}

/// A frozen token can be received.
#[rstest]
#[tokio::test]
async fn frozen_token_can_be_received(
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, _, setup_notes) =
        TestFaucet::new(restrictor, [1], |[held_token], holder_id| {
            // a token the holder does not hold yet, which the faucet issues and freezes
            let token = token(held_token.faucet_id(), 2);
            let receive_note: Note = P2idNote::builder()
                .sender(token.faucet_id())
                .target(holder_id)
                .assets([Asset::from(token)])
                .serial_number(rand::rng().random())
                .build()?
                .into();
            Ok(Setup {
                notes: vec![mint_note(token)?, receive_note],
                restrictions: vec![freeze(token)],
            })
        })
        .await?;
    let token = token(faucet.faucet_id, 2);
    let [mint_note, receive_note] = setup_notes.try_into().expect("two setup notes");
    faucet.consume_and_commit(mint_note).await?;
    faucet.restrict_and_commit(freeze(token)).await?;

    faucet.receive(receive_note).await?;

    Ok(())
}

// CONFISCATION TESTS
// ================================================================================================

/// Confiscating an unrestricted or a frozen token issues its replacement token to the holder, in
/// a public or a private `P2ID` note. The created note is the one built from the same recipient,
/// tag and note type in Rust. The confiscated token can no longer be sent, while the replacement
/// token is unrestricted and can be sent.
#[rstest]
#[case::unrestricted_token_to_public_note(false, NoteType::Public)]
#[case::frozen_token_to_public_note(true, NoteType::Public)]
#[case::frozen_token_to_private_note(true, NoteType::Private)]
#[tokio::test]
async fn confiscation_issues_replacement_token(
    #[case] is_frozen: bool,
    #[case] note_type: NoteType,
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let salt = salt(7);
    let mut expected_note = None;
    let (mut faucet, [token], _) = TestFaucet::new(restrictor, [1], |[token], holder_id| {
        let replacement_note = replacement_note(*token, salt, holder_id, note_type)?;
        let mut restrictions = vec![confiscate_to(*token, salt, &replacement_note)];
        if is_frozen {
            restrictions.insert(0, freeze(*token));
        }
        expected_note = Some(replacement_note);
        Ok(Setup::restrictions(restrictions))
    })
    .await?;
    let expected_note = expected_note.expect("the setup must build the replacement note");
    let replacement = replacement(token, salt);
    if is_frozen {
        faucet.restrict_and_commit(freeze(token)).await?;
    }

    let confiscation_tx =
        faucet.restrict_and_commit(confiscate_to(token, salt, &expected_note)).await?;

    // the faucet created the replacement note built in Rust, holding exactly the replacement token
    let [created_note] = confiscation_tx.output_notes().iter().collect::<Vec<_>>()[..] else {
        anyhow::bail!("confiscating must create exactly the replacement note");
    };
    assert_eq!(created_note.id(), expected_note.id());
    assert_eq!(created_note.metadata().note_type(), note_type);
    assert_eq!(created_note.metadata().tag(), NoteTag::with_account_target(faucet.holder_id));
    assert_eq!(created_note.metadata().tag(), expected_note.metadata().tag());
    assert_eq!(expected_note.assets(), &NoteAssets::new(vec![replacement.into()])?);

    // the restriction of the token links the replacement token, which is issued and unrestricted
    assert_eq!(
        faucet.restriction(token)?,
        TokenRestriction::Confiscated {
            replacement_value: replacement.to_value_word()
        }
    );
    assert_eq!(faucet.status(replacement)?, AssetStatus::Issued);
    assert_eq!(faucet.restriction(replacement)?, TokenRestriction::Unrestricted);

    // the holder can no longer send the confiscated token
    let result = faucet.send(&[token]).await?;
    assert_transaction_executor_error!(
        result,
        ERR_TOKEN_RESTRICTION_POLICY_SENT_TOKEN_IS_RESTRICTED
    );

    // the holder receives the replacement token and can send it
    faucet.receive(expected_note).await?;
    faucet.send(&[replacement]).await??;

    Ok(())
}

/// The replacement token is derived from the token ID and a salt chosen by the authority. If the
/// replacement token derived with one salt is already issued, confiscating with that salt fails,
/// and confiscating with another salt succeeds.
#[rstest]
#[tokio::test]
async fn confiscation_with_issued_replacement_token_needs_another_salt(
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, [token], setup_notes) = TestFaucet::new(restrictor, [1], |[token], _| {
        Ok(Setup {
            notes: vec![mint_note(replacement(*token, salt(1)))?],
            restrictions: vec![confiscate_with_salt(*token, salt(2))],
        })
    })
    .await?;
    let [replacement_issuance] = setup_notes.try_into().expect("one setup note");
    faucet.consume_and_commit(replacement_issuance).await?;

    let result = faucet.restrict(confiscate_with_salt(token, salt(1))).await?;
    assert_transaction_executor_error!(result, ERR_NFT_ALREADY_ISSUED);

    faucet.restrict_and_commit(confiscate_with_salt(token, salt(2))).await?;
    let replacement = replacement(token, salt(2));
    assert_eq!(
        faucet.restriction(token)?,
        TokenRestriction::Confiscated {
            replacement_value: replacement.to_value_word()
        }
    );
    assert_eq!(faucet.status(replacement)?, AssetStatus::Issued);

    Ok(())
}

/// Confiscation fails while the faucet is paused, since sealing the replacement note runs the
/// faucet's send policy callback.
#[tokio::test]
async fn confiscation_fails_while_paused() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let (auth, account_builder) = faucet_account_builder(Restrictor::OwnerNotes)?;
    let mut faucet: Account = builder.add_account_from_builder(
        auth,
        account_builder.with_component(Pausable::paused()),
        AccountState::Exists,
    )?;

    // a paused faucet cannot mint, so the token is written to the asset-status registry as issued
    let token = token(faucet.id(), 1);
    let token_id = token_id(token);
    faucet.storage_mut().set_map_item(
        NonFungibleFaucet::asset_status_slot(),
        StorageMapKey::new(Word::new([
            token_id.suffix(),
            token_id.prefix(),
            Felt::ZERO,
            Felt::ZERO,
        ])),
        Word::from([1u32, 0, 0, 0]),
    )?;
    builder.add_account(faucet.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .consume_notes(faucet.id(), [config_note(owner(), token, confiscate(token))?])
        .await?;

    assert_transaction_executor_error!(result, ERR_PAUSABLE_IS_PAUSED);

    Ok(())
}

/// Both the confiscated token and its replacement token can be burned.
#[rstest]
#[case::confiscated_token(false)]
#[case::replacement_token(true)]
#[tokio::test]
async fn burning_after_confiscation(
    #[case] burns_replacement: bool,
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let burned_token = |token: NonFungibleAsset| {
        if burns_replacement {
            replacement(token, salt(1))
        } else {
            token
        }
    };
    let (mut faucet, [token], setup_notes) = TestFaucet::new(restrictor, [1], |[token], _| {
        Ok(Setup {
            notes: vec![burn_note(burned_token(*token))?],
            restrictions: vec![confiscate(*token)],
        })
    })
    .await?;
    let [burn_note] = setup_notes.try_into().expect("one setup note");
    faucet.restrict_and_commit(confiscate(token)).await?;

    faucet.consume_and_commit(burn_note).await?;

    assert_eq!(faucet.status(burned_token(token))?, AssetStatus::Burned);

    Ok(())
}

/// Confiscating requires an issued token that is not confiscated, and a confiscated token can
/// neither be frozen nor unfrozen.
#[rstest]
#[case::confiscate_not_issued_token(false, no_setup, confiscate, ERR_NFT_NOT_ISSUED)]
#[case::confiscate_confiscated_token(
    true,
    confiscation,
    confiscate,
    ERR_TOKEN_RESTRICTION_CONFISCATE_TOKEN_IS_CONFISCATED
)]
#[case::freeze_confiscated_token(
    true,
    confiscation,
    freeze,
    ERR_TOKEN_RESTRICTION_FREEZE_TOKEN_IS_RESTRICTED
)]
#[case::unfreeze_confiscated_token(
    true,
    confiscation,
    unfreeze,
    ERR_TOKEN_RESTRICTION_UNFREEZE_TOKEN_IS_NOT_FROZEN
)]
#[tokio::test]
async fn invalid_confiscation_fails(
    #[case] is_issued: bool,
    #[case] setup: fn(NonFungibleAsset) -> anyhow::Result<Setup>,
    #[case] action: fn(NonFungibleAsset) -> TokenRestrictionConfig,
    #[case] expected_error: MasmError,
    #[values(Restrictor::OwnerNotes, Restrictor::SignedCalls)] restrictor: Restrictor,
) -> anyhow::Result<()> {
    let (mut faucet, [issued_token], _) =
        TestFaucet::new(restrictor, [1], |[token], _| setup(*token)).await?;
    for (config, _) in faucet.planned_restrictions.clone() {
        faucet.restrict_and_commit(config).await?;
    }
    let token = if is_issued {
        issued_token
    } else {
        token(faucet.faucet_id, 2)
    };

    let result = faucet.restrict(action(token)).await?;

    assert_transaction_executor_error!(result, expected_error);

    Ok(())
}

/// Returns no setup.
fn no_setup(_token: NonFungibleAsset) -> anyhow::Result<Setup> {
    Ok(Setup::default())
}

/// Returns the setup that confiscates `token`.
fn confiscation(token: NonFungibleAsset) -> anyhow::Result<Setup> {
    Ok(Setup::restrictions(vec![confiscate(token)]))
}

/// Returns the `P2ID` note of type `note_type` that sends the replacement token of `token`
/// confiscated with `salt` from its faucet to `holder_id`.
fn replacement_note(
    token: NonFungibleAsset,
    salt: Word,
    holder_id: AccountId,
    note_type: NoteType,
) -> anyhow::Result<Note> {
    Ok(P2idNote::builder()
        .sender(token.faucet_id())
        .target(holder_id)
        .assets([Asset::from(replacement(token, salt))])
        .note_type(note_type)
        .serial_number(rand::rng().random())
        .build()?
        .into())
}

/// Returns the config that confiscates `token` with `salt` and issues its replacement token to
/// `replacement_note`, described by its recipient, tag and note type.
fn confiscate_to(
    token: NonFungibleAsset,
    salt: Word,
    replacement_note: &Note,
) -> TokenRestrictionConfig {
    let tag = replacement_note.metadata().tag();
    let replacement_note = match replacement_note.metadata().note_type() {
        NoteType::Private => ReplacementNote::Private {
            recipient_digest: replacement_note.recipient().digest(),
            tag,
        },
        NoteType::Public => ReplacementNote::Public {
            recipient: replacement_note.recipient().clone(),
            tag,
        },
    };
    TokenRestrictionConfig::Confiscate {
        token_id: token_id(token),
        salt,
        replacement_note,
    }
}
