// MOCK TRANSACTION BUILDER
// ================================================================================================

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use anyhow::Context;
use miden_processor::advice::AdviceInputs;
use miden_processor::{Felt, LoadedMastForest, Word};
use miden_protocol::EMPTY_WORD;
use miden_protocol::account::auth::{BoundSignature, PublicKeyCommitment, Signature, SignatureKey};
use miden_protocol::account::{Account, AccountCodeUpgrade, AccountId, AccountStorageUpgrade};
use miden_protocol::assembly::DefaultSourceManager;
use miden_protocol::assembly::debuginfo::SourceManagerSync;
use miden_protocol::assembly::mast::MastForest;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::account_tree::AccountWitness;
use miden_protocol::note::{Note, NoteId};
use miden_protocol::package::loaded_mast_forest_from_package;
use miden_protocol::transaction::{IesSealSeed, RawOutputNote, TransactionArgs, TransactionScript};
use miden_protocol::vm::Package;
use miden_standards::account::auth::{FeeConversionInfo, commit_fee_conversion_info};
use miden_standards::tx_script::SendNotesTransactionScript;
use miden_tx::TransactionMastStore;
use miden_tx::auth::BasicAuthenticator;
use rand::RngExt;

use super::MockTransaction;
use crate::MockChain;
use crate::mock_chain::{MockTransactionInput, MockTransactionNoteInput, load_default_packages};

// MOCK TRANSACTION BUILDER
// ================================================================================================

/// A builder for a [`MockTransaction`] that is coupled to a concrete [`MockChain`].
///
/// It is the public entry point for executing a transaction against a chain and is created through
/// [`MockChain::build_transaction`]. Input notes are added explicitly through
/// [`Self::authenticated_input_note`] and [`Self::unauthenticated_input_note`]. The transaction
/// inputs are only resolved against the chain in [`Self::build`], once all input notes are known,
/// by calling [`MockChain::get_transaction_inputs`].
///
/// # Error Messages
///
/// Errors raised in the code of the default packages, i.e. the transaction kernel, the libraries
/// and the standard account components, carry only an error code by default, because loading the
/// debug info that contains the messages slows down each test. To get the messages, set the
/// environment variable `MIDEN_TESTING_DEBUG=1`, which requires the `std` feature, or call
/// [`MockTransactionBuilder::load_default_packages`]. To get the messages of other packages, load
/// them with [`Self::load_package`].
///
/// # Examples
///
/// ```
/// # use anyhow::Result;
/// # use miden_protocol::{asset::FungibleAsset, note::NoteType};
/// # use miden_testing::{Auth, MockChain};
/// #
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<()> {
/// let mut builder = MockChain::builder();
/// let sender = builder.add_existing_mock_account(Auth::IncrNonce)?;
/// let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
/// let note = builder.add_p2id_note(
///     sender.id(),
///     account.id(),
///     &[FungibleAsset::mock(100)],
///     NoteType::Public,
/// )?;
/// let chain = builder.build()?;
///
/// let executed = chain
///     .build_transaction(account.id())
///     .authenticated_input_note(note.id())
///     .build()?
///     .execute()
///     .await?;
///
/// assert_eq!(executed.input_notes().num_notes(), 1);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct MockTransactionBuilder<'chain> {
    chain: &'chain MockChain,
    input: MockTransactionInput,
    reference_block: Option<BlockNumber>,
    authenticated_notes: Vec<MockTransactionNoteInput>,
    unauthenticated_notes: Vec<Note>,
    authenticator: Option<BasicAuthenticator>,
    advice_inputs: AdviceInputs,
    foreign_account_inputs: BTreeMap<AccountId, (Account, AccountWitness)>,
    expected_output_notes: Vec<Note>,
    tx_script: Option<TransactionScript>,
    tx_script_args: Word,
    auth_args: Word,
    account_code_upgrade: Option<AccountCodeUpgrade>,
    account_storage_upgrade: Option<AccountStorageUpgrade>,
    required_blocks: BTreeSet<BlockNumber>,
    note_args: BTreeMap<NoteId, Word>,
    signatures: Vec<(PublicKeyCommitment, Word, Signature)>,
    ies_seal_seed: Option<IesSealSeed>,
    code_to_register: Vec<Arc<MastForest>>,
    loaded_packages: Vec<LoadedMastForest>,
    load_default_packages: bool,
    source_manager: Option<Arc<dyn SourceManagerSync>>,
}

impl<'chain> MockTransactionBuilder<'chain> {
    /// Creates a new [`MockTransactionBuilder`] against the provided chain.
    ///
    /// Use [`MockChain::build_transaction`] instead of calling this directly.
    pub(crate) fn new(chain: &'chain MockChain, input: impl Into<MockTransactionInput>) -> Self {
        let input = input.into();
        // Resolve the chain's authenticator for the account up front. The chain is borrowed
        // immutably for the builder's lifetime, so this default cannot change before `build`; an
        // explicit `authenticator` call may still override it.
        let authenticator = chain.account_authenticator(input.id());

        Self {
            chain,
            input,
            reference_block: None,
            authenticated_notes: Vec::new(),
            unauthenticated_notes: Vec::new(),
            authenticator,
            advice_inputs: AdviceInputs::default(),
            foreign_account_inputs: BTreeMap::new(),
            expected_output_notes: Vec::new(),
            tx_script: None,
            tx_script_args: EMPTY_WORD,
            auth_args: EMPTY_WORD,
            account_code_upgrade: None,
            account_storage_upgrade: None,
            required_blocks: BTreeSet::new(),
            note_args: BTreeMap::new(),
            signatures: Vec::new(),
            ies_seal_seed: Some(IesSealSeed::new([0; 32])),
            code_to_register: Vec::new(),
            loaded_packages: Vec::new(),
            load_default_packages: false,
            source_manager: None,
        }
    }

    /// Adds an authenticated input note that the transaction consumes.
    ///
    /// The note must already be committed to the chain so that its inclusion proof can be resolved
    /// in [`Self::build`]. Pass a [`NoteId`] for a public note, or the full [`Note`] for a note
    /// whose details the chain does not hold, e.g. a private note.
    pub fn authenticated_input_note(mut self, note: impl Into<MockTransactionNoteInput>) -> Self {
        self.authenticated_notes.push(note.into());
        self
    }

    /// Adds multiple authenticated input notes that the transaction consumes.
    ///
    /// This is the iterator equivalent of [`Self::authenticated_input_note`].
    pub fn authenticated_input_notes(
        mut self,
        notes: impl IntoIterator<Item = impl Into<MockTransactionNoteInput>>,
    ) -> Self {
        self.authenticated_notes.extend(notes.into_iter().map(Into::into));
        self
    }

    /// Adds an unauthenticated input note that the transaction consumes.
    ///
    /// Contrary to [`Self::authenticated_input_note`], the note does not need to be committed to
    /// the chain.
    pub fn unauthenticated_input_note(mut self, note: Note) -> Self {
        self.unauthenticated_notes.push(note);
        self
    }

    /// Adds multiple unauthenticated input notes that the transaction consumes.
    ///
    /// This is the iterator equivalent of [`Self::unauthenticated_input_note`].
    pub fn unauthenticated_input_notes(mut self, notes: impl IntoIterator<Item = Note>) -> Self {
        self.unauthenticated_notes.extend(notes);
        self
    }

    /// Sets the block the transaction executes against.
    ///
    /// By default the transaction is built against the chain's latest block. Use this to execute
    /// against an earlier block instead, e.g. to test block-height-dependent script logic such as
    /// timelocks or note expiration. All input notes must have been created at or before this
    /// block.
    pub fn reference_block(mut self, reference_block: impl Into<BlockNumber>) -> Self {
        self.reference_block = Some(reference_block.into());
        self
    }

    /// Set the authenticator for the transaction (if needed).
    pub fn authenticator(mut self, authenticator: Option<BasicAuthenticator>) -> Self {
        self.authenticator = authenticator;
        self
    }

    /// Extends the advice inputs with the provided [`AdviceInputs`] instance.
    pub fn extend_advice_inputs(mut self, advice_inputs: AdviceInputs) -> Self {
        self.advice_inputs.extend(advice_inputs);
        self
    }

    /// Inserts a single key-value pair into the advice inputs map.
    ///
    /// To add multiple entries, call this repeatedly or use [`Self::extend_advice_inputs`].
    pub fn add_advice_map_entry(mut self, key: Word, value: Vec<Felt>) -> Self {
        self.advice_inputs = self.advice_inputs.with_map([(key, value)]);
        self
    }

    /// Sets foreign account inputs that are used by the transaction.
    pub fn foreign_accounts(
        mut self,
        inputs: impl IntoIterator<Item = (Account, AccountWitness)>,
    ) -> Self {
        self.foreign_account_inputs.extend(
            inputs.into_iter().map(|(account, witness)| (account.id(), (account, witness))),
        );
        self
    }

    /// Sets the desired transaction script.
    pub fn tx_script(mut self, tx_script: TransactionScript) -> Self {
        self.tx_script = Some(tx_script);
        self
    }

    /// Sets the transaction script arguments.
    pub fn tx_script_args(mut self, tx_script_args: Word) -> Self {
        self.tx_script_args = tx_script_args;
        self
    }

    /// Sets the transaction script and script arguments required to execute the provided
    /// [`SendNotesTransactionScript`].
    ///
    /// The script's advice map entries are embedded in its MAST forest, so they load with the
    /// script and need not be set here.
    pub fn send_notes_script(self, script: &SendNotesTransactionScript) -> Self {
        self.tx_script(script.tx_script().clone())
            .tx_script_args(script.tx_script_args())
    }

    /// Sets the desired auth arguments.
    pub fn auth_args(mut self, auth_args: Word) -> Self {
        self.auth_args = auth_args;
        self
    }

    /// Sets the auth arguments that let an account with a standard signing auth component pay the
    /// transaction fee in the chain's native fee asset at rate 1/1.
    ///
    /// The auth arguments commit to [`FeeConversionInfo::one_to_one`] under a random salt, and the
    /// committed conversion info is added to the advice map.
    pub fn native_fee_auth_args(self) -> Self {
        let (auth_args, conversion_info) = commit_fee_conversion_info(
            FeeConversionInfo::one_to_one(self.chain.fee_faucet_id()),
            rand::rng().random(),
        );

        self.auth_args(auth_args).add_advice_map_entry(auth_args, conversion_info)
    }

    /// Sets the code upgrade of the native account, which the transaction must provide if it
    /// upgrades the account's code.
    pub fn account_code_upgrade(mut self, account_code_upgrade: AccountCodeUpgrade) -> Self {
        self.account_code_upgrade = Some(account_code_upgrade);
        self
    }

    /// Sets the storage upgrade of the native account, which the transaction must provide if it
    /// upgrades the account's storage.
    pub fn account_storage_upgrade(
        mut self,
        account_storage_upgrade: AccountStorageUpgrade,
    ) -> Self {
        self.account_storage_upgrade = Some(account_storage_upgrade);
        self
    }

    /// Requires the transaction's partial blockchain to track the provided block, so that the
    /// executed code can read its commitment.
    ///
    /// The blocks the input notes were created in are tracked anyway. Blocks at or after the
    /// reference block are ignored, see [`MockChain::get_transaction_inputs_at`].
    pub fn required_block(mut self, block_num: BlockNumber) -> Self {
        self.required_blocks.insert(block_num);
        self
    }

    /// Extends the note arguments map with the provided one.
    pub fn extend_note_args(mut self, note_args: BTreeMap<NoteId, Word>) -> Self {
        self.note_args.extend(note_args);
        self
    }

    /// Adds a single expected output note.
    ///
    /// A [`RawOutputNote::Partial`] note is ignored, since it does not carry the recipient details
    /// required to reconstruct the note.
    pub fn expected_output_note(mut self, output_note: RawOutputNote) -> Self {
        if let RawOutputNote::Full(note) = output_note {
            self.expected_output_notes.push(note);
        }
        self
    }

    /// Extends the expected output notes.
    ///
    /// This is the iterator equivalent of [`Self::expected_output_note`].
    pub fn expected_output_notes(mut self, output_notes: Vec<RawOutputNote>) -> Self {
        let output_notes = output_notes.into_iter().filter_map(|note| match note {
            RawOutputNote::Full(note) => Some(note),
            RawOutputNote::Partial(_) => None,
        });
        self.expected_output_notes.extend(output_notes);
        self
    }

    /// Adds a new signature for the message and the public key.
    pub fn add_signature(
        mut self,
        pub_key: PublicKeyCommitment,
        message: Word,
        signature: Signature,
    ) -> Self {
        self.signatures.push((pub_key, message, signature));
        self
    }

    /// Sets the IES seal seed of the transaction arguments, or removes it with `None`.
    ///
    /// Defaults to a fixed seed, so that transactions that encrypt with
    /// `miden::protocol::ies::ecgfp5_eidos::seal` execute without further setup.
    pub fn ies_seal_seed(mut self, ies_seal_seed: Option<IesSealSeed>) -> Self {
        self.ies_seal_seed = ies_seal_seed;
        self
    }

    /// Adds code that the data store of the mock transaction provides as code to register (see
    /// [`DataStore::get_code_to_register`](miden_tx::DataStore::get_code_to_register)) and for
    /// execution (see [`DataStore::get_mast_forest`](miden_tx::DataStore::get_mast_forest)).
    pub fn register_code(mut self, mast_forest: Arc<MastForest>) -> Self {
        self.code_to_register.push(mast_forest);
        self
    }

    /// Loads a package for execution, so that errors raised in its code carry messages.
    ///
    /// This is meant for custom packages. See the [type-level docs](Self#error-messages) for how to
    /// load the default packages. Contrary to [`Self::register_code`], the transaction cannot
    /// register the code of the package.
    pub fn load_package(mut self, package: &Package) -> Self {
        self.loaded_packages.push(loaded_mast_forest_from_package(package));
        self
    }

    /// Loads the default packages, so that errors raised in their code carry messages.
    pub fn load_default_packages(mut self) -> Self {
        self.load_default_packages = true;
        self
    }

    /// Sets the [`SourceManagerSync`] on the [`MockTransaction`] that will be built.
    ///
    /// This source manager should contain the sources of all involved scripts and account code in
    /// order to provide better error messages if an error occurs.
    pub fn with_source_manager(mut self, source_manager: Arc<dyn SourceManagerSync>) -> Self {
        self.source_manager = Some(source_manager);
        self
    }

    /// Builds the [`MockTransaction`].
    ///
    /// The configured account and input notes are resolved into [`TransactionInputs`] against the
    /// [`Self::reference_block`] (defaulting to the chain's latest block) through
    /// [`MockChain::get_transaction_inputs`], and the remaining configuration is assembled into the
    /// [`MockTransaction`].
    ///
    /// [`TransactionInputs`]: miden_protocol::transaction::TransactionInputs
    pub fn build(self) -> anyhow::Result<MockTransaction> {
        let account = self.chain.resolve_tx_account(self.input)?;

        let latest_block = self.chain.latest_block_header().block_num();
        let reference_block = self.reference_block.unwrap_or(latest_block);
        anyhow::ensure!(
            reference_block <= latest_block,
            "reference block {reference_block} is out of range (latest {latest_block})",
        );

        let mut tx_inputs = self
            .chain
            .get_transaction_inputs_at(
                reference_block,
                &account,
                &self.authenticated_notes,
                &self.unauthenticated_notes,
                self.required_blocks,
            )
            .context("failed to resolve transaction inputs from mock chain")?;

        let mut tx_args = TransactionArgs::default().with_note_args(self.note_args);
        if let Some(tx_script) = self.tx_script {
            tx_args = tx_args.with_tx_script_and_args(tx_script, self.tx_script_args);
        }
        tx_args = tx_args.with_auth_args(self.auth_args);
        if let Some(account_code_upgrade) = self.account_code_upgrade {
            tx_args = tx_args.with_account_code_upgrade(account_code_upgrade);
        }
        if let Some(account_storage_upgrade) = self.account_storage_upgrade {
            tx_args = tx_args.with_account_storage_upgrade(account_storage_upgrade);
        }
        if let Some(ies_seal_seed) = self.ies_seal_seed {
            tx_args = tx_args.with_ies_seal_seed(ies_seal_seed);
        }
        tx_args.extend_advice_inputs(self.advice_inputs);
        tx_args.extend_output_note_recipients(
            self.expected_output_notes.iter().map(|note| note.recipient().clone()),
        );
        for (public_key_commitment, message, signature) in self.signatures {
            let signature =
                BoundSignature::new(SignatureKey::new(public_key_commitment, message), signature)
                    .context("failed to bind signature to its key")?;
            tx_args.add_signature(signature);
        }
        tx_inputs.set_tx_args(tx_args);

        let mast_store = TransactionMastStore::new();
        if self.load_default_packages || is_debug_enabled() {
            load_default_packages(&mast_store);
        }
        mast_store.load_account_code(tx_inputs.account().code());
        for (account, _) in self.foreign_account_inputs.values() {
            mast_store.load_account_code(account.code());
        }
        for mast_forest in &self.code_to_register {
            mast_store.insert(Arc::clone(mast_forest));
        }
        // Load these last, so that their debug info is not replaced by forests without it.
        for loaded_package in self.loaded_packages {
            mast_store.insert_loaded(loaded_package);
        }

        let source_manager =
            self.source_manager.unwrap_or_else(|| Arc::new(DefaultSourceManager::default()));

        Ok(MockTransaction {
            account,
            expected_output_notes: self.expected_output_notes,
            foreign_account_inputs: self.foreign_account_inputs,
            tx_inputs,
            code_tree: self.chain.code_tree().clone(),
            code_registry: self.chain.code_registry().clone(),
            mast_store,
            authenticator: self.authenticator,
            source_manager,
            code_to_register: self.code_to_register,
        })
    }
}

// HELPERS
// ================================================================================================

/// Returns `true` if [error messages](MockTransactionBuilder#error-messages) are enabled.
///
/// This is an environment variable rather than a feature, so that switching does not recompile the
/// tests.
fn is_debug_enabled() -> bool {
    #[cfg(any(feature = "std", test))]
    return std::env::var_os("MIDEN_TESTING_DEBUG").is_some_and(|value| value == "1");

    #[cfg(not(any(feature = "std", test)))]
    false
}
