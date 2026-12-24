//! Tests that an executed transaction can be re-executed from its inputs alone.

use alloc::collections::BTreeSet;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;

use anyhow::Context;
use miden_processor::advice::AdviceInputs;
use miden_processor::{
    ExecutionError,
    ExecutionOptions,
    ExecutionOutput,
    FutureMaybeSend,
    Host,
    LoadedMastForest,
    MastForestStore,
    PackageSourceDebugContext,
    ProcessorError,
    Program,
    StackInputs,
};
use miden_protocol::account::{
    AccountBuilder,
    AccountId,
    AccountType,
    PartialAccount,
    StorageMapKey,
    StorageMapWitness,
};
use miden_protocol::assembly::mast::MastForest;
use miden_protocol::asset::{AssetAmount, AssetId, AssetWitness, FungibleAsset};
use miden_protocol::block::account_tree::AccountIdKey;
use miden_protocol::block::code_tree::{CodeTreeRoot, CodeWitness};
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::code::{CodeRegistry, ProcedureRoot};
use miden_protocol::note::{Note, PartialNote};
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;
use miden_protocol::transaction::{
    AccountInputs,
    PartialBlockchain,
    RawOutputNote,
    TransactionInputs,
};
use miden_protocol::{ProtocolLib, Word};
use miden_standards::account::access::Authority;
use miden_standards::account::faucets::{FungibleFaucet, TokenName};
use miden_standards::account::policies::{
    BurnPolicy,
    MintPolicy,
    ReceivePolicy,
    SendPolicy,
    TokenPolicyManager,
};
use miden_standards::note::P2idNote;
use miden_standards::testing::note::NoteBuilder;
use miden_standards::tx_script::{ExpirationTransactionScript, SendNotesTransactionScript};
use miden_tx::auth::UnreachableAuth;
use miden_tx::{
    DataStore,
    DataStoreError,
    LocalTransactionProver,
    NoteCheckerError,
    NoteConsumptionChecker,
    ProgramExecutor,
    TransactionExecutor,
    TransactionExecutorError,
    TransactionMastStore,
};
use rand::SeedableRng;
use rand::rngs::SmallRng;

use super::test_ies::{SealingAccount, execute_sealing_transaction, secret_key};
use crate::mock_chain::load_default_packages;
use crate::{AccountState, Auth, MockChain, TestTransactionBuilder};

/// Tests that a transaction which uses FPI and a signature can be re-executed from its executed
/// inputs without fetching any data again.
///
/// The FPI happens through the asset callbacks of a blocklist faucet, which read the faucet's
/// blocklist storage map lazily.
#[tokio::test]
async fn executed_transaction_can_be_reexecuted_from_its_inputs() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let faucet = builder.add_account_from_builder(
        Auth::IncrNonce,
        AccountBuilder::new([7; 32])
            .account_type(AccountType::Public)
            .with_component(
                FungibleFaucet::builder()
                    .name(TokenName::new("SYM")?)
                    .symbol("SYM".try_into()?)
                    .decimals(8)
                    .max_supply(AssetAmount::new(1_000)?)
                    .build()?,
            )
            .with_component(Authority::AuthControlled)
            .with_components(
                TokenPolicyManager::builder()
                    .active_mint_policy(MintPolicy::allow_all())
                    .active_burn_policy(BurnPolicy::allow_all())
                    .active_send_policy(SendPolicy::empty_basic_blocklist())
                    .active_receive_policy(ReceivePolicy::empty_basic_blocklist())
                    .build(),
            ),
        AccountState::Exists,
    )?;
    let faucet_asset = FungibleAsset::new(faucet.id(), 100)?;
    // The native account uses basic auth, so the transaction requires a signature.
    let native_account =
        builder.add_existing_wallet_with_assets(Auth::basic_ecdsa(), [faucet_asset.into()])?;
    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    // Adding the faucet asset to the output note invokes the faucet's send callback through FPI.
    let output_note = Note::from(
        P2idNote::builder()
            .sender(native_account.id())
            .target(ACCOUNT_ID_PRIVATE_SENDER.try_into()?)
            .serial_number(Word::from([1, 2, 3, 4u32]))
            .asset(faucet_asset)
            .build()?,
    );

    // The script of this public note is absent from the code tree, so the kernel verifies the
    // `get_id` procedure that the script references.
    let custom_note = NoteBuilder::new(native_account.id(), SmallRng::seed_from_u64(1))
        .code(
            "
            use miden::protocol::active_account

            @note_script
            pub proc main
                exec.active_account::get_id drop drop
            end
            ",
        )
        .build()?;
    let send_notes_script = SendNotesTransactionScript::new(
        &native_account.code_interface(),
        &[PartialNote::from(output_note), PartialNote::from(custom_note.clone())],
    )?;

    let executed_tx = mock_chain
        .build_transaction(native_account.id())
        .foreign_accounts([mock_chain.get_foreign_account_inputs(faucet.id())?])
        .send_notes_script(&send_notes_script)
        .expected_output_note(RawOutputNote::Full(custom_note.clone()))
        .build()?
        .execute()
        .await?;

    let tx_inputs = executed_tx.tx_inputs().clone();
    assert_eq!(tx_inputs.signatures().len(), 1);
    let foreign_inputs = tx_inputs
        .foreign_accounts()
        .get(&faucet.id())
        .context("faucet should be a foreign account")?;
    let blocklist_key = StorageMapKey::new(AccountIdKey::from(native_account.id()).as_word());
    assert!(
        foreign_inputs
            .storage()
            .maps()
            .any(|map| map.get(&blocklist_key) == Some(Word::empty()))
    );
    let custom_script_root = ProcedureRoot::from_raw(custom_note.script().root().into());
    assert!(!tx_inputs.code_tree().contains(&custom_script_root)?);
    assert_eq!(executed_tx.code_patch().created_procedures().len(), 1);
    assert_eq!(
        executed_tx.code_patch().created_procedures(),
        BTreeSet::from([custom_script_root])
    );
    assert_eq!(
        executed_tx.code_patch().dependencies(),
        BTreeSet::from([ProtocolLib::procedure_root("miden::protocol::active_account::get_id")])
    );

    // execute_transaction does not take the full tx inputs as a parameter and signatures do not go
    // through the data store, so they need to be added via the transaction arguments.
    // TODO: This should be addressed in https://github.com/0xMiden/protocol/issues/2293.
    let mut tx_args = tx_inputs.tx_args().clone();
    for signature in tx_inputs.signatures() {
        tx_args.add_signature(signature.clone());
    }
    let data_store = TransactionInputsDataStore::new(tx_inputs.clone())
        .with_code_registry(mock_chain.code_registry());
    let reexecuted_tx = TransactionExecutor::<'_, '_, _, UnreachableAuth>::new(&data_store)
        .execute_transaction(
            tx_inputs.account().id(),
            tx_inputs.ref_block(),
            tx_inputs.input_notes().clone(),
            tx_args,
        )
        .await?;
    assert_eq!(reexecuted_tx.id(), executed_tx.id());

    Ok(())
}

/// Tests that a transaction that encrypts with IES `seal` can be re-executed and proven from its
/// inputs, whose transaction arguments carry the IES seal seed.
#[tokio::test]
async fn sealing_transaction_can_be_reexecuted_from_its_inputs() -> anyhow::Result<()> {
    let recipients = [secret_key(1).public_key(), secret_key(2).public_key()];
    let provable_tx = execute_sealing_transaction(&recipients, SealingAccount::Native).await?;
    let executed_tx = provable_tx.executed_transaction();
    let tx_inputs = executed_tx.tx_inputs().clone();

    let data_store = TransactionInputsDataStore::new(tx_inputs.clone());
    let reexecuted_tx = TransactionExecutor::<'_, '_, _, UnreachableAuth>::new(&data_store)
        .execute_provable_transaction(
            tx_inputs.account().id(),
            tx_inputs.ref_block(),
            tx_inputs.input_notes().clone(),
            tx_inputs.tx_args().clone(),
        )
        .await?;
    assert_eq!(reexecuted_tx.executed_transaction().id(), executed_tx.id());

    let proven_tx = LocalTransactionProver::default().prove(reexecuted_tx)?;
    assert_eq!(proven_tx.id(), executed_tx.id());

    Ok(())
}

/// A failed account-code lookup must retain the datastore error through the executor host and VM.
#[tokio::test]
async fn mast_loading_preserves_data_store_errors() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;
    let tx_inputs = mock_tx.tx_inputs().clone();
    let auth_root = *tx_inputs.account().code().procedures()[0].mast_root();
    let mut data_store = TransactionInputsDataStore::new(tx_inputs.clone());
    // Keep the default packages, but omit the account's code so authentication must fetch it.
    data_store.mast_store = TransactionMastStore::new();
    load_default_packages(&data_store.mast_store);

    let error = TransactionExecutor::<'_, '_, _, UnreachableAuth>::new(&data_store)
        .execute_transaction(
            tx_inputs.account().id(),
            tx_inputs.ref_block(),
            tx_inputs.input_notes().clone(),
            tx_inputs.tx_args().clone(),
        )
        .await
        .unwrap_err();
    let TransactionExecutorError::TransactionProgramExecutionFailed(error) = error else {
        panic!("expected a VM execution error, got {error}");
    };
    let kind = error.into_kind();
    let ProcessorError::MastForestLoad { root_digest, source } = kind else {
        panic!("expected a MAST loading error, got {kind}");
    };
    assert_eq!(root_digest, auth_root);
    let source = source.downcast_ref::<DataStoreError>().expect("original datastore error type");
    assert_eq!(
        source.to_string(),
        format!("MAST forest for {auth_root} is not in transaction inputs")
    );

    Ok(())
}

/// A selected executor must receive every execution path, including the note checker.
#[tokio::test]
async fn custom_program_executor_dispatch() -> anyhow::Result<()> {
    struct RejectingExecutor;

    impl ProgramExecutor for RejectingExecutor {
        fn execute<'a, H: Host + Send + 'a>(
            _program: &'a Program,
            _stack_inputs: StackInputs,
            _advice_inputs: AdviceInputs,
            _options: ExecutionOptions,
            source_context: Option<PackageSourceDebugContext<'a>>,
            _host: &'a mut H,
        ) -> Result<
            impl FutureMaybeSend<Result<ExecutionOutput, ExecutionError>> + 'a,
            ExecutionError,
        > {
            assert!(source_context.is_some(), "custom executors need the package source context");
            Ok(async { Err(ProcessorError::Internal("custom executor selected").into()) })
        }
    }

    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;
    let account_id = mock_tx.account().id();
    let block_ref = mock_tx.tx_inputs().ref_block();
    let executor = TransactionExecutor::<'_, '_, _, UnreachableAuth>::new(&mock_tx)
        .with_program_executor::<RejectingExecutor>();

    let transaction_error = executor
        .execute_transaction(
            account_id,
            block_ref,
            mock_tx.tx_inputs().input_notes().clone(),
            mock_tx.tx_args().clone(),
        )
        .await
        .unwrap_err();

    let script = ExpirationTransactionScript::new(core::num::NonZeroU16::MIN);
    let view_error = executor
        .execute_tx_view_script(account_id, block_ref, script.into(), AdviceInputs::default())
        .await
        .unwrap_err();

    let note = P2idNote::builder()
        .sender(account_id)
        .target(account_id)
        .serial_number(Word::from([1u32; 4]))
        .asset(FungibleAsset::mock(1))
        .build()?;
    let checker_error = NoteConsumptionChecker::new(&executor)
        .check_notes_consumability(
            account_id,
            block_ref,
            vec![note.into()],
            mock_tx.tx_args().clone(),
        )
        .await
        .unwrap_err();
    let NoteCheckerError::PrologueExecution(checker_error) = checker_error else {
        panic!("expected a prologue execution error, got {checker_error}");
    };

    for error in [transaction_error, view_error, checker_error] {
        let TransactionExecutorError::TransactionProgramExecutionFailed(error) = error else {
            panic!("expected a VM execution error, got {error}");
        };
        assert!(matches!(error.kind(), ProcessorError::Internal("custom executor selected")));
    }

    Ok(())
}

// TRANSACTION INPUTS DATA STORE
// ================================================================================================

/// A data store that serves only the data in the given transaction inputs.
///
/// Requests for account witnesses fail, because the partial accounts in the inputs should already
/// contain all witnesses the transaction needs. Code witnesses are served from the inputs, because
/// the executor does not get the code tree of the inputs through `get_transaction_inputs`.
struct TransactionInputsDataStore {
    tx_inputs: TransactionInputs,
    mast_store: TransactionMastStore,
}

impl TransactionInputsDataStore {
    fn new(tx_inputs: TransactionInputs) -> Self {
        let mast_store = TransactionMastStore::new();
        load_default_packages(&mast_store);
        mast_store.load_account_code(tx_inputs.account().code());
        for foreign_account in tx_inputs.foreign_accounts().values() {
            mast_store.load_account_code(foreign_account.code());
        }

        Self { tx_inputs, mast_store }
    }

    /// Serves also the code of the registry, because the inputs do not carry the code of accounts
    /// with [minimal](miden_protocol::account::AccountCode::to_minimal) code.
    fn with_code_registry(self, code_registry: &CodeRegistry) -> Self {
        self.mast_store.insert(Arc::clone(code_registry.mast()));
        self
    }
}

impl DataStore for TransactionInputsDataStore {
    fn get_transaction_inputs(
        &self,
        _account_id: AccountId,
        _ref_blocks: BTreeSet<BlockNumber>,
    ) -> impl FutureMaybeSend<
        Result<(PartialAccount, BlockHeader, ProtocolConfig, PartialBlockchain), DataStoreError>,
    > {
        let inputs = (
            self.tx_inputs.account().clone(),
            self.tx_inputs.block_header().clone(),
            self.tx_inputs.protocol_config().clone(),
            self.tx_inputs.blockchain().clone(),
        );
        async move { Ok(inputs) }
    }

    fn get_foreign_account_inputs(
        &self,
        foreign_account_id: AccountId,
        _ref_block: BlockNumber,
    ) -> impl FutureMaybeSend<Result<AccountInputs, DataStoreError>> {
        let foreign_account = self
            .tx_inputs
            .foreign_accounts()
            .get(&foreign_account_id)
            .cloned()
            .ok_or_else(|| {
                DataStoreError::other(format!("foreign account {foreign_account_id} not in inputs"))
            });
        async move { foreign_account }
    }

    fn get_vault_asset_witnesses(
        &self,
        account_id: AccountId,
        _vault_root: Word,
        _asset_ids: BTreeSet<AssetId>,
    ) -> impl FutureMaybeSend<Result<Vec<AssetWitness>, DataStoreError>> {
        async move {
            Err(DataStoreError::other(format!(
                "asset witnesses of account {account_id} were requested again"
            )))
        }
    }

    fn get_storage_map_witness(
        &self,
        account_id: AccountId,
        _map_root: Word,
        _map_key: StorageMapKey,
    ) -> impl FutureMaybeSend<Result<StorageMapWitness, DataStoreError>> {
        async move {
            Err(DataStoreError::other(format!(
                "storage map witness of account {account_id} was requested again"
            )))
        }
    }

    /// Returns the requested witnesses that the inputs contain.
    fn get_code_witnesses(
        &self,
        code_tree_root: CodeTreeRoot,
        procedure_roots: Vec<ProcedureRoot>,
    ) -> impl FutureMaybeSend<Result<Vec<CodeWitness>, DataStoreError>> {
        let code_tree = self.tx_inputs.code_tree();
        let witnesses = if code_tree.root() == code_tree_root {
            procedure_roots
                .iter()
                .filter_map(|procedure_root| code_tree.open(procedure_root).ok())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        async move {
            if witnesses.is_empty() {
                return Err(DataStoreError::other(format!(
                    "code witnesses of code tree {code_tree_root} are not in the inputs"
                )));
            }
            Ok(witnesses)
        }
    }

    /// Returns no code, because the transaction inputs do not contain code to register.
    fn get_code_to_register(
        &self,
        _procedure_roots: BTreeSet<ProcedureRoot>,
    ) -> impl FutureMaybeSend<Result<Vec<Arc<MastForest>>, DataStoreError>> {
        async move { Ok(Vec::new()) }
    }

    fn get_mast_forest(
        &self,
        procedure_root: ProcedureRoot,
    ) -> impl FutureMaybeSend<Result<Option<LoadedMastForest>, DataStoreError>> {
        async move {
            self.mast_store.get(&procedure_root.as_word()).map(Some).ok_or_else(|| {
                DataStoreError::other(format!(
                    "MAST forest for {procedure_root} is not in transaction inputs"
                ))
            })
        }
    }
}
