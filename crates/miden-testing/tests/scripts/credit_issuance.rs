//! End-to-end tests of the credit issuance and repayment flow.
//!
//! A borrower agrees on the terms of a loan with a credit originator off-chain, before a creditor
//! (a fund) is found. The bond is an NFT of the originator's own faucet, which mints only through
//! `MINT_ON_PAYMENT` notes.
//! - issuance: the borrower creates a private `MINT_ON_PAYMENT` note. The originator shows
//!   creditors the terms and the storage of that note. A creditor that accepts locks the principal
//!   in a private `ESCROW` note. The faucet consumes both notes in one transaction: it mints the
//!   bond into a private `P2ID` note for the creditor, and the principal passes through its vault
//!   into a private `P2ID` loan note for the borrower.
//! - repayment: a private `SWAP` created by the borrower offers the principal plus interest to the
//!   NFT holder in exchange for the NFT, which goes back to the faucet in a public `BURN` payback
//!   note. The borrower can reclaim the `SWAP` from a block height on, e.g. to repay another bond.
//!
//! The terms include neither the borrower nor a creditor. The bond commits to its borrower through
//! the sender commitment in its value, which the `MINT_ON_PAYMENT` script checks against the
//! sender of the note, i.e. the account it pays.
//!
//! The accounts of the counterparties and the notes are private, so the chain holds only
//! commitments to them. Each party derives the notes it expects from what it agreed to and from
//! its own notes, or receives them from their creator off-chain. The NFT faucet is public.
//!
//! A second test shows that the creditor takes the principal back from the `ESCROW` note if the
//! faucet does not consume it.
//!
//! A third test covers the stablecoin side: the issuer confiscates stablecoins from a holder and
//! re-mints them to another account, which leaves the token supply unchanged.
//!
//! A fourth test shows how the issuer tracks its stablecoin through the issuance and the
//! repayment, by decrypting the attachment of every private note holding the stablecoin.
//!
//! A fifth test shows how the originator tracks the bond while it changes hands privately between
//! issuance and repayment.
//!
//! A sixth test shows how the originator freezes the bond, so that its holder cannot transfer it
//! until the originator unfreezes it.
//!
//! A seventh test shows how the originator confiscates the bond and issues its replacement bond to
//! a recovery account.
//!
//! An eighth test shows how the borrower repays a loan whose bond was confiscated: it reclaims the
//! repayment `SWAP`, which no holder can fill anymore, and offers the repayment for the replacement
//! bond instead.

use anyhow::Context;
use miden_protocol::account::auth::{AuthScheme, AuthSecretKey};
use miden_protocol::account::{Account, AccountBuilder, AccountId, AccountType, StorageMapKey};
use miden_protocol::asset::{
    Asset,
    AssetAmount,
    AssetId,
    FungibleAsset,
    NonFungibleAsset,
    TokenSymbol,
};
use miden_protocol::block::BlockNumber;
use miden_protocol::block::account_tree::AccountIdKey;
use miden_protocol::crypto::ecdh::ecgfp5::SecretKey;
use miden_protocol::note::{Note, NoteAssets, NoteDetails, NoteTag, NoteType, PartialNote};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_FEE_FAUCET,
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
    ACCOUNT_ID_SENDER,
};
use miden_protocol::testing::word::WordMockExt;
use miden_protocol::transaction::{
    ExecutedTransaction,
    OutputNote,
    PrivateOutputNote,
    RawOutputNote,
};
use miden_protocol::{Felt, Hasher, Word};
use miden_standards::account::access::pausable::{Pausable, PausableManager};
use miden_standards::account::access::{AccessControl, Authority};
use miden_standards::account::auth::{Approver, AuthSingleSig};
use miden_standards::account::faucets::{
    AssetStatus,
    FungibleFaucet,
    NonFungibleFaucet,
    TokenName,
};
use miden_standards::account::policies::{
    BasicBlocklist,
    BlocklistManager,
    BurnPolicy,
    MintPolicy,
    ReceivePolicy,
    SendPolicy,
    SupplyRestrictionManager,
    SupplyRestrictionPolicy,
    SupplyRestrictionStorage,
    TokenPolicyManager,
    TokenRestriction,
    TokenRestrictionManager,
    TokenRestrictionStorage,
};
use miden_standards::account::wallets::BasicWallet;
use miden_standards::code_builder::CodeBuilder;
use miden_standards::errors::standards::{
    ERR_ACCOUNT_IS_BLOCKED,
    ERR_ESCROW_WRONG_NUMBER_OF_INPUT_NOTES,
    ERR_MINT_ON_PAYMENT_WRONG_NUMBER_OF_INPUT_NOTES,
    ERR_SUPPLY_RESTRICTION_TRANSFER_EXCEEDS_UNRESTRICTED_BALANCE,
    ERR_TOKEN_RESTRICTION_POLICY_SENT_TOKEN_IS_RESTRICTED,
};
use miden_standards::note::config::{
    BlocklistConfig,
    BlocklistConfigNote,
    SupplyRestrictionConfig,
    SupplyRestrictionConfigNote,
};
use miden_standards::note::{
    BurnNote,
    EncryptedAssetsAttachment,
    EncryptedAssetsIssuerKey,
    EscrowNote,
    MintNote,
    MintNoteStorage,
    MintOnPaymentNote,
    MintOnPaymentNoteStorage,
    P2idNote,
    P2idNoteStorage,
    SwapNote,
    SwapReclaim,
    TxFeeNote,
};
use miden_standards::tx_script::SendNotesTransactionScript;
use miden_testing::{
    AccountState,
    Auth,
    MockChain,
    MockChainBuilder,
    MockTransactionBuilder,
    assert_transaction_executor_error,
};
use miden_tx::TransactionExecutorError;
use miden_tx::auth::BasicAuthenticator;
use rand::RngExt;

use super::policy_component;

// CONSTANTS
// ================================================================================================

const PRINCIPAL: u64 = 1000;

/// Fixed interest, regardless of the time passed until repayment.
const INTEREST_PERCENT: u8 = 5;

const VERIFICATION_BASE_FEE: u32 = 500;

/// The fee asset every account starts with, enough to pay for all of its transactions.
const INITIAL_FEE_BALANCE: u64 = 1_000_000;

/// The block height from which the borrower can reclaim a repayment note that no holder filled.
const REPAYMENT_RECLAIM_HEIGHT: u32 = 50;

// AGREED TERMS
// ================================================================================================

/// The terms of the loan as the originator offers them to creditors.
///
/// Here they are the interest and a salt. They include neither the borrower, nor a creditor, nor
/// the principal: the asset value of the bond (the NFT hash) commits to the borrower
/// and to the principal next to the terms.
struct CreditTerms {
    interest_percent: u8,
    salt: Word,
}

impl CreditTerms {
    /// Returns the commitment to the terms, which the asset value of the bond commits to.
    fn commitment(&self) -> Word {
        let mut elements = vec![Felt::from(self.interest_percent)];
        elements.extend(self.salt);

        Hasher::hash_elements(&elements)
    }
}

/// What the originator and the borrower know about the loan they agreed on off-chain.
///
/// A creditor is shown only the [`CreditTerms`], the principal and the storage of the borrower's
/// `MINT_ON_PAYMENT` note (see [`creditor_escrow_note`]).
struct Loan {
    nft_faucet_id: AccountId,
    stablecoin_faucet_id: AccountId,
    borrower_id: AccountId,
    principal: AssetAmount,
    interest_percent: u8,
    salt: Word,
    /// The seed of the serial numbers of the repayment notes, which a creditor does not learn.
    note_seed: Word,
}

/// The notes of the flow whose serial numbers are derived from the note seed of the [`Loan`].
///
/// The discriminant separates the serial numbers of the notes.
#[derive(Clone, Copy)]
enum CreditNote {
    Repayment = 0,
    Burn = 1,
}

impl Loan {
    /// Returns the terms as the originator offers them to creditors.
    fn terms(&self) -> CreditTerms {
        CreditTerms {
            interest_percent: self.interest_percent,
            salt: self.salt,
        }
    }

    /// Returns the serial number of the given note.
    ///
    /// It is the hash of the note seed and the note as a domain separator.
    fn serial_number(&self, note: CreditNote) -> Word {
        Hasher::hash_double_word(&[self.note_seed, Word::from([note as u32, 0, 0, 0])])
    }

    fn principal(&self) -> anyhow::Result<Asset> {
        Ok(FungibleAsset::new(self.stablecoin_faucet_id, self.principal.as_u64())?.into())
    }

    /// Returns the amount of the principal plus interest.
    fn repayment_amount(&self) -> anyhow::Result<AssetAmount> {
        let interest = compute_interest(self.principal, self.interest_percent)?;
        Ok((self.principal + interest)?)
    }

    /// Returns the principal plus interest.
    fn repayment(&self) -> anyhow::Result<Asset> {
        Ok(
            FungibleAsset::new(self.stablecoin_faucet_id, self.repayment_amount()?.as_u64())?
                .into(),
        )
    }

    /// Returns the private `MINT_ON_PAYMENT` note with which the borrower asks the faucet to mint
    /// the bond to whoever pays the borrower the principal.
    ///
    /// Its serial number is random and only shared with the originator.
    fn mint_note(&self) -> anyhow::Result<Note> {
        let mint_note = MintOnPaymentNote::builder()
            .sender(self.borrower_id)
            .faucet_id(self.nft_faucet_id)
            .terms_commitment(self.terms().commitment())
            .payment_asset(self.principal()?)
            .generate_serial_number(&mut rand::rng())
            .build()?;

        Ok(mint_note.into())
    }

    /// Returns the details, i.e. the recipient and the assets, of the private `P2ID` loan note,
    /// which the borrower computes from its own account ID and the serial number of its
    /// `MINT_ON_PAYMENT` note (see [`borrower_finds_loan_note`]).
    fn loan_note_details(&self, mint_note: &Note) -> anyhow::Result<NoteDetails> {
        let loan_note = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?
            .payment_note(
                self.borrower_id,
                mint_note.recipient().serial_num(),
                self.principal()?,
            )?;

        Ok(loan_note.details().clone())
    }

    /// Returns the public `BURN` note that `holder` of `bond` creates when filling the repayment
    /// note.
    ///
    /// [`BurnNote`] targets a public faucet as a network account. A wallet that creates a note
    /// with such a target asks the target for the note's fee, which only a network account
    /// answers, so the note is built without the target.
    fn burn_note(&self, holder: AccountId, bond: NonFungibleAsset) -> anyhow::Result<Note> {
        let burn_note: Note = BurnNote::builder()
            .sender(holder)
            .asset(bond)
            .serial_number(self.serial_number(CreditNote::Burn))
            .build()?
            .into();

        Ok(Note::new(
            burn_note.assets().clone(),
            *burn_note.metadata().partial_metadata(),
            burn_note.recipient().clone(),
        ))
    }

    /// Returns the private `SWAP` note the borrower repays the loan with: the holder of `bond`
    /// takes the principal plus interest and sends the bond to the faucet in a public `BURN`
    /// payback note.
    ///
    /// The borrower can reclaim the note from [`REPAYMENT_RECLAIM_HEIGHT`] on, e.g. if the bond is
    /// confiscated before a holder fills the note.
    fn repayment_note(&self, bond: NonFungibleAsset) -> anyhow::Result<Note> {
        // the recipient and the tag of the `BURN` note are the same whoever holds the bond
        let burn_note = self.burn_note(self.borrower_id, bond)?;

        let repayment_note = SwapNote::builder()
            .sender(self.borrower_id)
            .offered_asset(self.repayment()?)
            .requested_asset(bond)
            .serial_number(self.serial_number(CreditNote::Repayment))
            .note_type(NoteType::Private)
            .payback_note_type(NoteType::Public)
            .payback_recipient(burn_note.recipient().clone())
            .payback_tag(burn_note.metadata().tag())
            .reclaim(SwapReclaim::new(
                self.borrower_id,
                BlockNumber::from(REPAYMENT_RECLAIM_HEIGHT),
            )?)
            .build()?;

        Ok(repayment_note.into())
    }
}

/// Returns the private `ESCROW` note in which the creditor pays `principal` for the bond of the
/// loan with the given terms, and the private `P2ID` bond note in which the creditor receives the
/// bond.
///
/// The creditor is shown the terms and the storage of the borrower's `MINT_ON_PAYMENT` note, but
/// neither the serial number of that note nor the borrower. It checks that the note is for the
/// originator's faucet, commits to the terms and asks for exactly the principal, and recomputes
/// the bond from the storage.
///
/// The creditor computes the bond note from its own account ID and the serial number of its
/// `ESCROW` note.
fn creditor_escrow_note(
    creditor_id: AccountId,
    nft_faucet_id: AccountId,
    terms: &CreditTerms,
    principal: Asset,
    mint_note_storage: MintOnPaymentNoteStorage,
) -> anyhow::Result<(EscrowNote, Note)> {
    anyhow::ensure!(
        mint_note_storage.faucet_id() == nft_faucet_id,
        "the bond must be an asset of the originator's faucet"
    );
    anyhow::ensure!(
        mint_note_storage.terms_commitment() == terms.commitment(),
        "the `MINT_ON_PAYMENT` note must commit to the terms"
    );
    let principal_commitment = NoteAssets::new(vec![principal])?.commitment();
    anyhow::ensure!(
        mint_note_storage.payment_assets_commitment() == principal_commitment,
        "the `MINT_ON_PAYMENT` note must ask for exactly the principal"
    );

    let bond = NonFungibleAsset::from_parts(
        nft_faucet_id,
        MintOnPaymentNoteStorage::compute_asset_value(
            terms.commitment(),
            principal_commitment,
            mint_note_storage.sender_commitment(),
        ),
    );

    let escrow_note = EscrowNote::builder()
        .sender(creditor_id)
        .asset(principal)
        .sibling_script_root(MintOnPaymentNote::script_root())
        .sibling_storage_commitment(mint_note_storage.commitment())
        .delivery_assets(NoteAssets::new(vec![bond.into()])?)
        .generate_serial_number(&mut rand::rng())
        .build()?;

    // the faucet sends the bond note, which is private and has the default tag
    let bond_note = mint_note_storage.minted_note(creditor_id, escrow_note.serial_number());

    Ok((escrow_note, bond_note))
}

/// Returns the fixed interest owed on `principal`.
fn compute_interest(principal: AssetAmount, interest_percent: u8) -> anyhow::Result<AssetAmount> {
    let interest = u128::from(principal.as_u64()) * u128::from(interest_percent) / 100;
    let interest = u64::try_from(interest).context("interest does not fit into a u64")?;

    Ok(AssetAmount::new(interest)?)
}

// TEST SETUP
// ================================================================================================

/// The accounts of the flow and the loan the originator and the borrower agreed on.
///
/// `creditor`, `borrower`, `other_fund` and `recovery` are the parties' own copies of their
/// private account states, which [`commit_private`] keeps current. The other fund is a second
/// creditor, to which the creditor can transfer the bond. The recovery account receives the
/// replacement of a bond the originator confiscates. The originator signs the transactions of the
/// NFT faucet with the key in `nft_faucet_authenticator`.
struct TestSetup {
    creditor: Account,
    borrower: Account,
    other_fund: Account,
    recovery: Account,
    nft_faucet: Account,
    nft_faucet_authenticator: BasicAuthenticator,
    stablecoin_asset_id: AssetId,
    loan: Loan,
}

impl TestSetup {
    /// Creates the private wallets of the parties and the NFT faucet on a fee-charging mock chain,
    /// deploys the faucet and agrees on the loan.
    ///
    /// The stablecoin is issued by the faucet of [`add_stablecoin_faucet`] with
    /// `stablecoin_issuer_key`, if provided, and otherwise by a faucet without transfer policies.
    /// The NFT faucet applies `bond_send_policy` to the notes holding the bond, if provided. The
    /// creditor holds the principal and the borrower holds the interest upfront, so it can repay
    /// the full amount after receiving the principal. Every account holds the fee asset to pay for
    /// its transactions.
    async fn new(
        stablecoin_issuer_key: Option<EncryptedAssetsIssuerKey>,
        bond_send_policy: Option<SendPolicy>,
    ) -> anyhow::Result<(MockChain, Self)> {
        let principal = AssetAmount::new(PRINCIPAL)?;
        let interest = compute_interest(principal, INTEREST_PERCENT)?;

        let mut builder = MockChain::builder().verification_base_fee(VERIFICATION_BASE_FEE);
        let stablecoin_faucet_id = match stablecoin_issuer_key {
            Some(issuer_key) => add_stablecoin_faucet(
                &mut builder,
                AccountId::mock_private(1),
                (principal + interest)?,
                issuer_key,
            )?
            .id(),
            None => AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET)?,
        };
        let creditor = add_private_wallet(
            &mut builder,
            [
                fee_asset(INITIAL_FEE_BALANCE)?,
                FungibleAsset::new(stablecoin_faucet_id, principal.as_u64())?.into(),
            ],
        )?;
        let borrower = add_private_wallet(
            &mut builder,
            [
                fee_asset(INITIAL_FEE_BALANCE)?,
                FungibleAsset::new(stablecoin_faucet_id, interest.as_u64())?.into(),
            ],
        )?;
        let other_fund = add_private_wallet(&mut builder, [fee_asset(INITIAL_FEE_BALANCE)?])?;
        let recovery = add_private_wallet(&mut builder, [fee_asset(INITIAL_FEE_BALANCE)?])?;
        let (nft_faucet, nft_faucet_authenticator) =
            create_nft_faucet(builder.rng_mut().random(), bond_send_policy)?;
        // the faucet is funded with the fee asset by a `P2ID` note, consumed when it is deployed
        let funding_note = builder.add_p2id_note(
            AccountId::try_from(ACCOUNT_ID_SENDER)?,
            nft_faucet.id(),
            &[fee_asset(INITIAL_FEE_BALANCE)?],
            NoteType::Public,
        )?;
        let mut mock_chain = builder.build()?;

        let deploy_nft_faucet_tx = mock_chain
            .build_transaction(nft_faucet.clone())
            .authenticated_input_note(funding_note.id())
            .authenticator(Some(nft_faucet_authenticator.clone()))
            .native_fee_auth_args()
            .build()?
            .execute()
            .await?;
        commit(&mut mock_chain, &deploy_nft_faucet_tx)?;

        let loan = Loan {
            nft_faucet_id: nft_faucet.id(),
            stablecoin_faucet_id,
            borrower_id: borrower.id(),
            principal,
            interest_percent: INTEREST_PERCENT,
            salt: Word::mock(1),
            note_seed: rand::rng().random(),
        };

        let setup = Self {
            creditor,
            borrower,
            other_fund,
            recovery,
            nft_faucet,
            nft_faucet_authenticator,
            stablecoin_asset_id: AssetId::new_fungible(stablecoin_faucet_id),
            loan,
        };

        Ok((mock_chain, setup))
    }

    /// Returns the builder of a transaction of the deployed NFT faucet, which the originator signs
    /// and which pays its fee in the native fee asset.
    fn nft_faucet_transaction<'chain>(
        &self,
        mock_chain: &'chain MockChain,
    ) -> MockTransactionBuilder<'chain> {
        mock_chain
            .build_transaction(self.nft_faucet.id())
            .authenticator(Some(self.nft_faucet_authenticator.clone()))
            .native_fee_auth_args()
    }

    /// Executes the issuance of the bond and returns the bond: the borrower sends its
    /// `MINT_ON_PAYMENT` note, the creditor its `ESCROW` note, the faucet consumes both notes, the
    /// creditor takes the bond from the bond note and the borrower the principal from the loan
    /// note.
    ///
    /// The stablecoin must be issued by a faucet without transfer policies.
    async fn issue_bond(&mut self, mock_chain: &mut MockChain) -> anyhow::Result<NonFungibleAsset> {
        let nft_faucet_id = self.nft_faucet.id();

        let mint_note =
            send_note(mock_chain, &mut self.borrower, self.loan.mint_note()?, []).await?;
        let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;
        let (escrow_note, bond_note) = creditor_escrow_note(
            self.creditor.id(),
            nft_faucet_id,
            &self.loan.terms(),
            self.loan.principal()?,
            mint_note_storage,
        )?;
        let escrow_note = send_note(mock_chain, &mut self.creditor, escrow_note.into(), []).await?;

        let issue_tx = self
            .issue_transaction(mock_chain, mint_note.clone(), escrow_note)
            .build()?
            .execute()
            .await?;
        commit(mock_chain, &issue_tx)?;

        let loan_note = borrower_finds_loan_note(
            mock_chain,
            &mint_note,
            self.loan.loan_note_details(&mint_note)?,
        )?;
        consume_note(mock_chain, &mut self.borrower, loan_note, []).await?;

        // Adding the bond to the vault invokes the faucet's asset callback, so the faucet is a
        // foreign account of this transaction.
        consume_note(mock_chain, &mut self.creditor, bond_note, [nft_faucet_id]).await?;

        let bond = mint_note_storage.asset();
        assert_eq!(self.creditor.vault().get(bond.id()), Some(bond.into()));

        Ok(bond)
    }

    /// Executes a transaction of the NFT faucet, signed by the originator, that calls the
    /// `procedure` of the token restriction manager for the bond, and adds it to the chain.
    async fn originator_restricts_bond(
        &self,
        mock_chain: &mut MockChain,
        procedure: &str,
        bond: NonFungibleAsset,
    ) -> anyhow::Result<()> {
        let token_id = bond.id().asset_class();
        let tx_script = CodeBuilder::default()
            .with_dynamically_linked_package(TokenRestrictionManager::code())?
            .compile_tx_script(format!(
                "
                @transaction_script
                pub proc main
                    push.{prefix} push.{suffix}
                    # => [token_id_suffix, token_id_prefix]

                    call.::miden::standards::components::faucets::policies::transfer::token_restriction::manager::{procedure}
                    # => [pad(16), pad(2)]

                    drop drop
                    # => [pad(16)]
                end
                ",
                prefix = token_id.prefix(),
                suffix = token_id.suffix(),
            ))?;

        let restrict_tx = self
            .nft_faucet_transaction(mock_chain)
            .tx_script(tx_script)
            .build()?
            .execute()
            .await?;
        commit(mock_chain, &restrict_tx)
    }

    /// Executes a transaction of the NFT faucet, signed by the originator, that confiscates the
    /// bond and issues its replacement bond, derived with `salt`, into the private
    /// `replacement_note`, and adds it to the chain.
    async fn originator_confiscates_bond(
        &self,
        mock_chain: &mut MockChain,
        bond: NonFungibleAsset,
        salt: Word,
        replacement_note: &Note,
    ) -> anyhow::Result<()> {
        let bond_id = bond.id().asset_class();
        let tx_script = CodeBuilder::default()
            .with_dynamically_linked_package(TokenRestrictionManager::code())?
            .compile_tx_script(format!(
                "
                use miden::protocol::output_note

                @transaction_script
                pub proc main
                    push.{recipient} push.{note_type} push.{tag} push.{salt}
                    push.{bond_id_prefix} push.{bond_id_suffix}
                    # => [bond_id_suffix, bond_id_prefix, SALT, tag, note_type, RECIPIENT]

                    call.::miden::standards::components::faucets::policies::transfer::token_restriction::manager::confiscate
                    # => [note_idx, pad(15), pad(12)]

                    exec.output_note::seal
                    # => [pad(27)]

                    exec.::miden::core::sys::truncate_stack
                    # => [pad(16)]
                end
                ",
                recipient = replacement_note.recipient().digest(),
                note_type = replacement_note.metadata().note_type() as u8,
                tag = replacement_note.metadata().tag(),
                bond_id_suffix = bond_id.suffix(),
                bond_id_prefix = bond_id.prefix(),
            ))?;

        let confiscate_tx = self
            .nft_faucet_transaction(mock_chain)
            .tx_script(tx_script)
            .build()?
            .execute()
            .await?;
        let [created_note] = non_fee_output_notes(&confiscate_tx)[..] else {
            anyhow::bail!("confiscating must create exactly the replacement note");
        };
        assert_eq!(created_note.id(), replacement_note.id());
        commit(mock_chain, &confiscate_tx)
    }

    /// Returns the restriction of the bond in the latest committed state of the NFT faucet.
    fn bond_restriction(
        &self,
        mock_chain: &MockChain,
        bond: NonFungibleAsset,
    ) -> anyhow::Result<TokenRestriction> {
        let nft_faucet = mock_chain.committed_account(self.nft_faucet.id())?;
        Ok(TokenRestrictionStorage::get_restriction(
            nft_faucet.storage(),
            bond.id().asset_class(),
        )?)
    }

    /// Returns the builder of the transaction in which the NFT faucet issues the bond.
    ///
    /// The faucet consumes the `MINT_ON_PAYMENT` note first and the `ESCROW` note second, both as
    /// authenticated input notes. Both output notes are derived from the two input notes.
    fn issue_transaction<'chain>(
        &self,
        mock_chain: &'chain MockChain,
        mint_note: Note,
        escrow_note: Note,
    ) -> MockTransactionBuilder<'chain> {
        self.nft_faucet_transaction(mock_chain)
            .authenticated_input_notes([mint_note, escrow_note])
    }
}

// TEST
// ================================================================================================

/// Runs the full credit lifecycle: issuance of the bond NFT against the principal, and repayment
/// of the principal plus interest against burning the bond.
#[tokio::test]
async fn credit_issuance_and_repayment() -> anyhow::Result<()> {
    // the stablecoin faucet attaches the details of every private note holding the stablecoin,
    // encrypted to the stablecoin issuer's key
    let issuer_secret_key = SecretKey::with_rng(&mut rand::rng());
    let (mut mock_chain, mut setup) =
        TestSetup::new(Some(EncryptedAssetsIssuerKey::new(issuer_secret_key.public_key())), None)
            .await?;
    let nft_faucet_id = setup.nft_faucet.id();
    let stablecoin_faucet_id = setup.loan.stablecoin_faucet_id;
    let repayment_amount = setup.loan.repayment_amount()?;

    // STEP 1: the borrower agrees on the terms with the originator and asks for the bond
    // --------------------------------------------------------------------------------------------

    // No creditor is known yet. The borrower shares the private `MINT_ON_PAYMENT` note with the
    // originator off-chain.
    let mint_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.loan.mint_note()?, []).await?;
    assert!(mint_note.assets().is_empty());

    // STEP 2: the originator offers the loan and the creditor escrows the principal
    // --------------------------------------------------------------------------------------------

    // the originator shows the creditor the terms and the storage of the `MINT_ON_PAYMENT` note,
    // but neither the note's serial number nor its sender
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;

    // the creditor checks the storage against the terms and creates its `ESCROW` note
    let (escrow_note, bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        nft_faucet_id,
        &setup.loan.terms(),
        setup.loan.principal()?,
        mint_note_storage,
    )?;
    let bond = mint_note_storage.asset();

    // the creditor shares the `ESCROW` note, with its attachment, with the originator off-chain
    let escrow_note =
        send_note(&mut mock_chain, &mut setup.creditor, escrow_note.into(), [stablecoin_faucet_id])
            .await?;
    assert_eq!(
        setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // STEP 3: the faucet consumes the `MINT_ON_PAYMENT` and `ESCROW` notes in one transaction
    // --------------------------------------------------------------------------------------------

    // neither note is consumed without the other
    for (input_note, expected_error) in [
        (&mint_note, ERR_MINT_ON_PAYMENT_WRONG_NUMBER_OF_INPUT_NOTES),
        (&escrow_note, ERR_ESCROW_WRONG_NUMBER_OF_INPUT_NOTES),
    ] {
        let result = setup
            .nft_faucet_transaction(&mock_chain)
            .authenticated_input_note(input_note.clone())
            .build()?
            .execute()
            .await;
        assert_transaction_executor_error!(result, expected_error);
    }

    // the faucet holds no stablecoins, so it can only fund the loan note with the principal that
    // the `ESCROW` note adds to its vault
    let nft_faucet_account = mock_chain.committed_account(nft_faucet_id)?;
    assert_eq!(
        nft_faucet_account.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // moving the principal into the loan note invokes the stablecoin faucet's send policy
    let issue_tx = setup
        .issue_transaction(&mock_chain, mint_note.clone(), escrow_note)
        .foreign_accounts([mock_chain.get_foreign_account_inputs(stablecoin_faucet_id)?])
        .build()?
        .execute()
        .await?;
    let [bond_note_header, loan_note_header] = non_fee_output_notes(&issue_tx)[..] else {
        anyhow::bail!("the faucet must create exactly the bond note and the loan note");
    };

    // the bond note has no attachment, so it is the note the creditor computed
    assert_eq!(bond_note_header.metadata().note_type(), NoteType::Private);
    assert_eq!(bond_note_header.id(), bond_note.id());
    assert_eq!(loan_note_header.metadata().note_type(), NoteType::Private);
    commit(&mut mock_chain, &issue_tx)?;

    // the bond is issued, and the principal only passed through the faucet's vault
    let nft_faucet_account = mock_chain.committed_account(nft_faucet_id)?;
    assert_eq!(
        nft_faucet_account.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );
    assert_eq!(
        NonFungibleFaucet::get_asset_status(nft_faucet_account.storage(), bond.to_value_word())?,
        AssetStatus::Issued,
    );

    // STEP 4: the creditor sees the bond note on-chain and consumes it
    // --------------------------------------------------------------------------------------------

    assert!(mock_chain.is_note_committed(&bond_note.id()));

    consume_note(&mut mock_chain, &mut setup.creditor, bond_note, []).await?;

    // the chain only commits to the creditor's state, so the creditor checks its own copy
    assert_eq!(setup.creditor.vault().get(bond.id()), Some(bond.into()));
    assert_eq!(
        setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // STEP 5: the borrower finds the loan note on-chain and consumes it
    // --------------------------------------------------------------------------------------------

    // The loan note's ID commits to the attachment of the stablecoin faucet, so the borrower finds
    // the note among the output notes of the transaction that consumed its `MINT_ON_PAYMENT` note.
    let loan_note = borrower_finds_loan_note(
        &mock_chain,
        &mint_note,
        setup.loan.loan_note_details(&mint_note)?,
    )?;
    assert!(loan_note.has_attachments());
    assert_eq!(loan_note.id(), loan_note_header.id());
    assert!(mock_chain.is_note_committed(&loan_note.id()));

    consume_note(&mut mock_chain, &mut setup.borrower, loan_note, [stablecoin_faucet_id]).await?;

    assert_eq!(setup.borrower.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    // STEP 6: the borrower repays the loan with a private repayment `SWAP` note
    // --------------------------------------------------------------------------------------------

    let repayment_note = send_note(
        &mut mock_chain,
        &mut setup.borrower,
        setup.loan.repayment_note(bond)?,
        [stablecoin_faucet_id],
    )
    .await?;

    assert_eq!(
        setup.borrower.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // STEP 7: the creditor gets the repayment note from the borrower and consumes it
    // --------------------------------------------------------------------------------------------

    assert!(mock_chain.is_note_committed(&repayment_note.id()));

    // the creditor cannot derive the repayment note, so the borrower shares it off-chain
    let consume_repayment_note_tx =
        consume_note(&mut mock_chain, &mut setup.creditor, repayment_note, [stablecoin_faucet_id])
            .await?;

    assert_eq!(setup.creditor.vault().get(bond.id()), None);
    assert_eq!(setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    // STEP 8: the consumption created a public `BURN` note for the faucet carrying the bond
    // --------------------------------------------------------------------------------------------

    let [RawOutputNote::Full(burn_note)] = non_fee_output_notes(&consume_repayment_note_tx)[..]
    else {
        anyhow::bail!("filling the repayment note must create exactly the full `BURN` note");
    };
    assert_eq!(burn_note, &setup.loan.burn_note(setup.creditor.id(), bond)?);
    assert!(mock_chain.is_note_committed(&burn_note.id()));

    // STEP 9: the faucet consumes the `BURN` note in a transaction the originator signs
    // --------------------------------------------------------------------------------------------

    let consume_burn_note_tx = setup
        .nft_faucet_transaction(&mock_chain)
        .authenticated_input_note(burn_note.id())
        .build()?
        .execute()
        .await?;
    commit(&mut mock_chain, &consume_burn_note_tx)?;

    let nft_faucet_account = mock_chain.committed_account(nft_faucet_id)?;
    assert_eq!(
        NonFungibleFaucet::get_asset_status(nft_faucet_account.storage(), bond.to_value_word())?,
        AssetStatus::Burned,
    );

    Ok(())
}

/// The creditor takes the principal back by consuming its `ESCROW` note, e.g. if the originator
/// does not issue the bond. No bond is issued.
#[tokio::test]
async fn creditor_reclaims_escrowed_principal() -> anyhow::Result<()> {
    let (mut mock_chain, mut setup) = TestSetup::new(None, None).await?;

    let mint_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.loan.mint_note()?, []).await?;
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;
    let (escrow_note, _bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        setup.nft_faucet.id(),
        &setup.loan.terms(),
        setup.loan.principal()?,
        mint_note_storage,
    )?;
    let escrow_note =
        send_note(&mut mock_chain, &mut setup.creditor, escrow_note.into(), []).await?;
    assert_eq!(
        setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    let reclaim_tx = consume_note(&mut mock_chain, &mut setup.creditor, escrow_note, []).await?;

    assert!(non_fee_output_notes(&reclaim_tx).is_empty());
    assert_eq!(
        setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?,
        setup.loan.principal
    );
    let nft_faucet_account = mock_chain.committed_account(setup.nft_faucet.id())?;
    assert_eq!(
        NonFungibleFaucet::get_asset_status(
            nft_faucet_account.storage(),
            mint_note_storage.asset().to_value_word()
        )?,
        AssetStatus::NotIssued,
    );

    Ok(())
}

/// The stablecoin issuer confiscates part of a holder's balance and re-mints it to a recovery
/// account, e.g. after the holder lost access to its keys.
///
/// The holder is blocked until the amount is confiscated, so it cannot move the amount away in the
/// meantime. Confiscating removes the amount from the token supply and re-minting adds it back, so
/// the net effect on the token supply is zero. The holder's balance is unchanged, but after it is
/// unblocked it can only spend the part that is not confiscated.
#[tokio::test]
async fn stablecoin_confiscation_and_remint() -> anyhow::Result<()> {
    const HOLDER_AMOUNT: u32 = 500;
    const CONFISCATED_AMOUNT: u32 = 300;
    const SPENDABLE_AMOUNT: u32 = HOLDER_AMOUNT - CONFISCATED_AMOUNT;
    let holder_amount = AssetAmount::from(HOLDER_AMOUNT);
    let confiscated = AssetAmount::from(CONFISCATED_AMOUNT);

    let mut builder = MockChain::builder();
    let issuer_id = AccountId::mock_private(1);
    let issuer_secret_key = SecretKey::with_rng(&mut rand::rng());

    // the holder already holds all stablecoins in circulation
    let stablecoin_faucet = add_stablecoin_faucet(
        &mut builder,
        issuer_id,
        holder_amount,
        EncryptedAssetsIssuerKey::new(issuer_secret_key.public_key()),
    )?;
    let stablecoin_faucet_id = stablecoin_faucet.id();
    let holder_asset = FungibleAsset::new(stablecoin_faucet_id, holder_amount.as_u64())?;

    let holder = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        [holder_asset.into()],
    )?;
    let recovery =
        builder.add_existing_wallet(Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos })?;

    // the issuer's notes to block and unblock the holder
    let [block_note, unblock_note] = [
        BlocklistConfig::BlockAccount { account: holder.id() },
        BlocklistConfig::UnblockAccount { account: holder.id() },
    ]
    .map(|config| {
        BlocklistConfigNote::builder()
            .sender(issuer_id)
            .target(stablecoin_faucet_id)
            .config(config)
            .serial_number(rand::rng().random())
            .build()
            .map(Note::from)
    });
    let (block_note, unblock_note) = (block_note?, unblock_note?);

    // the issuer's notes to confiscate the holder's stablecoins and re-mint them to the recovery
    // account in a public `P2ID` note
    let confiscate_note: Note = SupplyRestrictionConfigNote::builder()
        .sender(issuer_id)
        .target(stablecoin_faucet_id)
        .config(SupplyRestrictionConfig::Confiscate {
            account: holder.id(),
            amount: confiscated,
        })
        .serial_number(rand::rng().random())
        .build()?
        .into();
    let remint_note: Note = MintNote::builder()
        .sender(issuer_id)
        .mint_storage(MintNoteStorage::new_public_output(
            P2idNoteStorage::new(recovery.id()).into_recipient(rand::rng().random()),
            FungibleAsset::new(stablecoin_faucet_id, confiscated.as_u64())?,
            NoteTag::with_account_target(recovery.id()),
        )?)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    for note in [&block_note, &confiscate_note, &remint_note, &unblock_note] {
        builder.add_output_note(RawOutputNote::Full(note.clone()));
    }

    let mut mock_chain = builder.build()?;
    let supply_before_confiscation = stablecoin_token_supply(&mock_chain, stablecoin_faucet_id)?;

    // STEP 1: the issuer blocks the holder, so its balance cannot change anymore
    // --------------------------------------------------------------------------------------------

    mock_chain.consume_notes_and_commit(stablecoin_faucet_id, [block_note]).await?;

    let result =
        send_stablecoins(&mock_chain, &holder, stablecoin_faucet_id, SPENDABLE_AMOUNT).await?;
    assert_transaction_executor_error!(result, ERR_ACCOUNT_IS_BLOCKED);

    // STEP 2: the faucet consumes the confiscate note
    // --------------------------------------------------------------------------------------------

    mock_chain
        .consume_notes_and_commit(stablecoin_faucet_id, [confiscate_note])
        .await?;

    assert_eq!(
        stablecoin_token_supply(&mock_chain, stablecoin_faucet_id)?,
        (holder_amount - confiscated)?
    );
    assert_eq!(confiscated_amount(&mock_chain, stablecoin_faucet_id, holder.id())?, confiscated);

    // STEP 3: the faucet consumes the `MINT` note, re-minting the amount to the recovery account
    // --------------------------------------------------------------------------------------------

    let remint_tx =
        mock_chain.consume_notes_and_commit(stablecoin_faucet_id, [remint_note]).await?;
    let [RawOutputNote::Full(p2id_note)] = remint_tx.output_notes().iter().collect::<Vec<_>>()[..]
    else {
        anyhow::bail!("the faucet must create exactly the full `P2ID` note");
    };
    let receive_tx = mock_chain
        .build_transaction(recovery.id())
        .authenticated_input_note(p2id_note.clone())
        .foreign_accounts(vec![mock_chain.get_foreign_account_inputs(stablecoin_faucet_id)?])
        .build()?
        .execute()
        .await?;
    commit(&mut mock_chain, &receive_tx)?;

    let stablecoin_asset_id = AssetId::new_fungible(stablecoin_faucet_id);
    let recovery_account = mock_chain.committed_account(recovery.id())?;
    assert_eq!(recovery_account.vault().get_balance(stablecoin_asset_id)?, confiscated);

    // the confiscation and the re-mint cancel out
    assert_eq!(
        stablecoin_token_supply(&mock_chain, stablecoin_faucet_id)?,
        supply_before_confiscation
    );

    // STEP 4: the issuer unblocks the holder, which can spend only what is not confiscated
    // --------------------------------------------------------------------------------------------

    mock_chain
        .consume_notes_and_commit(stablecoin_faucet_id, [unblock_note])
        .await?;

    let holder_account = mock_chain.committed_account(holder.id())?;
    assert_eq!(holder_account.vault().get_balance(stablecoin_asset_id)?, holder_amount);

    let result =
        send_stablecoins(&mock_chain, &holder, stablecoin_faucet_id, SPENDABLE_AMOUNT + 1).await?;
    assert_transaction_executor_error!(
        result,
        ERR_SUPPLY_RESTRICTION_TRANSFER_EXCEEDS_UNRESTRICTED_BALANCE
    );

    let send_tx =
        send_stablecoins(&mock_chain, &holder, stablecoin_faucet_id, SPENDABLE_AMOUNT).await??;
    commit(&mut mock_chain, &send_tx)?;

    // the issuer decrypts the private note in which the holder sent the spendable amount
    let (_, sent_details) = issuer_decrypts_new_note(&mock_chain, &issuer_secret_key)?;
    assert_eq!(
        sent_details.assets(),
        &NoteAssets::new(vec![
            FungibleAsset::new(stablecoin_faucet_id, SPENDABLE_AMOUNT.into())?.into()
        ])?
    );

    let holder_account = mock_chain.committed_account(holder.id())?;
    assert_eq!(holder_account.vault().get_balance(stablecoin_asset_id)?, confiscated);

    Ok(())
}

/// The stablecoin issuer tracks the private notes in which the principal moves from the creditor
/// to the borrower and the principal plus interest moves back.
///
/// The creditor and the borrower have private accounts, so a block holds only the new commitments
/// to their states (see [`commit_private`]) and does not show how their balances change. The
/// stablecoin faucet's send policy attaches the details of every private note holding the
/// stablecoin, encrypted to the issuer's public key. The chain holds only the note's header and
/// attachments, so of all observers of the chain, only the issuer learns what the note holds and
/// which nullifier it has. The issuer thus tracks the out-flow of stablecoins from the sender when
/// the note is created, and their in-flow to the consumer when the note's nullifier appears
/// on-chain.
#[tokio::test]
async fn issuer_tracks_private_stablecoin_transfers() -> anyhow::Result<()> {
    let issuer_secret_key = SecretKey::with_rng(&mut rand::rng());
    // The creditor holds the principal and the borrower holds the interest, which are all
    // stablecoins in circulation. The faucet is public: every transfer of the stablecoin invokes
    // the faucet's callbacks as a foreign account, so the holder executing the transfer needs the
    // faucet's code and storage, which the chain provides only for a public account.
    let (mut mock_chain, mut setup) =
        TestSetup::new(Some(EncryptedAssetsIssuerKey::new(issuer_secret_key.public_key())), None)
            .await?;
    let stablecoin_faucet_id = setup.loan.stablecoin_faucet_id;
    let principal = setup.loan.principal()?;
    let repayment_amount = setup.loan.repayment_amount()?;

    // STEP 1: the creditor escrows the principal in the private `ESCROW` note
    // --------------------------------------------------------------------------------------------

    // the borrower's `MINT_ON_PAYMENT` note holds no stablecoins
    let mint_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.loan.mint_note()?, []).await?;
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;
    let bond = mint_note_storage.asset();
    let (escrow_note, bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        setup.nft_faucet.id(),
        &setup.loan.terms(),
        principal,
        mint_note_storage,
    )?;

    // the creditor shares the note, with its attachment, with the originator off-chain
    let escrow_note =
        send_note(&mut mock_chain, &mut setup.creditor, escrow_note.into(), [stablecoin_faucet_id])
            .await?;

    // STEP 2: the issuer decrypts the `ESCROW` note in the new block
    // --------------------------------------------------------------------------------------------

    // Anyone sees in the block that the creditor's account changed and that it created a private
    // note, but only the account's new commitment and the note's header and attachments, not what
    // the note holds. The issuer decrypts the attachment, which it accepts only if the decrypted
    // details recompute the note's ID: it learns the amount the creditor sent, and computes the
    // nullifier that consuming the note will reveal.
    let (escrow_on_chain, escrow_details) =
        issuer_decrypts_new_note(&mock_chain, &issuer_secret_key)?;
    assert_eq!(escrow_on_chain.metadata().sender(), setup.creditor.id());
    assert_eq!(escrow_details.assets(), &NoteAssets::new(vec![principal])?);
    assert_eq!(escrow_details.note_id(escrow_on_chain.metadata()), escrow_on_chain.id());
    let escrow_nullifier = escrow_details.nullifier(escrow_on_chain.metadata());
    // the nullifier is not on-chain until the note is consumed
    assert!(mock_chain.is_note_unspent(&escrow_nullifier));

    // another key cannot decrypt the attachment
    let other_secret_key = SecretKey::with_rng(&mut rand::rng());
    assert!(
        EncryptedAssetsAttachment::decrypt_and_verify_note(
            escrow_on_chain.header(),
            escrow_on_chain.attachments(),
            &other_secret_key,
        )
        .is_none()
    );

    // STEP 3: the NFT faucet consumes both notes, and the principal is paid into the loan note
    // --------------------------------------------------------------------------------------------

    // Paying the principal into the loan note invokes the stablecoin faucet's send policy, which
    // encrypts the details of the loan note.
    let issue_tx = setup
        .issue_transaction(&mock_chain, mint_note.clone(), escrow_note)
        .foreign_accounts([mock_chain.get_foreign_account_inputs(stablecoin_faucet_id)?])
        .build()?
        .execute()
        .await?;
    commit(&mut mock_chain, &issue_tx)?;

    // consuming the `ESCROW` note reveals the nullifier the issuer computed
    assert_eq!(issue_tx.input_notes().get_note(1).note().nullifier(), escrow_nullifier);
    assert!(mock_chain.is_note_consumed(&escrow_nullifier));

    // the issuer decrypts the loan note too; its sender is the NFT faucet
    let (loan_on_chain, loan_details) = issuer_decrypts_new_note(&mock_chain, &issuer_secret_key)?;
    assert_eq!(loan_on_chain.metadata().sender(), setup.nft_faucet.id());
    assert_eq!(loan_details.assets(), &NoteAssets::new(vec![principal])?);
    let loan_nullifier = loan_details.nullifier(loan_on_chain.metadata());
    assert!(mock_chain.is_note_unspent(&loan_nullifier));

    // STEP 4: the borrower consumes the loan note, revealing its nullifier
    // --------------------------------------------------------------------------------------------

    // the borrower finds the loan note, which carries the attachment, on-chain
    let loan_note = borrower_finds_loan_note(
        &mock_chain,
        &mint_note,
        setup.loan.loan_note_details(&mint_note)?,
    )?;
    assert_eq!(loan_note.id(), loan_on_chain.id());

    let consume_loan_note_tx =
        consume_note(&mut mock_chain, &mut setup.borrower, loan_note, [stablecoin_faucet_id])
            .await?;

    assert_eq!(
        consume_loan_note_tx.input_notes().get_note(0).note().nullifier(),
        loan_nullifier
    );
    assert!(mock_chain.is_note_consumed(&loan_nullifier));

    // the chain only commits to the borrower's state, so the borrower checks its own copy
    assert_eq!(setup.borrower.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    // STEP 5: the borrower repays the principal plus interest in the private repayment `SWAP` note
    // --------------------------------------------------------------------------------------------

    let repayment_note = send_note(
        &mut mock_chain,
        &mut setup.borrower,
        setup.loan.repayment_note(bond)?,
        [stablecoin_faucet_id],
    )
    .await?;

    // the issuer decrypts the repayment note like the `ESCROW` note
    let (repayment_on_chain, repayment_details) =
        issuer_decrypts_new_note(&mock_chain, &issuer_secret_key)?;
    assert_eq!(repayment_details.assets(), &NoteAssets::new(vec![setup.loan.repayment()?])?);
    let repayment_nullifier = repayment_details.nullifier(repayment_on_chain.metadata());

    // STEP 6: the creditor fills the repayment note with the bond, revealing its nullifier
    // --------------------------------------------------------------------------------------------

    consume_note(&mut mock_chain, &mut setup.creditor, bond_note, []).await?;
    // the borrower shares the repayment note with the creditor off-chain
    let consume_repayment_note_tx =
        consume_note(&mut mock_chain, &mut setup.creditor, repayment_note, [stablecoin_faucet_id])
            .await?;

    assert_eq!(
        consume_repayment_note_tx.input_notes().get_note(0).note().nullifier(),
        repayment_nullifier
    );
    assert!(mock_chain.is_note_consumed(&repayment_nullifier));

    assert_eq!(setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    Ok(())
}

/// The originator tracks the bond while it changes hands privately between issuance and
/// repayment.
///
/// The originator computes the bond note from the creditor's `ESCROW` note, so it sees when the
/// creditor takes the bond. The NFT faucet's send policy attaches the details of every private
/// note holding the bond that another account creates, encrypted to the originator's public key.
/// The originator decrypts the attachment of the note in which the creditor transfers the bond to
/// the other fund, and computes the nullifier that appears on-chain once the other fund takes it.
#[tokio::test]
async fn issuer_tracks_private_bond_transfers() -> anyhow::Result<()> {
    let originator_secret_key = SecretKey::with_rng(&mut rand::rng());
    // the faucet encrypts the details of the private notes holding the bond to the originator's key
    let bond_send_policy = SendPolicy::with_encrypted_assets(EncryptedAssetsIssuerKey::new(
        originator_secret_key.public_key(),
    ));
    let (mut mock_chain, mut setup) = TestSetup::new(None, Some(bond_send_policy)).await?;
    let nft_faucet_id = setup.nft_faucet.id();

    // STEP 1: the faucet mints the bond into the private bond note for the creditor
    // --------------------------------------------------------------------------------------------

    let mint_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.loan.mint_note()?, []).await?;
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;
    let bond = mint_note_storage.asset();
    let (escrow_note, bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        nft_faucet_id,
        &setup.loan.terms(),
        setup.loan.principal()?,
        mint_note_storage,
    )?;
    let escrow_note =
        send_note(&mut mock_chain, &mut setup.creditor, escrow_note.into(), []).await?;

    // The bond note is derived from the sender and serial number of the `ESCROW` note, so the
    // originator computes the bond note and its nullifier itself.
    let originator_bond_note = mint_note_storage
        .minted_note(escrow_note.metadata().sender(), escrow_note.recipient().serial_num());
    let bond_nullifier = originator_bond_note.nullifier();

    let issue_tx = setup
        .issue_transaction(&mock_chain, mint_note.clone(), escrow_note)
        .build()?
        .execute()
        .await?;
    // the faucet creates the bond note itself, so the note gets no attachment
    let [minted_note, _loan_note] = non_fee_output_notes(&issue_tx)[..] else {
        anyhow::bail!("the faucet must create exactly the bond note and the loan note");
    };
    assert_eq!(minted_note.id(), originator_bond_note.id());
    assert!(minted_note.attachments().is_empty());
    commit(&mut mock_chain, &issue_tx)?;

    // STEP 2: the creditor consumes the bond note and the borrower the loan note
    // --------------------------------------------------------------------------------------------

    // Adding the bond to the vault invokes the faucet's asset callback, so the faucet is a foreign
    // account of this transaction.
    consume_note(&mut mock_chain, &mut setup.creditor, bond_note, [nft_faucet_id]).await?;

    // The bond note is a `P2ID` note for the sender of the `ESCROW` note, so once the originator
    // sees on-chain that the note is consumed, it knows that the creditor holds the bond. The
    // creditor's own state confirms it.
    assert!(mock_chain.is_note_consumed(&bond_nullifier));
    assert_eq!(setup.creditor.vault().get(bond.id()), Some(bond.into()));

    let loan_note = borrower_finds_loan_note(
        &mock_chain,
        &mint_note,
        setup.loan.loan_note_details(&mint_note)?,
    )?;
    consume_note(&mut mock_chain, &mut setup.borrower, loan_note, []).await?;

    // STEP 3: the creditor transfers the bond to the other fund in a private `P2ID` note
    // --------------------------------------------------------------------------------------------

    let transfer_note: Note = P2idNote::builder()
        .sender(setup.creditor.id())
        .target(setup.other_fund.id())
        .assets([Asset::from(bond)])
        .note_type(NoteType::Private)
        .serial_number(rand::rng().random())
        .build()?
        .into();

    // the creditor shares the note as the transaction created it, i.e. with the attachment, with
    // the other fund off-chain
    let transfer_note =
        send_note(&mut mock_chain, &mut setup.creditor, transfer_note, [nft_faucet_id]).await?;

    // STEP 4: the originator decrypts the transfer note in the new block
    // --------------------------------------------------------------------------------------------

    // Anyone sees in the block that the creditor created a private note, but not what it holds.
    // The originator decrypts the attachment: it learns that the note holds the bond, and computes
    // the nullifier that consuming the note will reveal.
    let (transfer_on_chain, transfer_details) =
        issuer_decrypts_new_note(&mock_chain, &originator_secret_key)?;
    assert_eq!(transfer_on_chain.metadata().sender(), setup.creditor.id());
    assert_eq!(transfer_details.assets(), &NoteAssets::new(vec![bond.into()])?);
    let transfer_nullifier = transfer_details.nullifier(transfer_on_chain.metadata());
    assert!(mock_chain.is_note_unspent(&transfer_nullifier));

    // STEP 5: the other fund consumes the transfer note, revealing its nullifier
    // --------------------------------------------------------------------------------------------

    consume_note(&mut mock_chain, &mut setup.other_fund, transfer_note, [nft_faucet_id]).await?;

    // the originator sees on-chain that the next holder took the bond
    assert!(mock_chain.is_note_consumed(&transfer_nullifier));
    assert_eq!(setup.other_fund.vault().get(bond.id()), Some(bond.into()));

    // STEP 6: the borrower repays the loan with the private repayment `SWAP` note
    // --------------------------------------------------------------------------------------------

    let repayment_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.loan.repayment_note(bond)?, [])
            .await?;

    // STEP 7: the other fund fills the repayment note, returning the bond in the public `BURN` note
    // --------------------------------------------------------------------------------------------

    // The borrower shares the repayment note with the other fund off-chain. Creating the `BURN`
    // note invokes the faucet's send policy, so the faucet is a foreign account of the transaction.
    let consume_repayment_note_tx =
        consume_note(&mut mock_chain, &mut setup.other_fund, repayment_note, [nft_faucet_id])
            .await?;

    assert_eq!(setup.other_fund.vault().get(bond.id()), None);
    assert_eq!(
        setup.other_fund.vault().get_balance(setup.stablecoin_asset_id)?,
        setup.loan.repayment_amount()?
    );

    // the `BURN` note is public, so the policy adds no attachment and anyone sees the bond return
    let [RawOutputNote::Full(burn_note)] = non_fee_output_notes(&consume_repayment_note_tx)[..]
    else {
        anyhow::bail!("filling the repayment note must create exactly the full `BURN` note");
    };
    assert_eq!(burn_note, &setup.loan.burn_note(setup.other_fund.id(), bond)?);

    // STEP 8: the faucet consumes the `BURN` note
    // --------------------------------------------------------------------------------------------

    let consume_burn_note_tx = setup
        .nft_faucet_transaction(&mock_chain)
        .authenticated_input_note(burn_note.id())
        .build()?
        .execute()
        .await?;
    commit(&mut mock_chain, &consume_burn_note_tx)?;

    let nft_faucet_account = mock_chain.committed_account(nft_faucet_id)?;
    assert_eq!(
        NonFungibleFaucet::get_asset_status(nft_faucet_account.storage(), bond.to_value_word())?,
        AssetStatus::Burned,
    );

    Ok(())
}

/// The originator freezes the bond while the creditor holds it, e.g. while a dispute over the loan
/// is resolved, so that the creditor cannot transfer it. Once the originator unfreezes the bond,
/// the creditor transfers it to the other fund.
///
/// The NFT faucet's send policy rejects every note holding a frozen bond. The originator freezes
/// and unfreezes the bond in transactions of the faucet that it signs.
#[tokio::test]
async fn originator_freezes_bond() -> anyhow::Result<()> {
    let (mut mock_chain, mut setup) =
        TestSetup::new(None, Some(SendPolicy::token_restriction())).await?;
    let nft_faucet_id = setup.nft_faucet.id();

    // STEP 1: the faucet issues the bond to the creditor
    // --------------------------------------------------------------------------------------------

    let bond = setup.issue_bond(&mut mock_chain).await?;
    assert_eq!(setup.bond_restriction(&mock_chain, bond)?, TokenRestriction::Unrestricted);

    // STEP 2: the originator freezes the bond
    // --------------------------------------------------------------------------------------------

    setup.originator_restricts_bond(&mut mock_chain, "freeze", bond).await?;
    assert_eq!(setup.bond_restriction(&mock_chain, bond)?, TokenRestriction::Frozen);

    // STEP 3: the creditor cannot transfer the frozen bond to the other fund
    // --------------------------------------------------------------------------------------------

    let transfer_note: Note = P2idNote::builder()
        .sender(setup.creditor.id())
        .target(setup.other_fund.id())
        .assets([Asset::from(bond)])
        .note_type(NoteType::Private)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    let result =
        execute_send_note(&mock_chain, &setup.creditor, transfer_note.clone(), [nft_faucet_id])
            .await?;
    assert_transaction_executor_error!(
        result,
        ERR_TOKEN_RESTRICTION_POLICY_SENT_TOKEN_IS_RESTRICTED
    );

    // STEP 4: the originator unfreezes the bond, and the creditor transfers it to the other fund
    // --------------------------------------------------------------------------------------------

    setup.originator_restricts_bond(&mut mock_chain, "unfreeze", bond).await?;
    assert_eq!(setup.bond_restriction(&mock_chain, bond)?, TokenRestriction::Unrestricted);

    let transfer_note =
        send_note(&mut mock_chain, &mut setup.creditor, transfer_note, [nft_faucet_id]).await?;
    consume_note(&mut mock_chain, &mut setup.other_fund, transfer_note, [nft_faucet_id]).await?;
    assert_eq!(setup.creditor.vault().get(bond.id()), None);
    assert_eq!(setup.other_fund.vault().get(bond.id()), Some(bond.into()));

    Ok(())
}

/// The originator confiscates the bond while the creditor holds it, e.g. because the creditor lost
/// access to its keys, and issues the replacement bond to a recovery account.
///
/// The originator first freezes the bond, so that the creditor cannot move it in the meantime.
/// Confiscating is final: the creditor still holds the confiscated bond but can never transfer
/// it. The replacement bond is derived from the bond's token ID and a salt the originator picks,
/// and the confiscated bond's restriction records which bond replaces it.
#[tokio::test]
async fn originator_confiscates_bond() -> anyhow::Result<()> {
    let (mut mock_chain, mut setup) =
        TestSetup::new(None, Some(SendPolicy::token_restriction())).await?;
    let nft_faucet_id = setup.nft_faucet.id();

    // STEP 1: the faucet issues the bond to the creditor
    // --------------------------------------------------------------------------------------------

    let bond = setup.issue_bond(&mut mock_chain).await?;

    // STEP 2: the originator freezes the bond
    // --------------------------------------------------------------------------------------------

    setup.originator_restricts_bond(&mut mock_chain, "freeze", bond).await?;
    assert_eq!(setup.bond_restriction(&mock_chain, bond)?, TokenRestriction::Frozen);

    // STEP 3: the originator confiscates the bond and issues the replacement bond to the recovery
    // account in a private `P2ID` note
    // --------------------------------------------------------------------------------------------

    let salt: Word = rand::rng().random();
    let replacement_bond =
        TokenRestrictionManager::replacement_token(nft_faucet_id, bond.id().asset_class(), salt);
    let replacement_note: Note = P2idNote::builder()
        .sender(nft_faucet_id)
        .target(setup.recovery.id())
        .assets([Asset::from(replacement_bond)])
        .note_type(NoteType::Private)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    setup
        .originator_confiscates_bond(&mut mock_chain, bond, salt, &replacement_note)
        .await?;

    assert_eq!(
        setup.bond_restriction(&mock_chain, bond)?,
        TokenRestriction::Confiscated {
            replacement_value: replacement_bond.to_value_word()
        }
    );
    let nft_faucet_account = mock_chain.committed_account(nft_faucet_id)?;
    assert_eq!(
        NonFungibleFaucet::get_asset_status(
            nft_faucet_account.storage(),
            replacement_bond.to_value_word()
        )?,
        AssetStatus::Issued,
    );

    // STEP 4: the recovery account takes the replacement bond
    // --------------------------------------------------------------------------------------------

    // The originator shares the replacement note with the recovery account off-chain.
    consume_note(&mut mock_chain, &mut setup.recovery, replacement_note, [nft_faucet_id]).await?;
    assert_eq!(setup.recovery.vault().get(replacement_bond.id()), Some(replacement_bond.into()));

    // the creditor still holds the confiscated bond, but cannot transfer it
    let transfer_note: Note = P2idNote::builder()
        .sender(setup.creditor.id())
        .target(setup.other_fund.id())
        .assets([Asset::from(bond)])
        .note_type(NoteType::Private)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    let result =
        execute_send_note(&mock_chain, &setup.creditor, transfer_note, [nft_faucet_id]).await?;
    assert_transaction_executor_error!(
        result,
        ERR_TOKEN_RESTRICTION_POLICY_SENT_TOKEN_IS_RESTRICTED
    );

    Ok(())
}

/// The borrower repays a loan whose bond the originator confiscated before the creditor filled the
/// repayment note.
///
/// The creditor cannot fill the repayment note anymore, since the `BURN` payback note would hold
/// the confiscated bond. The borrower reclaims the repayment note once its reclaim height is
/// reached, and offers the repayment for the replacement bond in a new repayment note, which the
/// recovery account fills. The faucet burns the replacement bond.
#[tokio::test]
async fn borrower_repays_after_confiscation() -> anyhow::Result<()> {
    let (mut mock_chain, mut setup) =
        TestSetup::new(None, Some(SendPolicy::token_restriction())).await?;
    let nft_faucet_id = setup.nft_faucet.id();
    let repayment_amount = setup.loan.repayment_amount()?;

    // STEP 1: the faucet issues the bond to the creditor, and the borrower repays the loan with a
    // private repayment `SWAP` note
    // --------------------------------------------------------------------------------------------

    let bond = setup.issue_bond(&mut mock_chain).await?;
    let repayment_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.loan.repayment_note(bond)?, [])
            .await?;
    assert_eq!(
        setup.borrower.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // STEP 2: the originator confiscates the bond and issues the replacement bond to the recovery
    // account, which takes it
    // --------------------------------------------------------------------------------------------

    let salt: Word = rand::rng().random();
    let replacement_bond =
        TokenRestrictionManager::replacement_token(nft_faucet_id, bond.id().asset_class(), salt);
    let replacement_note: Note = P2idNote::builder()
        .sender(nft_faucet_id)
        .target(setup.recovery.id())
        .assets([Asset::from(replacement_bond)])
        .note_type(NoteType::Private)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    setup
        .originator_confiscates_bond(&mut mock_chain, bond, salt, &replacement_note)
        .await?;
    consume_note(&mut mock_chain, &mut setup.recovery, replacement_note, [nft_faucet_id]).await?;

    // STEP 3: the creditor cannot fill the repayment note with the confiscated bond
    // --------------------------------------------------------------------------------------------

    let result = mock_chain
        .build_transaction(setup.creditor.clone())
        .authenticated_input_note(repayment_note.clone())
        .foreign_accounts([mock_chain.get_foreign_account_inputs(nft_faucet_id)?])
        .native_fee_auth_args()
        .build()?
        .execute()
        .await;
    assert_transaction_executor_error!(
        result,
        ERR_TOKEN_RESTRICTION_POLICY_SENT_TOKEN_IS_RESTRICTED
    );

    // STEP 4: the borrower reclaims the repayment note once its reclaim height is reached
    // --------------------------------------------------------------------------------------------

    // The borrower sees on the faucet that the bond was confiscated, and rebuilds the replacement
    // bond from the faucet's record.
    let TokenRestriction::Confiscated { replacement_value } =
        setup.bond_restriction(&mock_chain, bond)?
    else {
        anyhow::bail!("the bond must be confiscated");
    };
    let borrower_replacement_bond = NonFungibleAsset::from_parts(nft_faucet_id, replacement_value);
    assert_eq!(borrower_replacement_bond, replacement_bond);

    let reclaim_height = BlockNumber::from(REPAYMENT_RECLAIM_HEIGHT);
    if mock_chain.latest_block_header().block_num() < reclaim_height {
        mock_chain.prove_until_block(reclaim_height)?;
    }
    consume_note(&mut mock_chain, &mut setup.borrower, repayment_note, []).await?;
    assert_eq!(setup.borrower.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    // STEP 5: the borrower offers the repayment for the replacement bond, and the recovery account
    // fills the new repayment note
    // --------------------------------------------------------------------------------------------

    let replacement_repayment_note = send_note(
        &mut mock_chain,
        &mut setup.borrower,
        setup.loan.repayment_note(borrower_replacement_bond)?,
        [],
    )
    .await?;
    let fill_tx = consume_note(
        &mut mock_chain,
        &mut setup.recovery,
        replacement_repayment_note,
        [nft_faucet_id],
    )
    .await?;
    assert_eq!(setup.recovery.vault().get(replacement_bond.id()), None);
    assert_eq!(setup.recovery.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    // STEP 6: the faucet burns the replacement bond
    // --------------------------------------------------------------------------------------------

    let [RawOutputNote::Full(burn_note)] = non_fee_output_notes(&fill_tx)[..] else {
        anyhow::bail!("filling the repayment note must create exactly the full `BURN` note");
    };
    assert_eq!(burn_note, &setup.loan.burn_note(setup.recovery.id(), replacement_bond)?);

    let consume_burn_note_tx = setup
        .nft_faucet_transaction(&mock_chain)
        .authenticated_input_note(burn_note.id())
        .build()?
        .execute()
        .await?;
    commit(&mut mock_chain, &consume_burn_note_tx)?;

    let nft_faucet_account = mock_chain.committed_account(nft_faucet_id)?;
    assert_eq!(
        NonFungibleFaucet::get_asset_status(
            nft_faucet_account.storage(),
            replacement_bond.to_value_word()
        )?,
        AssetStatus::Burned,
    );

    Ok(())
}

// HELPERS
// ================================================================================================

/// Returns `amount` units of the native fee asset.
fn fee_asset(amount: u64) -> anyhow::Result<Asset> {
    Ok(FungibleAsset::new(AccountId::try_from(ACCOUNT_ID_FEE_FAUCET)?, amount)?.into())
}

/// Creates a new public non-fungible faucet authenticated by a signature, and returns it with the
/// authenticator holding its key.
///
/// The faucet mints only through `MINT_ON_PAYMENT` notes, and anyone can burn. The originator can
/// freeze and unfreeze bonds through the token restriction manager. The faucet is also a basic
/// wallet, through whose vault the `ESCROW` note pays the principal.
fn create_nft_faucet(
    init_seed: [u8; 32],
    send_policy: Option<SendPolicy>,
) -> anyhow::Result<(Account, BasicAuthenticator)> {
    let auth_scheme = AuthScheme::Falcon512Eidos;
    let secret_key = AuthSecretKey::with_scheme(auth_scheme)?;
    let auth_component =
        AuthSingleSig::new(Approver::new(secret_key.public_key().to_commitment(), auth_scheme));

    let faucet = NonFungibleFaucet::builder()
        .name(TokenName::new("BOND")?)
        .symbol(TokenSymbol::new("BOND")?)
        .build()?;

    let token_policy_manager = TokenPolicyManager::builder()
        .active_mint_policy(MintPolicy::note_script_only(MintOnPaymentNote::script_root()))
        .active_burn_policy(BurnPolicy::allow_all())
        .maybe_active_send_policy(send_policy)
        .build();

    let nft_faucet = AccountBuilder::new(init_seed)
        .account_type(AccountType::Public)
        .with_component(auth_component)
        .with_component(faucet)
        .with_component(BasicWallet)
        .with_component(Authority::AuthControlled)
        .with_components(token_policy_manager)
        .with_component(Pausable::unpaused())
        .with_component(PausableManager)
        .with_component(TokenRestrictionManager)
        .build()?;

    Ok((nft_faucet, BasicAuthenticator::new(&[secret_key])))
}

/// Adds an existing public stablecoin faucet controlled by `issuer_id`, with `token_supply` in
/// circulation, to the chain.
///
/// Only the issuer can mint, block accounts and restrict their amounts. The faucet applies
/// [`stablecoin_send_policy`] with `issuer_key`, and rejects assets received by blocked accounts.
fn add_stablecoin_faucet(
    builder: &mut MockChainBuilder,
    issuer_id: AccountId,
    token_supply: AssetAmount,
    issuer_key: EncryptedAssetsIssuerKey,
) -> anyhow::Result<Account> {
    let token_policy_manager = TokenPolicyManager::builder()
        .active_mint_policy(MintPolicy::owner_only())
        .active_burn_policy(BurnPolicy::allow_all())
        .active_send_policy(stablecoin_send_policy(issuer_key)?)
        .active_receive_policy(ReceivePolicy::empty_basic_blocklist())
        .build();
    let stablecoin = FungibleFaucet::builder()
        .name(TokenName::new("STABLE")?)
        .symbol(TokenSymbol::new("STBL")?)
        .decimals(6)
        .max_supply(FungibleAsset::MAX_AMOUNT)
        .token_supply(token_supply)
        .build()?;
    let faucet_seed = builder.rng_mut().random();

    builder.add_account_from_builder(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        AccountBuilder::new(faucet_seed)
            .account_type(AccountType::Public)
            .with_component(stablecoin)
            .with_components(AccessControl::Ownable2Step { owner: issuer_id })
            .with_components(token_policy_manager)
            .with_component(BlocklistManager)
            .with_component(SupplyRestrictionManager),
        AccountState::Exists,
    )
}

/// Returns the send policy of the stablecoin, which rejects notes created by blocked accounts and
/// notes that spend frozen or confiscated amounts, and attaches the details of private notes,
/// encrypted to `issuer_key`.
///
/// The policy composes the checks of the basic blocklist and supply restriction policies with the
/// encrypted assets policy. The encrypted assets policy runs last, so the attachment list it
/// returns is the output of the composed policy.
fn stablecoin_send_policy(issuer_key: EncryptedAssetsIssuerKey) -> anyhow::Result<SendPolicy> {
    let (root, component) = policy_component(
        "tests::stablecoin_send_policy",
        "check_send_policy",
        Vec::new(),
        "
        use miden::standards::faucets::policies::transfer::basic_blocklist
        use miden::standards::faucets::policies::transfer::encrypted_assets
        use miden::standards::faucets::policies::transfer::supply_restriction_policy

        #! Inputs:  [note_idx, pad(15)]
        #! Outputs: [num_attachments, ATTACHMENT_LIST_COMMITMENT, pad(11)]
        @account_procedure
        pub proc check_send_policy
            exec.basic_blocklist::check_native_account
            exec.supply_restriction_policy::check_native_account
            # => [note_idx, pad(15)]

            exec.encrypted_assets::check_send_policy
            # => [num_attachments, ATTACHMENT_LIST_COMMITMENT, pad(11)]
        end
        ",
    )?;

    // the other components hold the storage of the composed policies
    Ok(SendPolicy::custom(
        root,
        [
            component,
            BasicBlocklist::default().into(),
            SupplyRestrictionPolicy::new(SupplyRestrictionStorage::new()).into(),
            issuer_key.into(),
        ],
    )?)
}

/// Adds an existing private wallet holding `assets` to the chain.
///
/// The chain holds only a commitment to the wallet's state, so the caller keeps the returned
/// account up to date with [`commit_private`].
fn add_private_wallet(
    builder: &mut MockChainBuilder,
    assets: impl IntoIterator<Item = Asset>,
) -> anyhow::Result<Account> {
    let wallet_seed = builder.rng_mut().random();

    builder.add_account_from_builder(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        AccountBuilder::new(wallet_seed)
            .account_type(AccountType::Private)
            .with_component(BasicWallet)
            .with_assets(assets),
        AccountState::Exists,
    )
}

/// Returns the latest committed token supply of the stablecoin faucet.
fn stablecoin_token_supply(
    mock_chain: &MockChain,
    stablecoin_faucet_id: AccountId,
) -> anyhow::Result<AssetAmount> {
    let faucet = mock_chain.committed_account(stablecoin_faucet_id)?;
    Ok(FungibleFaucet::try_from(faucet.storage())?.token_supply())
}

/// Returns the amount of `holder_id` that is confiscated on the stablecoin faucet.
fn confiscated_amount(
    mock_chain: &MockChain,
    stablecoin_faucet_id: AccountId,
    holder_id: AccountId,
) -> anyhow::Result<AssetAmount> {
    let faucet = mock_chain.committed_account(stablecoin_faucet_id)?;
    let key = StorageMapKey::new(AccountIdKey::from(holder_id).as_word());
    // the restricted amounts are stored as [frozen, confiscated, 0, 0]
    let restricted_amounts = faucet
        .storage()
        .get_map_item(SupplyRestrictionStorage::restricted_amounts_slot(), key)?;
    Ok(AssetAmount::try_from(restricted_amounts[1])?)
}

/// Executes a transaction in which `holder` sends `amount` stablecoins in a private `P2ID` note.
///
/// The stablecoin faucet's send policy encrypts the details of the note, so the transaction
/// provides them by expecting the note.
async fn send_stablecoins(
    mock_chain: &MockChain,
    holder: &Account,
    stablecoin_faucet_id: AccountId,
    amount: u32,
) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
    let note: Note = P2idNote::builder()
        .sender(holder.id())
        .target(AccountId::mock_private(2))
        .assets(vec![FungibleAsset::new(stablecoin_faucet_id, amount.into())?])
        .note_type(NoteType::Private)
        .serial_number(rand::rng().random())
        .build()?
        .into();
    let script = SendNotesTransactionScript::new(
        &holder.code_interface(),
        &[PartialNote::from(note.clone())],
    )?;

    Ok(mock_chain
        .build_transaction(holder.id())
        .send_notes_script(&script)
        .expected_output_note(RawOutputNote::Full(note))
        .foreign_accounts(vec![mock_chain.get_foreign_account_inputs(stablecoin_faucet_id)?])
        .build()?
        .execute()
        .await)
}

/// Executes a transaction in which the private `sender` creates the private `note`, and adds it to
/// the chain. Returns the note as the transaction created it, i.e. with the attachments of the
/// send policies.
///
/// Sealing the note invokes the send policy of the faucet of each of its assets, so the
/// transaction reads the `policy_faucet_ids` as foreign accounts and provides the note's details
/// by expecting the note.
async fn send_note(
    mock_chain: &mut MockChain,
    sender: &mut Account,
    note: Note,
    policy_faucet_ids: impl IntoIterator<Item = AccountId>,
) -> anyhow::Result<Note> {
    let send_tx = execute_send_note(mock_chain, sender, note, policy_faucet_ids).await??;
    let [RawOutputNote::Full(sent_note)] = non_fee_output_notes(&send_tx)[..] else {
        anyhow::bail!("the transaction must create exactly the full note");
    };
    let sent_note = sent_note.clone();
    commit_private(mock_chain, sender, &send_tx)?;

    Ok(sent_note)
}

/// Executes the transaction of [`send_note`] without adding it to the chain.
async fn execute_send_note(
    mock_chain: &MockChain,
    sender: &Account,
    note: Note,
    policy_faucet_ids: impl IntoIterator<Item = AccountId>,
) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
    let send_notes_script = SendNotesTransactionScript::new(
        &sender.code_interface(),
        &[PartialNote::from(note.clone())],
    )?;
    let foreign_accounts = policy_faucet_ids
        .into_iter()
        .map(|faucet_id| mock_chain.get_foreign_account_inputs(faucet_id))
        .collect::<anyhow::Result<Vec<_>>>()?;

    Ok(mock_chain
        .build_transaction(sender.clone())
        .send_notes_script(&send_notes_script)
        .expected_output_note(RawOutputNote::Full(note))
        .foreign_accounts(foreign_accounts)
        .native_fee_auth_args()
        .build()?
        .execute()
        .await)
}

/// Executes a transaction in which the private `account` consumes the private `note`, and adds it
/// to the chain.
///
/// The chain holds no details of the private note, so the account provides its own copy. Moving
/// an asset invokes the callbacks of its faucet, if the faucet has any, so the transaction reads
/// the `policy_faucet_ids` as foreign accounts.
async fn consume_note(
    mock_chain: &mut MockChain,
    account: &mut Account,
    note: Note,
    policy_faucet_ids: impl IntoIterator<Item = AccountId>,
) -> anyhow::Result<ExecutedTransaction> {
    let foreign_accounts = policy_faucet_ids
        .into_iter()
        .map(|faucet_id| mock_chain.get_foreign_account_inputs(faucet_id))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let consume_tx = mock_chain
        .build_transaction(account.clone())
        .authenticated_input_note(note)
        .foreign_accounts(foreign_accounts)
        .native_fee_auth_args()
        .build()?
        .execute()
        .await?;
    commit_private(mock_chain, account, &consume_tx)?;

    Ok(consume_tx)
}

/// Returns the loan note as the borrower finds it on-chain once the faucet consumed `mint_note`,
/// the borrower's `MINT_ON_PAYMENT` note.
///
/// The borrower knows the details of the loan note, but not its ID, which also commits to the
/// attachment of the stablecoin faucet. It takes the output note headers of the transaction that
/// consumed `mint_note`, picks the header that commits to the details, and reads the attachments
/// from the block.
fn borrower_finds_loan_note(
    mock_chain: &MockChain,
    mint_note: &Note,
    loan_note_details: NoteDetails,
) -> anyhow::Result<Note> {
    let mint_note_nullifier = mint_note.nullifier();
    let block_num = mock_chain
        .nullifier_tree()
        .get_block_num(&mint_note_nullifier)
        .context("the `MINT_ON_PAYMENT` note must be consumed")?;
    let block = mock_chain
        .proven_blocks()
        .get(block_num.as_usize())
        .context("the chain must hold the block that consumed the `MINT_ON_PAYMENT` note")?;

    let issue_tx = block
        .body()
        .transactions()
        .iter()
        .flat_map(|batch| batch.as_slice())
        .find(|tx| tx.input_notes().iter().any(|note| note.nullifier() == mint_note_nullifier))
        .context("a transaction of the block must consume the `MINT_ON_PAYMENT` note")?;
    let loan_note_header = issue_tx
        .output_notes()
        .iter()
        .find(|header| header.details_commitment() == loan_note_details.commitment())
        .context("the transaction must create a note with the details of the loan note")?;

    // the block lists the output notes of all of its transactions together
    let attachments = block
        .body()
        .output_notes()
        .find_map(|(_, note)| match note {
            OutputNote::Private(note) if note.header() == loan_note_header => {
                Some(note.attachments().clone())
            },
            _ => None,
        })
        .context("the block must hold the private loan note")?;

    let (assets, recipient) = loan_note_details.into_parts();
    let loan_note = Note::with_attachments(
        assets,
        *loan_note_header.metadata().partial_metadata(),
        recipient,
        attachments,
    );
    anyhow::ensure!(
        loan_note.id() == loan_note_header.id(),
        "the attachments must be the ones the header of the loan note commits to"
    );

    Ok(loan_note)
}

/// Returns the single private note of the latest block whose encrypted asset attachment decrypts
/// with the issuer's `secret_key`, and the note details the issuer learns from it.
///
/// The block holds only the headers and attachments of its private notes.
fn issuer_decrypts_new_note(
    mock_chain: &MockChain,
    secret_key: &SecretKey,
) -> anyhow::Result<(PrivateOutputNote, EncryptedAssetsAttachment)> {
    let decrypted_notes: Vec<_> = mock_chain
        .latest_block()
        .body()
        .output_notes()
        .filter_map(|(_, note)| {
            let OutputNote::Private(note) = note else {
                return None;
            };
            EncryptedAssetsAttachment::decrypt_and_verify_note(
                note.header(),
                note.attachments(),
                secret_key,
            )
            .map(|details| (note.clone(), details))
        })
        .collect();

    let Ok([decrypted_note]) = <[_; 1]>::try_from(decrypted_notes) else {
        anyhow::bail!("the issuer must decrypt exactly one note of the block");
    };
    Ok(decrypted_note)
}

/// Returns the output notes of the transaction other than the note paying its fee.
fn non_fee_output_notes(executed_tx: &ExecutedTransaction) -> Vec<&RawOutputNote> {
    executed_tx
        .output_notes()
        .iter()
        .filter(|note| note.metadata().tag() != TxFeeNote::TAG)
        .collect()
}

/// Adds the executed transaction to the chain and proves the next block, committing its effects.
fn commit(mock_chain: &mut MockChain, executed_tx: &ExecutedTransaction) -> anyhow::Result<()> {
    mock_chain.add_pending_executed_transaction(executed_tx)?;
    mock_chain.prove_next_block()?;
    Ok(())
}

/// Commits the executed transaction of the private `account` like [`commit`], and applies the
/// transaction's changes to `account`.
///
/// The block holds only the new commitment to the account's state, so the account's owner keeps
/// its own copy of the state up to date and checks it against that commitment.
fn commit_private(
    mock_chain: &mut MockChain,
    account: &mut Account,
    executed_tx: &ExecutedTransaction,
) -> anyhow::Result<()> {
    commit(mock_chain, executed_tx)?;
    account.apply_patch(executed_tx.account_patch())?;

    let block = mock_chain.latest_block();
    let account_update = block
        .body()
        .updated_accounts()
        .iter()
        .find(|update| update.account_id() == account.id())
        .context("the block must update the account")?;
    assert!(account_update.is_private(), "the block must hold only the account's commitment");
    assert_eq!(account_update.final_state_commitment(), account.to_commitment());

    Ok(())
}
