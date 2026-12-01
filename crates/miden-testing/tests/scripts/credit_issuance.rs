//! End-to-end tests of the credit issuance and repayment flow.
//!
//! A borrower agrees on the terms of a loan with a credit originator off-chain, before a creditor
//! (a fund) is found. The bond is an NFT whose asset value commits to those terms. The NFT faucet
//! is the originator's own account: the originator signs its transactions, and it mints only
//! through `MINT_ON_PAYMENT` notes.
//! - issuance: the borrower creates a private `MINT_ON_PAYMENT` note, which mints the bond once the
//!   principal is paid into a private `P2ID` loan note of the borrower's choice. The originator
//!   offers the loan to funds by showing them the storage of that note, which names neither the
//!   borrower nor a creditor. A creditor that accepts locks the principal in a private `ESCROW`
//!   note that commits to that storage and to the private `P2ID` note in which it expects the bond.
//!   The faucet consumes both notes in one transaction, the `MINT_ON_PAYMENT` note first: it mints
//!   the bond into the creditor's note, and the principal passes through its vault into the loan
//!   note.
//! - repayment: a private `SWAP` created by the borrower offers the principal plus interest to the
//!   NFT holder in exchange for the NFT, which goes back to the faucet in a public `BURN` payback
//!   note.
//!
//! The counterparties never read private note details from the chain: each one derives the notes
//! it expects from what it agreed to, or receives them from their creator off-chain, and watches
//! the chain for their IDs. Their accounts are private too, so the chain holds only commitments to
//! their states. The NFT faucet is public, so the chain shows whether a bond is issued or burned.
//!
//! A second test shows that the creditor takes the principal back from the `ESCROW` note if the
//! faucet does not consume it.
//!
//! A third test covers the stablecoin side: the issuer confiscates stablecoins from a holder and
//! re-mints them to another account, which leaves the token supply unchanged.
//!
//! A fourth test shows how the issuer tracks its stablecoin through the issuance and the
//! repayment: the stablecoin faucet encrypts the details of every private note holding the
//! stablecoin to the issuer's key, so the issuer learns the amount and the nullifier of each note,
//! and sees on-chain when the note is consumed. The creditor and the borrower have private
//! accounts whose balances the chain does not show, so the attachment and the nullifier are the
//! only way for the issuer to follow the stablecoins.
//!
//! A fifth test shows how the originator tracks the bond while it changes hands privately between
//! issuance and repayment: the NFT faucet encrypts the details of every private note holding the
//! bond that another account creates to the originator's key, so the originator learns when the
//! bond leaves its holder and when the next holder takes it.

use std::collections::BTreeMap;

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
use miden_protocol::block::account_tree::AccountIdKey;
use miden_protocol::crypto::ecdh::ecgfp5::SecretKey;
use miden_protocol::note::{
    Note,
    NoteAssets,
    NoteRecipient,
    NoteTag,
    NoteType,
    PartialNote,
    PartialNoteMetadata,
};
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
use miden_protocol::{Hasher, Word};
use miden_standards::account::access::AccessControl;
use miden_standards::account::auth::{Approver, AuthSingleSig};
use miden_standards::account::faucets::{
    AssetStatus,
    FungibleFaucet,
    NonFungibleFaucet,
    TokenName,
    create_singlesig_user_non_fungible_faucet,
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
};
use miden_standards::account::wallets::BasicWallet;
use miden_standards::errors::standards::{
    ERR_ACCOUNT_IS_BLOCKED,
    ERR_ESCROW_WRONG_NUMBER_OF_INPUT_NOTES,
    ERR_MINT_ON_PAYMENT_WRONG_NUMBER_OF_INPUT_NOTES,
    ERR_SUPPLY_RESTRICTION_TRANSFER_EXCEEDS_UNRESTRICTED_BALANCE,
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
    EscrowNoteStorage,
    MintNote,
    MintNoteStorage,
    MintOnPaymentNote,
    MintOnPaymentNoteStorage,
    P2idNote,
    P2idNoteStorage,
    SwapNote,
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

// AGREED TERMS
// ================================================================================================

/// The terms of the loan the originator and the borrower agree on off-chain.
///
/// The terms name no creditor: the borrower asks for the bond before a creditor is found, and the
/// bond goes to whoever pays the principal. The originator and the borrower derive the notes they
/// create or watch the chain for from the terms, as does the holder of the bond to collect the
/// repayment. A creditor that funds the loan is shown only the storage of the borrower's
/// `MINT_ON_PAYMENT` note (see [`creditor_escrow_note`]).
struct CreditTerms {
    nft_faucet_id: AccountId,
    stablecoin_faucet_id: AccountId,
    borrower_id: AccountId,
    principal: AssetAmount,
    interest_percent: u8,
    salt: Word,
}

/// The notes of the flow whose serial numbers are derived from the [`CreditTerms`].
///
/// The discriminant separates the serial numbers of the notes.
#[derive(Clone, Copy)]
enum CreditNote {
    Loan = 0,
    Repayment = 1,
    Burn = 2,
}

impl CreditTerms {
    /// Returns the NFT representing the bond.
    ///
    /// Its asset value commits to the terms, so the NFT is identifiable on-chain only by this
    /// commitment, while the terms themselves stay off-chain.
    fn bond(&self) -> NonFungibleAsset {
        NonFungibleAsset::from_parts(self.nft_faucet_id, self.bond_commitment())
    }

    /// Returns the commitment to the terms, i.e. the asset value of the bond.
    fn bond_commitment(&self) -> Word {
        let mut terms_data = Vec::new();
        terms_data.extend_from_slice(&<[u8; 15]>::from(self.borrower_id));
        terms_data.extend_from_slice(&self.principal.as_u64().to_le_bytes());
        terms_data.push(self.interest_percent);

        NonFungibleFaucet::compute_asset_commitment(&terms_data, self.salt)
    }

    /// Returns the serial number of the given note.
    ///
    /// It is the hash of the salt and the note as a domain separator.
    fn serial_number(&self, note: CreditNote) -> Word {
        Hasher::hash_double_word(&[self.salt, Word::from([note as u32, 0, 0, 0])])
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

    /// Returns the recipient of the loan note, a `P2ID` note for the borrower.
    fn loan_recipient(&self) -> NoteRecipient {
        P2idNoteStorage::new(self.borrower_id).into_recipient(self.serial_number(CreditNote::Loan))
    }

    /// Returns the private `MINT_ON_PAYMENT` note with which the borrower asks the faucet to mint
    /// the bond to whoever pays the principal into the loan note.
    ///
    /// The note names the bond and the payment, but no creditor. Its serial number is random and
    /// only shared with the originator: together with the note's storage it identifies the note,
    /// and thereby the borrower as its sender, on-chain.
    fn mint_note(&self) -> anyhow::Result<Note> {
        let mint_note = MintOnPaymentNote::builder()
            .sender(self.borrower_id)
            .asset(self.bond())
            .payment_recipient(self.loan_recipient().digest())
            .payment_asset(self.principal()?)
            .generate_serial_number(&mut rand::rng())
            .build()?;

        Ok(mint_note.into())
    }

    /// Returns the private `P2ID` note paying the principal to the borrower, which the borrower
    /// computes from the terms and its `MINT_ON_PAYMENT` note.
    ///
    /// The faucet creates the note while it consumes the `MINT_ON_PAYMENT` note, and the creditor's
    /// `ESCROW` note funds it. The note has the default tag.
    fn loan_note(&self, mint_note_storage: &MintOnPaymentNoteStorage) -> anyhow::Result<Note> {
        Ok(mint_note_storage.payment_note(self.loan_recipient(), self.principal()?)?)
    }

    /// Returns the public `BURN` note that `holder` of the bond creates when filling the repayment
    /// note.
    ///
    /// [`BurnNote`] targets a public faucet as a network account. A wallet that creates a note
    /// with such a target asks the target for the note's fee, which only a network account
    /// answers, so the note is built without the target.
    fn burn_note(&self, holder: AccountId) -> anyhow::Result<Note> {
        let burn_note: Note = BurnNote::builder()
            .sender(holder)
            .asset(self.bond())
            .serial_number(self.serial_number(CreditNote::Burn))
            .build()?
            .into();

        Ok(Note::new(
            burn_note.assets().clone(),
            *burn_note.metadata().partial_metadata(),
            burn_note.recipient().clone(),
        ))
    }

    /// Returns the private `SWAP` note the borrower repays the loan with: the bond holder takes the
    /// principal plus interest and sends the bond to the faucet in a public `BURN` payback note.
    fn repayment_note(&self) -> anyhow::Result<Note> {
        // the recipient and the tag of the `BURN` note are the same whoever holds the bond
        let burn_note = self.burn_note(self.borrower_id)?;

        let repayment_note = SwapNote::builder()
            .sender(self.borrower_id)
            .offered_asset(self.repayment()?)
            .requested_asset(self.bond())
            .serial_number(self.serial_number(CreditNote::Repayment))
            .note_type(NoteType::Private)
            .payback_note_type(NoteType::Public)
            .payback_recipient(burn_note.recipient().clone())
            .payback_tag(burn_note.metadata().tag())
            .build()?;

        Ok(repayment_note.into())
    }
}

/// Returns the private `ESCROW` note in which the creditor pays `principal` for the bond of the
/// `MINT_ON_PAYMENT` note with the given storage, and the private `P2ID` bond note in which the
/// creditor expects the bond.
///
/// The creditor is shown only that storage: it learns neither the serial number of the
/// `MINT_ON_PAYMENT` note nor the borrower. It checks that the bond is an asset of the originator's
/// faucet and that the note asks for exactly the principal, and commits to the note by its script
/// root and storage commitment. It relies on the originator for what the bond's asset value
/// commits to and for who the payment recipient is.
///
/// The creditor chooses the bond note itself, with a serial number of its own, and its `ESCROW`
/// note commits to that note's recipient and to the bond as its only asset. The `ESCROW` note pays
/// the principal only in a transaction that created exactly this note.
fn creditor_escrow_note(
    creditor_id: AccountId,
    nft_faucet_id: AccountId,
    principal: Asset,
    mint_note_storage: MintOnPaymentNoteStorage,
) -> anyhow::Result<(EscrowNote, Note)> {
    anyhow::ensure!(
        mint_note_storage.faucet_id() == nft_faucet_id,
        "the bond must be an asset of the originator's faucet"
    );
    anyhow::ensure!(
        NoteAssets::new(vec![principal])?.commitment()
            == mint_note_storage.payment_assets_commitment(),
        "the `MINT_ON_PAYMENT` note must ask for exactly the principal"
    );

    let bond_recipient = P2idNoteStorage::new(creditor_id).into_recipient(rand::rng().random());
    // the faucet sends the bond note, which is private and has the default tag
    let bond_note = Note::new(
        mint_note_storage.minted_assets(),
        PartialNoteMetadata::new(mint_note_storage.faucet_id(), NoteType::Private),
        bond_recipient.clone(),
    );

    let escrow_note = EscrowNote::builder()
        .sender(creditor_id)
        .asset(principal)
        .sibling_script_root(MintOnPaymentNote::script_root())
        .sibling_storage_commitment(mint_note_storage.commitment())
        .delivery_recipient(bond_recipient.digest())
        .delivery_assets(mint_note_storage.minted_assets())
        .generate_serial_number(&mut rand::rng())
        .build()?;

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

/// The accounts of the flow and the terms the originator and the borrower agreed on.
///
/// `creditor`, `borrower` and `other_fund` are the parties' own copies of their private account
/// states, which [`commit_private`] keeps current. The other fund is a second creditor, to which
/// the creditor can transfer the bond. The originator signs the transactions of the NFT faucet
/// with the key in `nft_faucet_authenticator`.
struct TestSetup {
    creditor: Account,
    borrower: Account,
    other_fund: Account,
    nft_faucet: Account,
    nft_faucet_authenticator: BasicAuthenticator,
    stablecoin_asset_id: AssetId,
    terms: CreditTerms,
}

impl TestSetup {
    /// Creates the private wallets of the parties and the NFT faucet on a fee-charging mock chain,
    /// deploys the faucet and agrees on the terms.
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

        let terms = CreditTerms {
            nft_faucet_id: nft_faucet.id(),
            stablecoin_faucet_id,
            borrower_id: borrower.id(),
            principal,
            interest_percent: INTEREST_PERCENT,
            salt: Word::mock(1),
        };

        let setup = Self {
            creditor,
            borrower,
            other_fund,
            nft_faucet,
            nft_faucet_authenticator,
            stablecoin_asset_id: AssetId::new_fungible(stablecoin_faucet_id),
            terms,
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

    /// Returns the builder of the transaction in which the NFT faucet issues the bond.
    ///
    /// The faucet consumes the `MINT_ON_PAYMENT` note first and the `ESCROW` note second. The
    /// originator reads the recipient of the bond note from the creditor's `ESCROW` note and passes
    /// it as the note arguments of the `MINT_ON_PAYMENT` note.
    fn issue_transaction<'chain>(
        &self,
        mock_chain: &'chain MockChain,
        mint_note: Note,
        escrow_note: Note,
    ) -> anyhow::Result<MockTransactionBuilder<'chain>> {
        let bond_recipient =
            EscrowNoteStorage::try_from(escrow_note.storage().items())?.delivery_recipient();
        let note_args =
            BTreeMap::from([(mint_note.id(), MintOnPaymentNote::note_args(bond_recipient))]);

        Ok(self
            .nft_faucet_transaction(mock_chain)
            .authenticated_input_notes([mint_note, escrow_note])
            .extend_note_args(note_args))
    }
}

// TEST
// ================================================================================================

/// Runs the full credit lifecycle: issuance of the bond NFT against the principal, and repayment
/// of the principal plus interest against burning the bond.
#[tokio::test]
async fn credit_issuance_and_repayment() -> anyhow::Result<()> {
    let (mut mock_chain, mut setup) = TestSetup::new(None, None).await?;
    let nft_faucet_id = setup.nft_faucet.id();
    let repayment_amount = setup.terms.repayment_amount()?;
    let bond = Asset::from(setup.terms.bond());

    // STEP 1: the borrower agrees on the terms with the originator and asks for the bond
    // --------------------------------------------------------------------------------------------

    // No creditor is known yet. The borrower shares the private `MINT_ON_PAYMENT` note with the
    // originator off-chain.
    let mint_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.terms.mint_note()?, []).await?;
    assert!(mint_note.assets().is_empty());

    // STEP 2: the originator offers the loan and the creditor escrows the principal
    // --------------------------------------------------------------------------------------------

    // the originator shows the creditor the storage of the `MINT_ON_PAYMENT` note, but neither its
    // serial number nor its sender
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;

    // the creditor checks the storage, chooses the note it expects the bond in, and commits to
    // both in its `ESCROW` note
    let (escrow_note, bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        nft_faucet_id,
        setup.terms.principal()?,
        mint_note_storage,
    )?;

    // the creditor shares the private `ESCROW` note with the originator off-chain
    let escrow_note =
        send_note(&mut mock_chain, &mut setup.creditor, escrow_note.into(), []).await?;
    assert_eq!(
        setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // STEP 3: the faucet consumes the `MINT_ON_PAYMENT` and `ESCROW` notes in one transaction
    // --------------------------------------------------------------------------------------------

    // Neither note is consumed without the other: the faucet can neither mint the bond without
    // the principal being paid to the borrower, nor take the principal without minting the bond.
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

    let issue_tx = setup
        .issue_transaction(&mock_chain, mint_note, escrow_note)?
        .build()?
        .execute()
        .await?;
    let [bond_note_header, loan_note_header] = non_fee_output_notes(&issue_tx)[..] else {
        anyhow::bail!("the faucet must create exactly the bond note and the loan note");
    };

    // the creditor chose the bond note, and the borrower computes the loan note from the terms and
    // its `MINT_ON_PAYMENT` note
    let loan_note = setup.terms.loan_note(&mint_note_storage)?;
    assert_eq!(bond_note_header.metadata().note_type(), NoteType::Private);
    assert_eq!(bond_note_header.id(), bond_note.id());
    assert_eq!(loan_note_header.metadata().note_type(), NoteType::Private);
    assert_eq!(loan_note_header.id(), loan_note.id());
    commit(&mut mock_chain, &issue_tx)?;

    // the bond is issued, and the principal only passed through the faucet's vault
    let nft_faucet_account = mock_chain.committed_account(nft_faucet_id)?;
    assert_eq!(
        nft_faucet_account.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );
    assert_eq!(
        NonFungibleFaucet::get_asset_status(
            nft_faucet_account.storage(),
            setup.terms.bond_commitment()
        )?,
        AssetStatus::Issued,
    );

    // STEP 4: the creditor sees the bond note on-chain and consumes it
    // --------------------------------------------------------------------------------------------

    assert!(mock_chain.is_note_committed(&bond_note.id()));

    consume_note(&mut mock_chain, &mut setup.creditor, bond_note, []).await?;

    // the chain only commits to the creditor's state, so the creditor checks its own copy
    assert_eq!(setup.creditor.vault().get(bond.id()), Some(bond));
    assert_eq!(
        setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // STEP 5: the borrower sees the loan note on-chain and consumes it
    // --------------------------------------------------------------------------------------------

    assert!(mock_chain.is_note_committed(&loan_note.id()));

    consume_note(&mut mock_chain, &mut setup.borrower, loan_note, []).await?;

    assert_eq!(setup.borrower.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    // STEP 6: the borrower repays the loan with a private repayment `SWAP` note
    // --------------------------------------------------------------------------------------------

    let repayment_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.terms.repayment_note()?, []).await?;

    assert_eq!(
        setup.borrower.vault().get_balance(setup.stablecoin_asset_id)?,
        AssetAmount::ZERO
    );

    // STEP 7: the creditor sees the repayment note on-chain and consumes it
    // --------------------------------------------------------------------------------------------

    assert!(mock_chain.is_note_committed(&repayment_note.id()));

    let consume_repayment_note_tx =
        consume_note(&mut mock_chain, &mut setup.creditor, repayment_note, []).await?;

    assert_eq!(setup.creditor.vault().get(bond.id()), None);
    assert_eq!(setup.creditor.vault().get_balance(setup.stablecoin_asset_id)?, repayment_amount);

    // STEP 8: the consumption created a public `BURN` note for the faucet carrying the bond
    // --------------------------------------------------------------------------------------------

    let [RawOutputNote::Full(burn_note)] = non_fee_output_notes(&consume_repayment_note_tx)[..]
    else {
        anyhow::bail!("filling the repayment note must create exactly the full `BURN` note");
    };
    assert_eq!(burn_note, &setup.terms.burn_note(setup.creditor.id())?);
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
        NonFungibleFaucet::get_asset_status(
            nft_faucet_account.storage(),
            setup.terms.bond_commitment()
        )?,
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
        send_note(&mut mock_chain, &mut setup.borrower, setup.terms.mint_note()?, []).await?;
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;
    let (escrow_note, _bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        setup.nft_faucet.id(),
        setup.terms.principal()?,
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
        setup.terms.principal
    );
    let nft_faucet_account = mock_chain.committed_account(setup.nft_faucet.id())?;
    assert_eq!(
        NonFungibleFaucet::get_asset_status(
            nft_faucet_account.storage(),
            setup.terms.bond_commitment()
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
    let stablecoin_faucet_id = setup.terms.stablecoin_faucet_id;
    let principal = setup.terms.principal()?;
    let repayment_amount = setup.terms.repayment_amount()?;

    // STEP 1: the creditor escrows the principal in the private `ESCROW` note
    // --------------------------------------------------------------------------------------------

    // the borrower's `MINT_ON_PAYMENT` note holds no stablecoins
    let mint_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.terms.mint_note()?, []).await?;
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;
    let (escrow_note, bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        setup.nft_faucet.id(),
        principal,
        mint_note_storage,
    )?;

    // the creditor shares the note as the transaction created it, i.e. with the attachment, with
    // the originator off-chain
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

    // The principal enters the NFT faucet's vault and leaves it in the loan note, which invokes
    // the stablecoin faucet's callbacks. Its send policy encrypts the details of the loan note,
    // which the originator knows from the terms, so the transaction provides them by expecting
    // the note.
    let issue_tx = setup
        .issue_transaction(&mock_chain, mint_note, escrow_note)?
        .expected_output_note(RawOutputNote::Full(setup.terms.loan_note(&mint_note_storage)?))
        .foreign_accounts([mock_chain.get_foreign_account_inputs(stablecoin_faucet_id)?])
        .build()?
        .execute()
        .await?;
    // the originator shares the loan note as the transaction created it with the borrower
    // off-chain
    let [_bond_note, RawOutputNote::Full(loan_note)] = non_fee_output_notes(&issue_tx)[..] else {
        anyhow::bail!("the faucet must create the bond note and the full loan note");
    };
    let loan_note = loan_note.clone();
    commit(&mut mock_chain, &issue_tx)?;

    // The `ESCROW` note is the second input note. The consumption reveals the nullifier the issuer
    // computed, so the issuer sees the note spent.
    assert_eq!(issue_tx.input_notes().get_note(1).note().nullifier(), escrow_nullifier);
    assert!(mock_chain.is_note_consumed(&escrow_nullifier));

    // The issuer decrypts the loan note like the `ESCROW` note. Its sender is the NFT faucet, so
    // the issuer sees that the principal passed through the faucet's account.
    let (loan_on_chain, loan_details) = issuer_decrypts_new_note(&mock_chain, &issuer_secret_key)?;
    assert_eq!(loan_on_chain.metadata().sender(), setup.nft_faucet.id());
    assert_eq!(loan_details.assets(), &NoteAssets::new(vec![principal])?);
    let loan_nullifier = loan_details.nullifier(loan_on_chain.metadata());
    assert!(mock_chain.is_note_unspent(&loan_nullifier));

    // STEP 4: the borrower consumes the loan note, revealing its nullifier
    // --------------------------------------------------------------------------------------------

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
        setup.terms.repayment_note()?,
        [stablecoin_faucet_id],
    )
    .await?;

    // the issuer decrypts the repayment note like the `ESCROW` note
    let (repayment_on_chain, repayment_details) =
        issuer_decrypts_new_note(&mock_chain, &issuer_secret_key)?;
    assert_eq!(repayment_details.assets(), &NoteAssets::new(vec![setup.terms.repayment()?])?);
    let repayment_nullifier = repayment_details.nullifier(repayment_on_chain.metadata());

    // STEP 6: the creditor fills the repayment note with the bond, revealing its nullifier
    // --------------------------------------------------------------------------------------------

    consume_note(&mut mock_chain, &mut setup.creditor, bond_note, []).await?;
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
/// The NFT faucet's send policy attaches the details of every private note holding the bond that
/// an account other than the faucet creates, encrypted to the originator's public key. The faucet
/// mints the bond into the note the creditor chose, which gets no attachment: the originator knows
/// that note because the creditor shows it. It does not know the private note in which the
/// creditor transfers the bond to the other fund, e.g. after selling it. The originator decrypts
/// that note's attachment, so it learns that the bond left the creditor, and computes the
/// nullifier that appears on-chain once the other fund takes the bond. The other fund then
/// collects the repayment and returns the bond to the faucet in the public `BURN` note.
#[tokio::test]
async fn issuer_tracks_private_bond_transfers() -> anyhow::Result<()> {
    let originator_secret_key = SecretKey::with_rng(&mut rand::rng());
    // the faucet encrypts the details of the private notes holding the bond to the originator's key
    let bond_send_policy = SendPolicy::with_encrypted_assets(EncryptedAssetsIssuerKey::new(
        originator_secret_key.public_key(),
    ));
    let (mut mock_chain, mut setup) = TestSetup::new(None, Some(bond_send_policy)).await?;
    let nft_faucet_id = setup.nft_faucet.id();
    let bond = Asset::from(setup.terms.bond());

    // STEP 1: the faucet mints the bond into the private bond note for the creditor
    // --------------------------------------------------------------------------------------------

    let mint_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.terms.mint_note()?, []).await?;
    let mint_note_storage = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?;
    let (escrow_note, bond_note) = creditor_escrow_note(
        setup.creditor.id(),
        nft_faucet_id,
        setup.terms.principal()?,
        mint_note_storage,
    )?;
    // The creditor chose the bond note, so its `ESCROW` note tells the originator only the note's
    // recipient digest. The creditor shows the originator the note as well: the originator checks
    // it against that digest and computes its nullifier.
    assert_eq!(bond_note.recipient().digest(), escrow_note.storage().delivery_recipient());
    let bond_nullifier = bond_note.nullifier();
    let escrow_note =
        send_note(&mut mock_chain, &mut setup.creditor, escrow_note.into(), []).await?;

    let issue_tx = setup
        .issue_transaction(&mock_chain, mint_note, escrow_note)?
        .build()?
        .execute()
        .await?;
    // the faucet creates the bond note itself, so the note gets no attachment
    let [minted_note, _loan_note] = non_fee_output_notes(&issue_tx)[..] else {
        anyhow::bail!("the faucet must create exactly the bond note and the loan note");
    };
    assert_eq!(minted_note.id(), bond_note.id());
    assert!(minted_note.attachments().is_empty());
    commit(&mut mock_chain, &issue_tx)?;

    // STEP 2: the creditor consumes the bond note and the borrower the loan note
    // --------------------------------------------------------------------------------------------

    // Adding the bond to the vault invokes the faucet's asset callback, so the faucet is a foreign
    // account of this transaction.
    consume_note(&mut mock_chain, &mut setup.creditor, bond_note, [nft_faucet_id]).await?;

    // The creditor showed the originator that the bond note is a `P2ID` note for itself, so once
    // the originator sees on-chain that the note is consumed, it knows that the creditor holds
    // the bond. The creditor's own state confirms it.
    assert!(mock_chain.is_note_consumed(&bond_nullifier));
    assert_eq!(setup.creditor.vault().get(bond.id()), Some(bond));

    let loan_note = setup.terms.loan_note(&mint_note_storage)?;
    consume_note(&mut mock_chain, &mut setup.borrower, loan_note, []).await?;

    // STEP 3: the creditor transfers the bond to the other fund in a private `P2ID` note
    // --------------------------------------------------------------------------------------------

    let transfer_note: Note = P2idNote::builder()
        .sender(setup.creditor.id())
        .target(setup.other_fund.id())
        .assets([bond])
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
    assert_eq!(transfer_details.assets(), &NoteAssets::new(vec![bond])?);
    let transfer_nullifier = transfer_details.nullifier(transfer_on_chain.metadata());
    assert!(mock_chain.is_note_unspent(&transfer_nullifier));

    // STEP 5: the other fund consumes the transfer note, revealing its nullifier
    // --------------------------------------------------------------------------------------------

    consume_note(&mut mock_chain, &mut setup.other_fund, transfer_note, [nft_faucet_id]).await?;

    // the originator sees on-chain that the next holder took the bond
    assert!(mock_chain.is_note_consumed(&transfer_nullifier));
    assert_eq!(setup.other_fund.vault().get(bond.id()), Some(bond));

    // STEP 6: the borrower repays the loan with the private repayment `SWAP` note
    // --------------------------------------------------------------------------------------------

    let repayment_note =
        send_note(&mut mock_chain, &mut setup.borrower, setup.terms.repayment_note()?, []).await?;

    // STEP 7: the other fund fills the repayment note, returning the bond in the public `BURN` note
    // --------------------------------------------------------------------------------------------

    // Creating the `BURN` note invokes the faucet's send policy, so the faucet is a foreign account
    // of this transaction.
    let consume_repayment_note_tx =
        consume_note(&mut mock_chain, &mut setup.other_fund, repayment_note, [nft_faucet_id])
            .await?;

    assert_eq!(setup.other_fund.vault().get(bond.id()), None);
    assert_eq!(
        setup.other_fund.vault().get_balance(setup.stablecoin_asset_id)?,
        setup.terms.repayment_amount()?
    );

    // the `BURN` note is public, so the policy adds no attachment and anyone sees the bond return
    let [RawOutputNote::Full(burn_note)] = non_fee_output_notes(&consume_repayment_note_tx)[..]
    else {
        anyhow::bail!("filling the repayment note must create exactly the full `BURN` note");
    };
    assert_eq!(burn_note, &setup.terms.burn_note(setup.other_fund.id())?);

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
        NonFungibleFaucet::get_asset_status(
            nft_faucet_account.storage(),
            setup.terms.bond_commitment()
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
/// The faucet mints only through `MINT_ON_PAYMENT` notes, and anyone can burn. It is also a basic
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

    let nft_faucet = create_singlesig_user_non_fungible_faucet(
        init_seed,
        faucet,
        auth_component,
        token_policy_manager,
        AccountType::Public,
    )?;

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
/// the chain.
///
/// Sealing the note invokes the send policy of the faucet of each of its assets, if the faucet
/// has one, so the transaction reads the `policy_faucet_ids` as foreign accounts. A send policy
/// that encrypts the details of the note needs them, so the transaction provides them by expecting
/// the note. Returns the note as the transaction created it, i.e. with the attachments of the
/// policies.
async fn send_note(
    mock_chain: &mut MockChain,
    sender: &mut Account,
    note: Note,
    policy_faucet_ids: impl IntoIterator<Item = AccountId>,
) -> anyhow::Result<Note> {
    let send_notes_script = SendNotesTransactionScript::new(
        &sender.code_interface(),
        &[PartialNote::from(note.clone())],
    )?;
    let foreign_accounts = policy_faucet_ids
        .into_iter()
        .map(|faucet_id| mock_chain.get_foreign_account_inputs(faucet_id))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let send_tx = mock_chain
        .build_transaction(sender.clone())
        .send_notes_script(&send_notes_script)
        .expected_output_note(RawOutputNote::Full(note))
        .foreign_accounts(foreign_accounts)
        .native_fee_auth_args()
        .build()?
        .execute()
        .await?;
    let [RawOutputNote::Full(sent_note)] = non_fee_output_notes(&send_tx)[..] else {
        anyhow::bail!("the transaction must create exactly the full note");
    };
    let sent_note = sent_note.clone();
    commit_private(mock_chain, sender, &send_tx)?;

    Ok(sent_note)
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
