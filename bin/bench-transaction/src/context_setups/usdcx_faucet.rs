//! Benchmark scenarios where the xUSDC faucet consumes its MINT, BURN and set-attester notes.
//!
//! The faucet is the production composition of `XReserveStablecoinBuilder`, with every allowlisted
//! note priced at zero. All scenarios run on a chain charging
//! [`super::NETWORK_VERIFICATION_BASE_FEE`], so the faucet's network auth procedure additionally
//! creates a TX_FEE note funded from the native fee asset held in the faucet's vault.

use anyhow::{Context, Result};
use miden_protocol::Word;
use miden_protocol::account::{Account, AccountBuilder, AccountId, AccountType};
use miden_protocol::asset::{AssetAmount, FungibleAsset};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::hash::keccak::Keccak256;
use miden_protocol::note::Note;
use miden_protocol::testing::account_id::ACCOUNT_ID_FEE_FAUCET;
use miden_protocol::transaction::RawOutputNote;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use miden_standards::account::fees::BasicConstantFeePolicy;
use miden_testing::{Auth, MockChainBuilder, MockTransaction};
use miden_usdcx::account::xreserve::XReserveStablecoinBuilder;
use miden_usdcx::note::xreserve_admin::XReserveSetAttesterNote;
use miden_usdcx::note::xreserve_burn::XReserveBurnNote;
use miden_usdcx::note::xreserve_mint::{DepositAttestation, XUsdcMintNote};
use miden_usdcx::xreserve::encoding::{
    CircleDomain,
    DepositIntent,
    DepositIntentHeader,
    DepositNonce,
    ForeignChainAddress,
    HookData,
    Signature,
    XReserveBurnItems,
};
use rand::RngExt;

use super::network_faucet::minted_asset_witness;

// CONSTANTS
// ================================================================================================

/// Circle domain the benchmark faucet is configured with.
const FAUCET_DOMAIN: CircleDomain = CircleDomain::new(7);

/// Circle domain the BURN scenario withdraws to.
const WITHDRAWAL_DOMAIN: CircleDomain = CircleDomain::new(9);

/// Amount attested by the MINT scenarios.
const MINT_AMOUNT: u64 = 250_000_000;

/// Fee ceiling the depositor authorizes in the MINT scenarios.
const MAX_FEE: u64 = 1;

/// Amount burned by the BURN scenario, issued by the faucet at genesis.
const BURN_AMOUNT: u64 = 5_000;

/// Secret key bytes of the attester the faucet allowlists at build time.
const ATTESTER_KEY_BYTES: [u8; 32] = [1; 32];

/// Secret key bytes of the attester the enabling set-attester note adds.
const NEW_ATTESTER_KEY_BYTES: [u8; 32] = [2; 32];

// FAUCET FIXTURES
// ================================================================================================

/// Returns the deterministic ID of a role holder or note sender.
///
/// The holders only ever act as note senders, so they do not need to exist as accounts on the
/// chain.
fn role_account_id(seed: u8) -> AccountId {
    AccountId::builder()
        .account_type(AccountType::Private)
        .build_with_seed([seed; 32])
}

/// Returns the faucet's administrator, which also holds the `ATTEST_ADMIN` role.
fn administrator_id() -> AccountId {
    role_account_id(1)
}

/// Returns the attester signing key with the given secret key bytes.
fn attester(key_bytes: [u8; 32]) -> Result<SigningKey> {
    SigningKey::read_from_bytes(&key_bytes).context("deriving the attester signing key")
}

/// Returns a 32-byte foreign-chain address holding the 20-byte EVM address `[byte; 20]`.
fn evm_address(byte: u8) -> ForeignChainAddress {
    let mut address = [0; 32];
    address[12..].fill(byte);
    ForeignChainAddress::new(address)
}

/// Adds an existing xUSDC faucet that has issued `token_supply`, allowlists the attesters with
/// the given secret key bytes and holds the native fee asset, so the faucet's auth procedure can
/// pay the transaction fee.
fn add_usdcx_faucet(
    builder: &mut MockChainBuilder,
    token_supply: u64,
    attester_key_bytes: &[[u8; 32]],
) -> Result<Account> {
    let fee_faucet_id = AccountId::try_from(ACCOUNT_ID_FEE_FAUCET)?;
    let fee_policy = BasicConstantFeePolicy::new().with_fees(
        XReserveStablecoinBuilder::allowed_note_scripts()
            .into_iter()
            .map(|root| (root, AssetAmount::ZERO)),
    );
    let attesters = attester_key_bytes
        .iter()
        .map(|key_bytes| Ok(attester(*key_bytes)?.public_key()))
        .collect::<Result<Vec<_>>>()?;

    let stablecoin = XReserveStablecoinBuilder::builder()
        .token_supply(AssetAmount::new(token_supply)?)
        .owner(administrator_id())
        .attest_admin_holders(vec![administrator_id()])
        .pauser_holders(vec![role_account_id(2)])
        .unpauser_holders(vec![role_account_id(3)])
        .blocklist_manager_holders(vec![role_account_id(4)])
        .fee_faucet_id(fee_faucet_id)
        .fee_policy(fee_policy.clone())
        .domain(FAUCET_DOMAIN)
        .attesters(attesters)
        .build()?;

    let account = AccountBuilder::new(builder.rng_mut().random())
        .account_type(AccountType::Public)
        .with_components(stablecoin.build_components()?)
        .with_components(XReserveStablecoinBuilder::auth_component(fee_faucet_id, fee_policy)?)
        .with_assets([super::fee_funding_asset()?])
        .build_existing()?;
    builder.add_account(account.clone())?;

    Ok(account)
}

// MINT NOTE SETUPS
// ================================================================================================

/// Returns the transaction context for the xUSDC faucet consuming a MINT note carrying an
/// attested deposit with `hook_data_len` bytes of hook data.
pub fn tx_consume_xusdc_mint_note(hook_data_len: usize) -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    let faucet = add_usdcx_faucet(&mut builder, 0, &[ATTESTER_KEY_BYTES])?;
    let recipient = builder.add_existing_wallet(Auth::IncrNonce)?;

    let header = DepositIntentHeader::builder()
        .amount(AssetAmount::new(MINT_AMOUNT)?)
        .remote_domain(FAUCET_DOMAIN)
        .remote_token(faucet.id())
        .remote_recipient(recipient.id())
        .local_token(evm_address(0xaa))
        .local_depositor(evm_address(0xbb))
        .max_fee(AssetAmount::new(MAX_FEE)?)
        .nonce(DepositNonce::new(builder.rng_mut().random()))
        .build();
    let hook_data = HookData::new((0..hook_data_len).map(|index| index as u8).collect())?;
    let deposit_intent = DepositIntent::new(header, hook_data);

    let attester = attester(ATTESTER_KEY_BYTES)?;
    let digest = <[u8; 32]>::from(Keccak256::hash(&deposit_intent.to_bytes()));
    let signature_bytes = <[u8; 65]>::try_from(attester.sign_prehash(digest).to_bytes())
        .map_err(|_| anyhow::anyhow!("an ECDSA signature serializes to 65 bytes"))?;
    let attestation =
        DepositAttestation::new(Signature::new(signature_bytes), attester.public_key());

    let mint_note: Note = XUsdcMintNote::builder()
        .sender(role_account_id(5))
        .target(faucet.id())
        .remote_domain(FAUCET_DOMAIN)
        .deposit_intent(deposit_intent)
        .attestation(attestation)
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(mint_note.clone()));

    let mock_chain = builder.build()?;

    let minted_asset = FungibleAsset::new(faucet.id(), MINT_AMOUNT)?;
    mock_chain
        .build_transaction(faucet.id())
        .authenticated_input_note(mint_note.id())
        .extend_advice_inputs(minted_asset_witness(&faucet, minted_asset.id()))
        .build()
}

// BURN NOTE SETUPS
// ================================================================================================

/// Returns the transaction context for the xUSDC faucet consuming a BURN note that withdraws
/// [`BURN_AMOUNT`] to another Circle domain.
pub fn tx_consume_xusdc_burn_note() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    let faucet = add_usdcx_faucet(&mut builder, BURN_AMOUNT, &[])?;

    let burn_note = XReserveBurnNote::create(
        role_account_id(5),
        faucet.id(),
        AssetAmount::new(BURN_AMOUNT)?,
        XReserveBurnItems {
            dest_domain: WITHDRAWAL_DOMAIN,
            dest_recipient: evm_address(0xcc),
        },
        builder.rng_mut(),
    )?;
    builder.add_output_note(RawOutputNote::Full(burn_note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(faucet.id())
        .authenticated_input_note(burn_note.id())
        .build()
}

// SET ATTESTER NOTE SETUPS
// ================================================================================================

/// Returns the transaction context for the xUSDC faucet consuming a set-attester note, which
/// either enables a new attester or disables the allowlisted one.
pub fn tx_consume_xreserve_set_attester_note(enable: bool) -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    let faucet = add_usdcx_faucet(&mut builder, 0, &[ATTESTER_KEY_BYTES])?;

    let key_bytes = if enable {
        NEW_ATTESTER_KEY_BYTES
    } else {
        ATTESTER_KEY_BYTES
    };
    let commitment: Word = attester(key_bytes)?.public_key().to_commitment();
    let set_attester_note = XReserveSetAttesterNote::create(
        administrator_id(),
        faucet.id(),
        commitment,
        u8::from(enable),
        builder.rng_mut(),
    )?;
    builder.add_output_note(RawOutputNote::Full(set_attester_note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(faucet.id())
        .authenticated_input_note(set_attester_note.id())
        .build()
}
