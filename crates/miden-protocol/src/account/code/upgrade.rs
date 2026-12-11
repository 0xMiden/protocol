use alloc::collections::BTreeSet;
use alloc::string::ToString;
use alloc::vec::Vec;

use super::procedures_as_elements;
use crate::account::{AccountCode, AccountProcedureRoot};
use crate::errors::AccountCodeUpgradeError;
use crate::utils::serde::{
    ByteReader,
    ByteWriter,
    Deserializable,
    DeserializationError,
    Serializable,
};
use crate::{ACCOUNT_CODE_UPGRADES_COMMITMENT_DOMAIN, Felt, Hasher, Word};

// ACCOUNT CODE UPGRADE
// ================================================================================================

/// An upgrade of the [`AccountCode`] of an existing account, expressed as a change of its
/// procedures.
///
/// The upgrade removes procedures from and adds procedures to the procedures that follow the
/// authentication procedure, and optionally replaces the authentication procedure. It carries only
/// procedure roots, so the code of the procedures it adds must be available to the transaction
/// executor (see [`AccountCode::apply_upgrade`]). The upgraded code keeps the procedures that the
/// upgrade does not remove.
///
/// # Warning
///
/// An upgrade does not change the account's storage, so the upgraded code must use the same storage
/// layout as the current code. Otherwise, the account can become unusable. The kernel does not
/// enforce this, so the account authority must make sure that the layout stays the same.
///
/// The kernel only learns the [commitment](AccountCodeUpgrade::commitment) of the upgrade, so the
/// kernel and the host load the upgrade from the advice map entry under the commitment (see
/// [`AccountCodeUpgrade::to_advice_map_entry`]). Local transactions provide it e.g. via
/// [`TransactionArgs::with_account_code_upgrade`](crate::transaction::TransactionArgs::with_account_code_upgrade),
/// while a note script can insert it during execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCodeUpgrade {
    removed_procedures: BTreeSet<AccountProcedureRoot>,
    added_procedures: BTreeSet<AccountProcedureRoot>,
    new_auth_procedure: Option<AccountProcedureRoot>,
}

impl AccountCodeUpgrade {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// The maximum number of procedures an upgrade removes or adds, which is the maximum number of
    /// procedures that follow the authentication procedure.
    ///
    /// Must be kept in sync with `MAX_NUM_UPGRADE_PROCEDURE_ROOTS` in the transaction kernel.
    pub const MAX_NUM_PROCEDURE_ROOTS: usize = AccountCode::MAX_NUM_PROCEDURES - 1;

    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Returns a new [`AccountCodeUpgrade`] that removes `removed_procedures`, adds
    /// `added_procedures` and, if `new_auth_procedure` is provided, replaces the authentication
    /// procedure.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - more than [`Self::MAX_NUM_PROCEDURE_ROOTS`] procedures are removed or added.
    /// - a procedure is both removed and added.
    /// - the new authentication procedure is also added.
    /// - the new authentication procedure is the empty word, which the
    ///   [commitment](Self::commitment) uses to encode that the upgrade keeps the current one.
    pub fn new(
        removed_procedures: BTreeSet<AccountProcedureRoot>,
        added_procedures: BTreeSet<AccountProcedureRoot>,
        new_auth_procedure: Option<AccountProcedureRoot>,
    ) -> Result<Self, AccountCodeUpgradeError> {
        if removed_procedures.len() > Self::MAX_NUM_PROCEDURE_ROOTS {
            return Err(AccountCodeUpgradeError::TooManyRemovedProcedures(
                removed_procedures.len(),
            ));
        }
        if added_procedures.len() > Self::MAX_NUM_PROCEDURE_ROOTS {
            return Err(AccountCodeUpgradeError::TooManyAddedProcedures(added_procedures.len()));
        }

        if let Some(procedure) = removed_procedures.intersection(&added_procedures).next() {
            return Err(AccountCodeUpgradeError::ProcedureRemovedAndAdded(*procedure));
        }

        if let Some(new_auth_procedure) = new_auth_procedure {
            if added_procedures.contains(&new_auth_procedure) {
                return Err(AccountCodeUpgradeError::NewAuthProcedureAdded(new_auth_procedure));
            }
            if new_auth_procedure.as_word().is_empty() {
                return Err(AccountCodeUpgradeError::EmptyNewAuthProcedure);
            }
        }

        Ok(Self {
            removed_procedures,
            added_procedures,
            new_auth_procedure,
        })
    }

    /// Returns the [`AccountCodeUpgrade`] that upgrades `current_code` to `new_code`.
    pub fn from_code_diff(current_code: &AccountCode, new_code: &AccountCode) -> Self {
        let (current_auth, current_procedures) = split_auth_procedure(current_code);
        let (new_auth, new_procedures) = split_auth_procedure(new_code);

        Self {
            removed_procedures: current_procedures.difference(&new_procedures).copied().collect(),
            added_procedures: new_procedures.difference(&current_procedures).copied().collect(),
            new_auth_procedure: (new_auth != current_auth).then_some(new_auth),
        }
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the procedures that the upgrade removes.
    pub fn removed_procedures(&self) -> &BTreeSet<AccountProcedureRoot> {
        &self.removed_procedures
    }

    /// Returns the procedures that the upgrade adds.
    pub fn added_procedures(&self) -> &BTreeSet<AccountProcedureRoot> {
        &self.added_procedures
    }

    /// Returns the new authentication procedure, or `None` if the upgrade keeps the current one.
    pub fn new_auth_procedure(&self) -> Option<AccountProcedureRoot> {
        self.new_auth_procedure
    }

    /// Returns the procedures whose code the upgraded code needs in addition to the current code:
    /// the added procedures and the new authentication procedure.
    pub fn new_procedures(&self) -> impl Iterator<Item = AccountProcedureRoot> + '_ {
        self.added_procedures.iter().copied().chain(self.new_auth_procedure)
    }

    /// Returns the commitment to the upgrade, which `native_account::upgrade` takes as its
    /// `CODE_UPGRADES_COMMITMENT`.
    ///
    /// The commitment is the hash in the [`ACCOUNT_CODE_UPGRADES_COMMITMENT_DOMAIN`] of the
    /// sequential hash of the removed procedure roots, the sequential hash of the added procedure
    /// roots, and the root of the new authentication procedure, or the empty word if the upgrade
    /// keeps the current one. The roots in each list are sorted in ascending order.
    pub fn commitment(&self) -> Word {
        let removed_commitment =
            Hasher::hash_elements(&roots_as_elements(&self.removed_procedures));
        let added_commitment = Hasher::hash_elements(&roots_as_elements(&self.added_procedures));
        let new_auth_procedure = self.new_auth_procedure.map_or(Word::empty(), Word::from);

        let elements: Vec<Felt> = [removed_commitment, added_commitment, new_auth_procedure]
            .iter()
            .flat_map(Word::as_elements)
            .copied()
            .collect();

        Hasher::hash_elements_in_domain(&elements, ACCOUNT_CODE_UPGRADES_COMMITMENT_DOMAIN)
    }

    /// Returns the encoding of the upgrade as field elements:
    /// `[num_removed, [REMOVED_ROOT*], num_added, [ADDED_ROOT*], NEW_AUTH_ROOT]`, where the roots
    /// in each list are sorted in ascending order and `NEW_AUTH_ROOT` is the empty word if the
    /// upgrade keeps the current authentication procedure.
    pub fn to_elements(&self) -> Vec<Felt> {
        let mut elements = Vec::new();
        for procedures in [&self.removed_procedures, &self.added_procedures] {
            elements.push(Felt::from(procedures.len() as u32));
            elements.extend(roots_as_elements(procedures));
        }
        elements.extend(self.new_auth_procedure.map_or(Word::empty(), Word::from).as_elements());
        elements
    }

    /// Returns the advice map entry that provides this upgrade to a transaction, which maps the
    /// [commitment](Self::commitment) to the [elements](Self::to_elements) of the upgrade.
    pub fn to_advice_map_entry(&self) -> (Word, Vec<Felt>) {
        (self.commitment(), self.to_elements())
    }

    /// Decodes an [`AccountCodeUpgrade`] from the elements produced by
    /// [`AccountCodeUpgrade::to_elements`].
    ///
    /// # Errors
    ///
    /// Returns an error if `elements` do not encode a valid upgrade.
    pub fn try_from_elements(elements: &[Felt]) -> Result<Self, DeserializationError> {
        let mut remaining = elements;
        let removed_procedures = read_sorted_roots(&mut remaining)?;
        let added_procedures = read_sorted_roots(&mut remaining)?;
        let new_auth_procedure = Word::try_from(remaining).map_err(|_| {
            DeserializationError::InvalidValue(
                "encoded account code upgrade must end with the new auth procedure root".into(),
            )
        })?;
        let new_auth_procedure = (!new_auth_procedure.is_empty())
            .then(|| AccountProcedureRoot::from_raw(new_auth_procedure));

        Self::new(removed_procedures, added_procedures, new_auth_procedure)
            .map_err(|err| DeserializationError::InvalidValue(err.to_string()))
    }
}

// SERIALIZATION
// ================================================================================================

impl Serializable for AccountCodeUpgrade {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.removed_procedures.len());
        target.write_many(&self.removed_procedures);
        target.write_usize(self.added_procedures.len());
        target.write_many(&self.added_procedures);
        self.new_auth_procedure.write_into(target);
    }
}

impl Deserializable for AccountCodeUpgrade {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let removed_procedures = read_sorted_procedures(source)?;
        let added_procedures = read_sorted_procedures(source)?;
        let new_auth_procedure = Option::<AccountProcedureRoot>::read_from(source)?;

        Self::new(removed_procedures, added_procedures, new_auth_procedure)
            .map_err(|err| DeserializationError::InvalidValue(err.to_string()))
    }
}

// HELPER FUNCTIONS
// ================================================================================================

/// Returns the authentication procedure of `code` and the set of its other procedures.
fn split_auth_procedure(
    code: &AccountCode,
) -> (AccountProcedureRoot, BTreeSet<AccountProcedureRoot>) {
    let (auth_procedure, procedures) = code
        .procedures()
        .split_first()
        .expect("account code should contain at least two procedures");

    (*auth_procedure, procedures.iter().copied().collect())
}

/// Returns the elements of the sorted `procedures`.
fn roots_as_elements(procedures: &BTreeSet<AccountProcedureRoot>) -> Vec<Felt> {
    procedures_as_elements(&procedures.iter().copied().collect::<Vec<_>>())
}

/// Reads a list of procedure roots, prefixed by their number, from the start of `elements` and
/// advances `elements` past it. The roots must be sorted in ascending order and unique.
fn read_sorted_roots(
    elements: &mut &[Felt],
) -> Result<BTreeSet<AccountProcedureRoot>, DeserializationError> {
    let (num_roots, rest) = elements.split_first().ok_or(DeserializationError::UnexpectedEOF)?;
    let num_elements = usize::try_from(num_roots.as_canonical_u64())
        .ok()
        .and_then(|num_roots| num_roots.checked_mul(Word::NUM_ELEMENTS))
        .filter(|num_elements| *num_elements <= rest.len())
        .ok_or(DeserializationError::UnexpectedEOF)?;
    let (roots, rest) = rest.split_at(num_elements);
    *elements = rest;

    let roots: Vec<AccountProcedureRoot> = roots
        .as_chunks::<{ Word::NUM_ELEMENTS }>()
        .0
        .iter()
        .map(|root| AccountProcedureRoot::from_raw(Word::from(*root)))
        .collect();
    if !roots.is_sorted_by(|previous, next| previous < next) {
        return Err(DeserializationError::InvalidValue(
            "procedure roots of an account code upgrade must be sorted and unique".into(),
        ));
    }

    Ok(roots.into_iter().collect())
}

/// Reads a list of procedure roots that is sorted in ascending order and unique.
fn read_sorted_procedures<R: ByteReader>(
    source: &mut R,
) -> Result<BTreeSet<AccountProcedureRoot>, DeserializationError> {
    let num_procedures = source.read_usize()?;
    let procedures: Vec<AccountProcedureRoot> =
        source.read_many_iter(num_procedures)?.collect::<Result<_, _>>()?;

    if !procedures.is_sorted_by(|previous, next| previous < next) {
        return Err(DeserializationError::InvalidValue(
            "procedure roots of an account code upgrade must be sorted and unique".into(),
        ));
    }

    Ok(procedures.into_iter().collect())
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;

    use assert_matches::assert_matches;

    use super::AccountCodeUpgrade;
    use crate::account::component::AccountComponentMetadata;
    use crate::account::{AccountCode, AccountComponent, AccountProcedureRoot};
    use crate::errors::AccountCodeUpgradeError;
    use crate::testing::add_component::AddComponent;
    use crate::testing::assembler::assemble_test_package;
    use crate::testing::noop_auth_component::NoopAuthComponent;
    use crate::utils::serde::DeserializationError;
    use crate::{Felt, Word};

    /// Returns an auth component whose procedure differs from the one of [`NoopAuthComponent`].
    fn other_auth_component() -> AccountComponent {
        let package = assemble_test_package(
            "miden-testing-other-auth",
            "miden::testing::other_auth",
            "
            @auth_script
            pub proc auth_other
                push.1 drop
            end
            ",
        );

        AccountComponent::new(
            package,
            vec![],
            AccountComponentMetadata::new("miden::testing::other_auth"),
        )
        .unwrap()
    }

    /// Returns the code of the [`AddComponent`] with `auth_component` as its auth component.
    fn add_code(auth_component: AccountComponent) -> AccountCode {
        AccountCode::from_components(&[auth_component, AddComponent.into()]).unwrap()
    }

    /// Returns the roots of the procedures of `code` that follow its authentication procedure.
    fn non_auth_procedures(code: &AccountCode) -> BTreeSet<AccountProcedureRoot> {
        code.procedures()[1..].iter().copied().collect()
    }

    /// Applying the upgrade from the difference of two codes to the first code results in the
    /// procedures of the second code.
    #[rstest::rstest]
    #[case::add_procedures(AccountCode::mock(), add_code(NoopAuthComponent.into()))]
    #[case::remove_procedures(add_code(NoopAuthComponent.into()), AccountCode::mock())]
    #[case::replace_auth_procedure(
        add_code(NoopAuthComponent.into()),
        add_code(other_auth_component())
    )]
    fn upgrade_from_code_diff_results_in_new_code(
        #[case] current_code: AccountCode,
        #[case] new_code: AccountCode,
    ) -> anyhow::Result<()> {
        let upgrade = AccountCodeUpgrade::from_code_diff(&current_code, &new_code);

        let upgraded_code = current_code.apply_upgrade(&upgrade, &[new_code.mast()])?;

        assert_eq!(upgraded_code.procedures(), new_code.procedures());
        assert_eq!(upgraded_code.commitment(), new_code.commitment());

        // the code of the removed procedures is left out of the upgraded code
        let removed_procedures = current_code
            .procedures()
            .iter()
            .filter(|procedure| !new_code.procedures().contains(procedure));
        for procedure in removed_procedures {
            assert!(upgraded_code.mast().find_procedure_root(procedure.as_word()).is_none());
        }

        Ok(())
    }

    /// Elements that do not encode an upgrade in the layout of
    /// [`AccountCodeUpgrade::to_elements`] are rejected.
    #[test]
    fn try_from_elements_rejects_malformed_elements() {
        let root = |seed: u32| Word::from([seed, 0, 0, 0]);
        let elements = |num_removed: u32, roots: &[Word], trailing: &[Felt]| {
            let mut elements = vec![Felt::from(num_removed)];
            elements.extend(roots.iter().flat_map(Word::as_elements));
            elements.push(Felt::ZERO);
            elements.extend(Word::empty().as_elements());
            elements.extend(trailing);
            elements
        };

        // the removed roots claim more elements than there are
        assert_matches!(
            AccountCodeUpgrade::try_from_elements(&elements(5, &[root(1), root(2)], &[])),
            Err(DeserializationError::UnexpectedEOF)
        );
        // an element follows the new auth procedure root
        assert_matches!(
            AccountCodeUpgrade::try_from_elements(&elements(1, &[root(1)], &[Felt::ONE])),
            Err(DeserializationError::InvalidValue(_))
        );
        // the removed roots are not sorted
        assert_matches!(
            AccountCodeUpgrade::try_from_elements(&elements(2, &[root(2), root(1)], &[])),
            Err(DeserializationError::InvalidValue(_))
        );
        // the elements decode, but the upgrade removes and adds the same root
        let mut removed_and_added = elements(1, &[root(1)], &[]);
        removed_and_added[5] = Felt::ONE;
        removed_and_added.splice(6..6, root(1).as_elements().iter().copied());
        assert_matches!(
            AccountCodeUpgrade::try_from_elements(&removed_and_added),
            Err(DeserializationError::InvalidValue(_))
        );
    }

    #[test]
    fn new_rejects_too_many_procedures() {
        let procedures: BTreeSet<_> = (0..=AccountCodeUpgrade::MAX_NUM_PROCEDURE_ROOTS as u32)
            .map(|seed| AccountProcedureRoot::from_raw([seed, 0, 0, 0].into()))
            .collect();

        assert_matches!(
            AccountCodeUpgrade::new(procedures.clone(), BTreeSet::new(), None),
            Err(AccountCodeUpgradeError::TooManyRemovedProcedures(num))
                if num == procedures.len()
        );
        assert_matches!(
            AccountCodeUpgrade::new(BTreeSet::new(), procedures.clone(), None),
            Err(AccountCodeUpgradeError::TooManyAddedProcedures(num)) if num == procedures.len()
        );
    }

    #[test]
    fn new_rejects_inconsistent_procedures() {
        let procedure = add_code(NoopAuthComponent.into()).procedures()[1];
        let procedures = BTreeSet::from([procedure]);

        assert_matches!(
            AccountCodeUpgrade::new(procedures.clone(), procedures.clone(), None),
            Err(AccountCodeUpgradeError::ProcedureRemovedAndAdded(root)) if root == procedure
        );
        assert_matches!(
            AccountCodeUpgrade::new(BTreeSet::new(), procedures, Some(procedure)),
            Err(AccountCodeUpgradeError::NewAuthProcedureAdded(root)) if root == procedure
        );
        assert_matches!(
            AccountCodeUpgrade::new(
                BTreeSet::new(),
                BTreeSet::new(),
                Some(AccountProcedureRoot::from_raw(Word::empty()))
            ),
            Err(AccountCodeUpgradeError::EmptyNewAuthProcedure)
        );
    }

    /// An upgrade that does not fit the code it is applied to is rejected.
    #[test]
    fn apply_upgrade_rejects_upgrade_of_other_code() -> anyhow::Result<()> {
        let mock_code = AccountCode::mock();
        let add_code = add_code(NoopAuthComponent.into());
        let forests = [mock_code.mast(), add_code.mast()];

        // the procedures of the mock code are removed, but the add code does not contain them
        let remove_mock_procedures = AccountCodeUpgrade::from_code_diff(&mock_code, &add_code);
        let removed_procedure = *remove_mock_procedures.removed_procedures().first().unwrap();
        assert_matches!(
            add_code.apply_upgrade(&remove_mock_procedures, &forests),
            Err(AccountCodeUpgradeError::RemovedProcedureNotInCode(root))
                if root == removed_procedure
        );

        // the procedures of the add code are added, but the add code already contains them
        let added_procedures = remove_mock_procedures.added_procedures().clone();
        let added_procedure = *added_procedures.first().unwrap();
        let add_existing_procedures =
            AccountCodeUpgrade::new(BTreeSet::new(), added_procedures, None)?;
        assert_matches!(
            add_code.apply_upgrade(&add_existing_procedures, &forests),
            Err(AccountCodeUpgradeError::AddedProcedureAlreadyInCode(root))
                if root == added_procedure
        );

        // removing all procedures after the auth procedure leaves too few procedures
        let remove_all =
            AccountCodeUpgrade::new(non_auth_procedures(&add_code), BTreeSet::new(), None)?;
        assert_matches!(
            add_code.apply_upgrade(&remove_all, &forests),
            Err(AccountCodeUpgradeError::InvalidUpgradedCode(_))
        );

        Ok(())
    }

    /// An upgrade that swaps the authentication procedure with another procedure of the code does
    /// not need any other code.
    #[test]
    fn apply_upgrade_takes_code_from_current_code() -> anyhow::Result<()> {
        let code = add_code(NoopAuthComponent.into());
        let auth_procedure = code.procedures()[0];
        let procedure = code.procedures()[1];
        let upgrade = AccountCodeUpgrade::new(
            BTreeSet::from([procedure]),
            BTreeSet::from([auth_procedure]),
            Some(procedure),
        )?;

        let upgraded_code = code.apply_upgrade(&upgrade, &[])?;

        assert_eq!(upgraded_code.procedures()[0], procedure);
        assert!(upgraded_code.procedures()[1..].contains(&auth_procedure));

        Ok(())
    }

    /// An upgrade whose added procedures are not in the provided forests is rejected.
    #[test]
    fn apply_upgrade_rejects_missing_procedure_code() {
        let mock_code = AccountCode::mock();
        let add_code = add_code(NoopAuthComponent.into());
        let upgrade = AccountCodeUpgrade::from_code_diff(&mock_code, &add_code);
        let added_procedure = *upgrade.added_procedures().first().unwrap();

        assert_matches!(
            mock_code.apply_upgrade(&upgrade, &[mock_code.mast()]),
            Err(AccountCodeUpgradeError::ProcedureCodeMissing(root)) if root == added_procedure
        );
    }
}
