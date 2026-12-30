use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::procedures_as_elements;
use crate::account::{AccountCode, AccountProcedureRoot};
use crate::errors::AccountCodeUpgradeError;
use crate::{ACCOUNT_CODE_UPGRADE_COMMITMENT_DOMAIN, Felt, Hasher, Word};

// ACCOUNT CODE UPGRADE
// ================================================================================================

/// An upgrade of the [`AccountCode`] of an existing account, expressed as a change of its
/// procedures.
///
/// The upgrade removes procedures from and adds procedures to the procedures that follow the
/// authentication procedure, and optionally replaces the authentication procedure. It carries only
/// procedure roots (see [`AccountCode::apply_upgrade`]). The upgraded code keeps the procedures
/// that the upgrade does not remove.
///
/// See [`AccountUpgrade`](crate::account::AccountUpgrade) for how a transaction applies it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

    /// Returns the [`AccountCodeUpgrade`] that upgrades `old_code` to `new_code`.
    pub fn compute_diff(old_code: &AccountCode, new_code: &AccountCode) -> Self {
        let (old_auth, old_procedures) = split_auth_procedure(old_code);
        let (new_auth, new_procedures) = split_auth_procedure(new_code);

        Self {
            removed_procedures: old_procedures.difference(&new_procedures).copied().collect(),
            added_procedures: new_procedures.difference(&old_procedures).copied().collect(),
            new_auth_procedure: (new_auth != old_auth).then_some(new_auth),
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

    /// Returns `true` if the upgrade does not change the code.
    pub fn is_empty(&self) -> bool {
        self.removed_procedures.is_empty()
            && self.added_procedures.is_empty()
            && self.new_auth_procedure.is_none()
    }

    /// Returns the commitment to the upgrade, which `native_account::upgrade` takes as its
    /// `CODE_UPGRADE_COMMITMENT`.
    ///
    /// The commitment to an empty upgrade is the empty word. Otherwise, it is the hash in the
    /// [`ACCOUNT_CODE_UPGRADE_COMMITMENT_DOMAIN`] of the sequential hash of the removed procedure
    /// roots, the sequential hash of the added procedure roots, and the root of the new
    /// authentication procedure, or the empty word if the upgrade keeps the current one. The roots
    /// in each list are sorted in ascending order.
    pub fn commitment(&self) -> Word {
        if self.is_empty() {
            return Word::empty();
        }

        let removed_commitment =
            Hasher::hash_elements(&roots_as_elements(&self.removed_procedures));
        let added_commitment = Hasher::hash_elements(&roots_as_elements(&self.added_procedures));
        let new_auth_procedure = self.new_auth_procedure.map_or(Word::empty(), Word::from);

        let elements: Vec<Felt> = [removed_commitment, added_commitment, new_auth_procedure]
            .iter()
            .flat_map(Word::as_elements)
            .copied()
            .collect();

        Hasher::hash_elements_in_domain(&elements, ACCOUNT_CODE_UPGRADE_COMMITMENT_DOMAIN)
    }

    /// Returns the encoding of the upgrade as field elements:
    /// `[num_removed, num_added, 0, 0, NEW_AUTH_ROOT, [REMOVED_ROOT*], [ADDED_ROOT*]]`, where the
    /// roots in each list are sorted in ascending order and `NEW_AUTH_ROOT` is the empty word if
    /// the upgrade keeps the current authentication procedure.
    ///
    /// The encoding consists of whole words, so that it can also be carried as words, e.g. in note
    /// storage.
    pub fn to_elements(&self) -> Vec<Felt> {
        let mut elements = vec![
            Felt::from(self.removed_procedures.len() as u32),
            Felt::from(self.added_procedures.len() as u32),
            Felt::ZERO,
            Felt::ZERO,
        ];
        elements.extend(self.new_auth_procedure.map_or(Word::empty(), Word::from).as_elements());
        elements.extend(roots_as_elements(&self.removed_procedures));
        elements.extend(roots_as_elements(&self.added_procedures));
        elements
    }

    /// Returns the advice map entries that provide this upgrade to a transaction, which are none if
    /// the upgrade is empty.
    ///
    /// The only entry maps the [commitment](Self::commitment) to the
    /// [elements](Self::to_elements) of the upgrade.
    pub fn to_advice_map_entries(&self) -> Vec<(Word, Vec<Felt>)> {
        if self.is_empty() {
            return Vec::new();
        }

        vec![(self.commitment(), self.to_elements())]
    }

    /// Decodes an [`AccountCodeUpgrade`] from the elements produced by
    /// [`AccountCodeUpgrade::to_elements`].
    ///
    /// # Errors
    ///
    /// Returns an error if `elements` do not encode a valid upgrade.
    pub fn try_from_elements(elements: &[Felt]) -> Result<Self, AccountCodeUpgradeError> {
        let ([num_removed, num_added, padding @ ..], rest) = elements
            .split_first_chunk::<{ Word::NUM_ELEMENTS }>()
            .ok_or(AccountCodeUpgradeError::EncodedHeaderMissing)?;
        if *padding != [Felt::ZERO; 2] {
            return Err(AccountCodeUpgradeError::EncodedHeaderPaddingNotZero);
        }
        let (new_auth_procedure, roots) = rest
            .split_first_chunk::<{ Word::NUM_ELEMENTS }>()
            .ok_or(AccountCodeUpgradeError::EncodedHeaderMissing)?;

        let (roots, []) = roots.as_chunks::<{ Word::NUM_ELEMENTS }>() else {
            return Err(AccountCodeUpgradeError::EncodingNotWordAligned);
        };
        let roots: Vec<AccountProcedureRoot> = roots
            .iter()
            .map(|root| AccountProcedureRoot::from_raw(Word::from(*root)))
            .collect();
        let num_roots =
            |num_roots: &Felt| usize::try_from(num_roots.as_canonical_u64()).unwrap_or(usize::MAX);
        let (num_removed, num_added) = (num_roots(num_removed), num_roots(num_added));
        if num_removed.checked_add(num_added) != Some(roots.len()) {
            return Err(AccountCodeUpgradeError::EncodedRootCountMismatch);
        }
        let (removed_procedures, added_procedures) = roots.split_at(num_removed);

        let new_auth_procedure = Word::from(*new_auth_procedure);
        let new_auth_procedure = (!new_auth_procedure.is_empty())
            .then(|| AccountProcedureRoot::from_raw(new_auth_procedure));

        Self::new(
            into_sorted_set(removed_procedures.to_vec())?,
            into_sorted_set(added_procedures.to_vec())?,
            new_auth_procedure,
        )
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

/// Returns the set of `procedures`, which must be sorted in ascending order and unique.
fn into_sorted_set(
    procedures: Vec<AccountProcedureRoot>,
) -> Result<BTreeSet<AccountProcedureRoot>, AccountCodeUpgradeError> {
    if !procedures.is_sorted_by(|previous, next| previous < next) {
        return Err(AccountCodeUpgradeError::EncodedRootsNotSorted);
    }

    Ok(procedures.into_iter().collect())
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use assert_matches::assert_matches;
    use miden_core::advice::AdviceMap;

    use super::AccountCodeUpgrade;
    use crate::account::component::AccountComponentMetadata;
    use crate::account::{AccountCode, AccountComponent, AccountProcedureRoot};
    use crate::errors::AccountCodeUpgradeError;
    use crate::testing::add_component::AddComponent;
    use crate::testing::assembler::assemble_test_package;
    use crate::testing::noop_auth_component::NoopAuthComponent;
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
    /// procedures of the second code. The procedures that the first code lacks have code if the
    /// forest of the second code is provided and are external otherwise.
    #[rstest::rstest]
    #[case::add_procedures(AccountCode::mock(), add_code(NoopAuthComponent.into()))]
    #[case::remove_procedures(add_code(NoopAuthComponent.into()), AccountCode::mock())]
    #[case::replace_auth_procedure(
        add_code(NoopAuthComponent.into()),
        add_code(other_auth_component())
    )]
    fn compute_diff_results_in_new_code(
        #[case] current_code: AccountCode,
        #[case] new_code: AccountCode,
        #[values(false, true)] provides_new_code: bool,
    ) -> anyhow::Result<()> {
        let upgrade = AccountCodeUpgrade::compute_diff(&current_code, &new_code);
        let procedure_forests = if provides_new_code {
            vec![new_code.mast()]
        } else {
            Vec::new()
        };

        let upgraded_code = current_code.apply_upgrade(&upgrade, &procedure_forests)?;

        assert_eq!(upgraded_code.procedures(), new_code.procedures());
        assert_eq!(upgraded_code.commitment(), new_code.commitment());

        let mast = upgraded_code.mast();
        for procedure in upgraded_code.procedures() {
            let node_id = mast
                .find_procedure_root(procedure.as_word())
                .expect("upgraded procedure should be a root of the upgraded code");
            let has_code = current_code.procedures().contains(procedure) || provides_new_code;
            assert_eq!(!mast[node_id].is_external(), has_code);
        }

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

    #[test]
    fn empty_upgrade_has_empty_commitment_and_no_advice() {
        let code = AccountCode::mock();
        let upgrade = AccountCodeUpgrade::compute_diff(&code, &code);

        assert!(upgrade.is_empty());
        assert_eq!(upgrade, AccountCodeUpgrade::default());
        assert_eq!(upgrade.commitment(), Word::empty());
        assert!(upgrade.to_advice_map_entries().is_empty());
    }

    /// Elements that do not encode an upgrade in the layout of
    /// [`AccountCodeUpgrade::to_elements`] are rejected.
    #[rstest::rstest]
    #[case::too_few_roots([2, 1, 0, 0], &[1, 2], |err: &AccountCodeUpgradeError| {
        matches!(err, AccountCodeUpgradeError::EncodedRootCountMismatch)
    })]
    #[case::too_many_roots([1, 0, 0, 0], &[1, 2], |err: &AccountCodeUpgradeError| {
        matches!(err, AccountCodeUpgradeError::EncodedRootCountMismatch)
    })]
    #[case::non_zero_padding([1, 0, 1, 0], &[1], |err: &AccountCodeUpgradeError| {
        matches!(err, AccountCodeUpgradeError::EncodedHeaderPaddingNotZero)
    })]
    #[case::unsorted_roots([2, 0, 0, 0], &[2, 1], |err: &AccountCodeUpgradeError| {
        matches!(err, AccountCodeUpgradeError::EncodedRootsNotSorted)
    })]
    #[case::removed_and_added_root([1, 1, 0, 0], &[1, 1], |err: &AccountCodeUpgradeError| {
        matches!(err, AccountCodeUpgradeError::ProcedureRemovedAndAdded(_))
    })]
    fn try_from_elements_rejects_malformed_elements(
        #[case] header: [u32; 4],
        #[case] roots: &[u32],
        #[case] is_expected_error: fn(&AccountCodeUpgradeError) -> bool,
    ) {
        let elements: Vec<Felt> = header
            .into_iter()
            .map(Felt::from)
            .chain(Word::empty())
            .chain(roots.iter().flat_map(|seed| Word::from([*seed, 0, 0, 0])))
            .collect();

        let result = AccountCodeUpgrade::try_from_elements(&elements);

        assert!(result.as_ref().is_err_and(is_expected_error), "unexpected result: {result:?}");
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
    #[rstest::rstest]
    #[case::removed_procedure_not_in_code(
        AccountCodeUpgrade::compute_diff(&AccountCode::mock(), &add_code(NoopAuthComponent.into())),
        |err: &AccountCodeUpgradeError| {
            matches!(err, AccountCodeUpgradeError::RemovedProcedureNotInCode(_))
        },
    )]
    #[case::added_procedure_already_in_code(
        AccountCodeUpgrade::new(
            BTreeSet::new(),
            non_auth_procedures(&add_code(NoopAuthComponent.into())),
            None,
        )?,
        |err: &AccountCodeUpgradeError| {
            matches!(err, AccountCodeUpgradeError::AddedProcedureAlreadyInCode(_))
        },
    )]
    #[case::invalid_upgraded_code(
        AccountCodeUpgrade::new(
            non_auth_procedures(&add_code(NoopAuthComponent.into())),
            BTreeSet::new(),
            None,
        )?,
        |err: &AccountCodeUpgradeError| {
            matches!(err, AccountCodeUpgradeError::InvalidUpgradedCode(_))
        },
    )]
    fn apply_upgrade_rejects_invalid_upgrade(
        #[case] upgrade: AccountCodeUpgrade,
        #[case] is_expected_error: fn(&AccountCodeUpgradeError) -> bool,
    ) -> anyhow::Result<()> {
        let result = add_code(NoopAuthComponent.into()).apply_upgrade(&upgrade, &[]);

        assert!(result.as_ref().is_err_and(is_expected_error), "unexpected result: {result:?}");

        Ok(())
    }

    /// An upgrade that swaps the authentication procedure with another procedure of the code keeps
    /// the code of both procedures.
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
        let mast = upgraded_code.mast();
        for procedure in [procedure, auth_procedure] {
            let node_id = mast.find_procedure_root(procedure.as_word());
            assert!(node_id.is_some_and(|node_id| !mast[node_id].is_external()));
        }

        Ok(())
    }

    /// The advice map entries of the provided forests override the entries of the current code
    /// with the same key.
    #[test]
    fn apply_upgrade_overrides_advice_map_entries_of_current_code() -> anyhow::Result<()> {
        let key = Word::from([1, 2, 3, 4u32]);
        let with_advice_value = |code: AccountCode, value: u32| {
            let advice_map = AdviceMap::from_iter([(key, vec![Felt::from(value)])]);
            let mast = (*code.mast()).clone().with_advice_map(advice_map);
            AccountCode::from_parts(Arc::new(mast), code.procedures().to_vec())
        };
        let current_code = with_advice_value(AccountCode::mock(), 1)?;
        let new_code = with_advice_value(add_code(NoopAuthComponent.into()), 2)?;
        let upgrade = AccountCodeUpgrade::from_code_diff(&current_code, &new_code);

        let upgraded_code = current_code.apply_upgrade(&upgrade, &[new_code.mast()])?;

        let value = upgraded_code.mast().advice_map().get(&key).map(|value| value.to_vec());
        assert_eq!(value, Some(vec![Felt::from(2u32)]));

        Ok(())
    }
}
