use alloc::vec::Vec;

use miden_protocol::account::AccountCodeUpgrade;
use miden_protocol::errors::NoteError;
use miden_protocol::note::{NoteAttachment, NoteAttachmentScheme, NoteAttachments};
use miden_protocol::utils::FeltSliceExt;
use miden_protocol::utils::serde::DeserializationError;
use miden_protocol::{Felt, Word};

use crate::note::StandardNoteAttachment;

// ACCOUNT CODE UPGRADE ATTACHMENT
// ================================================================================================

/// The zeros that pad the encoding of an [`AccountCodeUpgrade`], whose length is always two more
/// than a multiple of the word size, to whole words.
const CODE_UPGRADE_PADDING: [Felt; 2] = [Felt::ZERO; 2];

/// Carries an [`AccountCodeUpgrade`] in the attachments of a note, so that a transaction consuming
/// the note can apply it to the code of an account.
///
/// The encoding of [`AccountCodeUpgrade::to_elements`], which is also the value of the upgrade's
/// advice map entry, is padded with two zeros to whole words and split into chunks of at most
/// [`NoteAttachment::MAX_NUM_WORDS`] words, one [`NoteAttachment`] per chunk. An upgrade that is
/// too large for a single attachment can thus still be carried by a note, within the limits of
/// [`NoteAttachments`]. The chunks are joined in the order in which they appear in the note's
/// attachments, which the note commits to.
///
/// The [`UpgradeNote`](crate::note::UpgradeNote) script joins the chunks and inserts the upgrade
/// without the padding into the advice map under its [commitment](AccountCodeUpgrade::commitment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCodeUpgradeAttachment {
    code_upgrade: AccountCodeUpgrade,
}

impl AccountCodeUpgradeAttachment {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// The standardized scheme of [`AccountCodeUpgradeAttachment`] chunks.
    pub const ATTACHMENT_SCHEME: NoteAttachmentScheme =
        StandardNoteAttachment::AccountCodeUpgrade.attachment_scheme();

    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Returns a new [`AccountCodeUpgradeAttachment`] that carries `code_upgrade`.
    pub fn new(code_upgrade: AccountCodeUpgrade) -> Self {
        Self { code_upgrade }
    }

    /// Decodes the [`AccountCodeUpgradeAttachment`] from the chunks among `attachments`.
    ///
    /// Attachments of other schemes are ignored.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `attachments` do not contain any chunk.
    /// - the joined chunks do not encode a valid account code upgrade.
    pub fn try_from_attachments(
        attachments: &NoteAttachments,
    ) -> Result<Self, AccountCodeUpgradeAttachmentError> {
        Self::from_chunks(attachments.iter())
    }

    /// Ensures `attachments` carry the chunks of `code_upgrade`, appending them if none are
    /// present.
    ///
    /// This lets the caller supply the chunks themselves, e.g. to place them among their other
    /// attachments in their own order.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the chunks in `attachments` do not decode or carry an upgrade other than `code_upgrade`.
    /// - no chunk is present and the chunks of `code_upgrade` cannot be built.
    pub(crate) fn ensure_presence(
        attachments: &mut Vec<NoteAttachment>,
        code_upgrade: AccountCodeUpgrade,
    ) -> Result<(), NoteError> {
        let is_present = Self::validate_code_upgrade(attachments, code_upgrade.commitment())
            .map_err(|err| {
                NoteError::other_with_source("attached account code upgrade is invalid", err)
            })?;

        if !is_present {
            attachments.extend(Self::new(code_upgrade).to_attachments()?);
        }

        Ok(())
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns a reference to the carried code upgrade.
    pub fn code_upgrade(&self) -> &AccountCodeUpgrade {
        &self.code_upgrade
    }

    /// Consumes self and returns the carried code upgrade.
    pub fn into_code_upgrade(self) -> AccountCodeUpgrade {
        self.code_upgrade
    }

    /// Returns the chunks of the carried code upgrade as note attachments.
    ///
    /// # Errors
    ///
    /// Returns an error if a chunk cannot be converted into a note attachment.
    pub fn to_attachments(&self) -> Result<Vec<NoteAttachment>, NoteError> {
        let mut elements = self.code_upgrade.to_elements();
        elements.extend(CODE_UPGRADE_PADDING);
        let words = elements
            .to_words()
            .expect("the code upgrade encoding should be padded to whole words");

        words
            .chunks(usize::from(NoteAttachment::MAX_NUM_WORDS))
            .map(|chunk| NoteAttachment::with_words(Self::ATTACHMENT_SCHEME, chunk.to_vec()))
            .collect()
    }

    // HELPERS
    // --------------------------------------------------------------------------------------------

    /// Decodes the [`AccountCodeUpgradeAttachment`] from the chunks among `attachments`, see
    /// [`Self::try_from_attachments`].
    fn from_chunks<'attachment>(
        attachments: impl IntoIterator<Item = &'attachment NoteAttachment>,
    ) -> Result<Self, AccountCodeUpgradeAttachmentError> {
        let elements: Vec<Felt> = attachments
            .into_iter()
            .filter(|attachment| attachment.attachment_scheme() == Self::ATTACHMENT_SCHEME)
            .flat_map(|attachment| attachment.as_elements().iter().copied())
            .collect();

        if elements.is_empty() {
            return Err(AccountCodeUpgradeAttachmentError::MissingCodeAttachment);
        }

        AccountCodeUpgrade::try_from_elements(
            elements.strip_suffix(&CODE_UPGRADE_PADDING).unwrap_or(&elements),
        )
        .map(Self::new)
        .map_err(AccountCodeUpgradeAttachmentError::DecodeCodeUpgrade)
    }

    /// Validates the chunks among `attachments` against `code_upgrades_commitment`, returning
    /// whether any chunk is present.
    ///
    /// # Errors
    ///
    /// Returns an error if the chunks do not decode or carry an upgrade with another commitment.
    fn validate_code_upgrade(
        attachments: &[NoteAttachment],
        code_upgrades_commitment: Word,
    ) -> Result<bool, AccountCodeUpgradeAttachmentError> {
        match Self::from_chunks(attachments) {
            Ok(attachment) => {
                let actual = attachment.code_upgrade.commitment();
                if actual != code_upgrades_commitment {
                    return Err(AccountCodeUpgradeAttachmentError::CodeUpgradeCommitmentMismatch {
                        expected: code_upgrades_commitment,
                        actual,
                    });
                }

                Ok(true)
            },
            Err(AccountCodeUpgradeAttachmentError::MissingCodeAttachment) => Ok(false),
            Err(err) => Err(err),
        }
    }
}

// ACCOUNT CODE UPGRADE ATTACHMENT ERROR
// ================================================================================================

/// Errors that can occur when decoding or validating an [`AccountCodeUpgradeAttachment`] from note
/// attachments.
#[derive(Debug, thiserror::Error)]
pub enum AccountCodeUpgradeAttachmentError {
    #[error(
        "note attachments do not contain an attachment of scheme {scheme}",
        scheme = AccountCodeUpgradeAttachment::ATTACHMENT_SCHEME
    )]
    MissingCodeAttachment,
    #[error("failed to decode the account code upgrade of the attachments")]
    DecodeCodeUpgrade(#[source] DeserializationError),
    #[error("attached account code upgrade {actual} does not match expected upgrade {expected}")]
    CodeUpgradeCommitmentMismatch { expected: Word, actual: Word },
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use assert_matches::assert_matches;
    use miden_protocol::Word;
    use miden_protocol::account::{AccountCodeUpgrade, AccountProcedureRoot};
    use miden_protocol::errors::NoteError;
    use miden_protocol::note::{NoteAttachment, NoteAttachmentScheme, NoteAttachments};

    use super::{
        AccountCodeUpgradeAttachment,
        AccountCodeUpgradeAttachmentError,
        CODE_UPGRADE_PADDING,
    };

    /// Returns an attachment carrying a code upgrade that removes `num_procedures` procedures and
    /// adds `num_procedures` other procedures.
    fn code_upgrade_attachment(num_procedures: u32) -> AccountCodeUpgradeAttachment {
        let procedure_roots = |kind: u32, num_roots: u32| {
            (0..num_roots)
                .map(|idx| AccountProcedureRoot::from_raw(Word::from([idx, kind, 0, 0])))
                .collect()
        };
        let code_upgrade = AccountCodeUpgrade::new(
            procedure_roots(0, num_procedures),
            procedure_roots(1, num_procedures),
            None,
        )
        .unwrap();

        AccountCodeUpgradeAttachment::new(code_upgrade)
    }

    /// The chunks carry the upgrade's advice map entry and decode back to the same upgrade.
    #[rstest::rstest]
    #[case::single_chunk(1, 1)]
    #[case::two_chunks(200, 2)]
    fn attachments_roundtrip(
        #[case] num_procedures: u32,
        #[case] expected_num_chunks: usize,
    ) -> anyhow::Result<()> {
        let attachment = code_upgrade_attachment(num_procedures);

        let chunks = attachment.to_attachments()?;
        assert_eq!(chunks.len(), expected_num_chunks);

        let (_, advice_map_value) = attachment.code_upgrade().to_advice_map_entry();
        let chunk_elements: Vec<_> =
            chunks.iter().flat_map(|chunk| chunk.as_elements().iter().copied()).collect();
        assert_eq!(
            chunk_elements.strip_suffix(&CODE_UPGRADE_PADDING),
            Some(advice_map_value.as_slice())
        );

        let note_attachments = NoteAttachments::new(chunks)?;
        assert_eq!(
            AccountCodeUpgradeAttachment::try_from_attachments(&note_attachments)?,
            attachment
        );

        Ok(())
    }

    #[test]
    fn attachments_without_chunk_are_rejected() -> anyhow::Result<()> {
        let other_attachment =
            NoteAttachment::with_word(NoteAttachmentScheme::new(64)?, Word::empty());
        let note_attachments = NoteAttachments::new(vec![other_attachment])?;

        assert_matches!(
            AccountCodeUpgradeAttachment::try_from_attachments(&note_attachments),
            Err(AccountCodeUpgradeAttachmentError::MissingCodeAttachment)
        );

        Ok(())
    }

    /// Caller-supplied chunks of the same upgrade are kept in their position, and no duplicate
    /// chunks are appended.
    #[test]
    fn ensure_presence_keeps_matching_chunks() -> anyhow::Result<()> {
        let attachment = code_upgrade_attachment(200);
        let unrelated =
            NoteAttachment::with_word(NoteAttachmentScheme::new(64)?, Word::from([7u32, 0, 0, 0]));
        let mut attachments = attachment.to_attachments()?;
        attachments.push(unrelated);
        let supplied = attachments.clone();

        AccountCodeUpgradeAttachment::ensure_presence(
            &mut attachments,
            attachment.code_upgrade().clone(),
        )?;

        assert_eq!(attachments, supplied);

        Ok(())
    }

    /// Caller-supplied chunks of another upgrade are rejected instead of being silently shadowed by
    /// the chunks of the expected upgrade.
    #[test]
    fn ensure_presence_rejects_other_code_upgrade() -> anyhow::Result<()> {
        let attachment = code_upgrade_attachment(1);
        let other_attachment = code_upgrade_attachment(2);
        let mut attachments = other_attachment.to_attachments()?;

        let result = AccountCodeUpgradeAttachment::ensure_presence(
            &mut attachments,
            attachment.code_upgrade().clone(),
        );

        assert_matches!(result, Err(NoteError::Other { source: Some(source), .. })
            if matches!(
                source.downcast_ref::<AccountCodeUpgradeAttachmentError>(),
                Some(AccountCodeUpgradeAttachmentError::CodeUpgradeCommitmentMismatch { expected, actual })
                    if *expected == attachment.code_upgrade().commitment()
                        && *actual == other_attachment.code_upgrade().commitment()
            )
        );

        Ok(())
    }

    /// The appended chunks are placed after the caller's attachments, leaving their order intact.
    #[test]
    fn ensure_presence_appends_missing_chunks() -> anyhow::Result<()> {
        let attachment = code_upgrade_attachment(200);
        let unrelated =
            NoteAttachment::with_word(NoteAttachmentScheme::new(64)?, Word::from([7u32, 0, 0, 0]));
        let mut attachments = vec![unrelated.clone()];

        AccountCodeUpgradeAttachment::ensure_presence(
            &mut attachments,
            attachment.code_upgrade().clone(),
        )?;

        let mut expected = vec![unrelated];
        expected.extend(attachment.to_attachments()?);
        assert_eq!(attachments, expected);

        Ok(())
    }
}
