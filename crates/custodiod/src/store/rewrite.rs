//! Rewriting a stored record in place: the policy of a key.

use std::fs;
use std::io;

use super::files::{sync_dir, tmp_path, write_synced};
use super::{KeyStore, Policy, Record, RecordError, StoreError, valid_key_id};

impl KeyStore {
    /// Sets the policy of the existing record `owner` stored under `id`, atomically as
    /// [`Self::replace_certificate`] does (the key, kind and certificate unchanged). Gives back the
    /// policy the record had.
    ///
    /// # Errors
    /// As [`Self::replace_certificate`], without the certificate checks.
    pub fn set_policy(&self, owner: u32, id: &str, policy: Policy) -> Result<Policy, StoreError> {
        let old = self.rewrite(
            owner,
            id,
            |old| Ok(old.clone().with_policy(policy)),
            || Ok(()),
        )?;
        Ok(old.policy())
    }

    /// Reads the record under the area lock, writes `change(old)` to a temporary file, renames it over
    /// the record and syncs the directory. Gives back the old record.
    pub(super) fn rewrite(
        &self,
        owner: u32,
        id: &str,
        change: impl FnOnce(&Record) -> Result<Record, RecordError>,
        before_rename: impl FnOnce() -> io::Result<()>,
    ) -> Result<Record, StoreError> {
        if !valid_key_id(id) {
            return Err(StoreError::InvalidId);
        }
        let area = self.existing_area(owner)?.ok_or(StoreError::NotFound)?;
        let _lock = Self::lock_area(&area)?;
        // `get` refuses what is not a plain file of the service uid, so `rename` below only ever
        // replaces a file this store wrote.
        let old = self.get(owner, id)?;
        let data = change(&old)
            .and_then(|new| new.encode())
            .map_err(StoreError::Record)?;
        let tmp = tmp_path(&area);
        let result = write_synced(&tmp, &data)
            .and_then(|()| before_rename())
            .and_then(|()| fs::rename(&tmp, area.join(id)));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result?;
        sync_dir(&area)?;
        Ok(old)
    }
}
