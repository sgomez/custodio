//! `SetKeyPolicy` and `KeyPolicy`: the confirmation policy of one of the caller's keys.
//!
//! Reading asks no polkit. Setting a key to `15s` asks once under its own action; setting it to `always`
//! asks nothing, and the policy it already has changes nothing and leaves no entry. Changes run under the
//! lock a delete of the same owner and id takes.

use super::{Custodio, check_id};
use crate::audit::{KeyId, OperationEntry, PolicyOutcome};
use crate::credentials::CallerCredentials;
use crate::dialog::message::Operation;
use crate::error::ServiceError;
use crate::polkit::{AuthError, Authorizer, POLICY_ACTION_ID};
use crate::store::{Policy, StoreError};

/// The arguments of `SetKeyPolicy`: the id, then the policy string.
///
/// # Errors
/// [`ServiceError::InvalidArgs`] for a bad id or a policy that is not `always` or `15s`.
pub fn parse_policy_request(id: &str, policy: &str) -> Result<Policy, ServiceError> {
    check_id(id).map_err(|_| ServiceError::InvalidArgs)?;
    Policy::from_wire(policy).ok_or(ServiceError::InvalidArgs)
}

impl<A: Authorizer + Sync, C: CallerCredentials + Sync> Custodio<A, C> {
    /// The policy of the caller's key `id`, as the stored record has it. Asks no polkit.
    ///
    /// # Errors
    /// `InvalidArgs` for a bad id, `AuthorizationUnavailable` for an unknown caller, `NoSuchKey` for a
    /// key that is not the caller's or is being deleted, `Internal` if the record cannot be read.
    pub async fn key_policy_call(
        &self,
        sender: Option<&str>,
        id: &str,
    ) -> Result<String, ServiceError> {
        check_id(id).map_err(|_| ServiceError::InvalidArgs)?;
        let owner = self.owner(sender).await?;
        Ok(self.policy_of(owner, id)?.wire().to_owned())
    }

    /// The policy of the record, `NoSuchKey` for a key that is missing or being deleted.
    fn policy_of(&self, owner: u32, id: &str) -> Result<Policy, ServiceError> {
        if self.deletes.is_unusable(owner, id) {
            return Err(ServiceError::NoSuchKey);
        }
        match self.store.get(owner, id) {
            Ok(record) => Ok(record.policy()),
            // A key of the earlier format is not listed and cannot be used: it is not there.
            Err(StoreError::NotFound | StoreError::Legacy) => Err(ServiceError::NoSuchKey),
            Err(e) => Err(ServiceError::from(&e)),
        }
    }

    /// `SetKeyPolicy`: arguments, caller, the caller's key (no dialog before this), then the rules of
    /// the module. A change leaves its entry (old and new policy) before the policy is stored; if the
    /// entry cannot be submitted nothing is stored.
    ///
    /// # Errors
    /// The errors of [`Self::key_policy_call`], `PolkitDenied` for a refused change to `15s`,
    /// `AuthorizationUnavailable` if polkit cannot be asked, `AuditUnavailable` if the entry cannot be
    /// submitted, `Internal` if the policy cannot be stored.
    pub async fn set_key_policy_call(
        &self,
        sender: Option<&str>,
        id: &str,
        policy: &str,
    ) -> Result<(), ServiceError> {
        let new = parse_policy_request(id, policy)?;
        let key_id = KeyId::new(id).map_err(|_| ServiceError::AuditUnavailable)?;
        let known = self.known_caller(sender).await;
        let Some((sender, caller, pidfd, label)) = known else {
            return Err(ServiceError::AuthorizationUnavailable);
        };
        let owner = caller.uid;
        let _one_at_a_time = self.deletes.lock_key(owner, id).await;
        let old = self.policy_of(owner, id)?;
        if old == new {
            return Ok(());
        }
        let who = self.who((&pidfd, &label), owner).await;
        let entry = |outcome| {
            OperationEntry::change_policy(outcome, Some(caller), key_id.clone(), old, new)
                .with_app_id(who.app_id.clone())
        };
        if new == Policy::Fifteen {
            let details = who.details(Operation::ChangeTo15s, id);
            match self
                .authorizer
                .authorize(sender, POLICY_ACTION_ID, &details)
                .await
            {
                Ok(()) => {}
                Err(AuthError::Denied) => {
                    self.submit(entry(PolicyOutcome::Denied)).await?;
                    return Err(ServiceError::PolkitDenied);
                }
                Err(AuthError::BadSender | AuthError::Unavailable(_)) => {
                    self.submit(entry(PolicyOutcome::AuthorizationUnavailable))
                        .await?;
                    return Err(ServiceError::AuthorizationUnavailable);
                }
            }
        }
        self.submit(entry(PolicyOutcome::Changed)).await?;
        self.store
            .set_policy(owner, id, new)
            .map_err(|e| match e {
                StoreError::NotFound => ServiceError::NoSuchKey,
                _ => ServiceError::Internal,
            })
            .map(|_| ())
    }
}
