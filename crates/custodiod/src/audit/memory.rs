//! Test doubles for [`AuditSink`].

use std::io;
use std::sync::{Mutex, PoisonError};

use super::{AuditError, AuditSink, Entry, OperationEntry};
use crate::storage::StateStorage;
use crate::store::PolicyFault;

/// Stores every entry it is given.
#[derive(Debug, Default)]
pub struct MemorySink {
    entries: Mutex<Vec<Entry>>,
    operations: Mutex<Vec<OperationEntry>>,
    storage: Mutex<Vec<StateStorage>>,
    policy_fallbacks: Mutex<Vec<(u32, String, PolicyFault)>>,
}

impl MemorySink {
    /// The entries recorded so far, in order.
    #[must_use]
    pub fn entries(&self) -> Vec<Entry> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl MemorySink {
    /// The import, delete and replace certificate entries recorded so far, in order.
    #[must_use]
    pub fn operation_entries(&self) -> Vec<OperationEntry> {
        self.operations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl MemorySink {
    /// The state-directory storage results recorded so far, in order.
    #[must_use]
    pub fn state_storage(&self) -> Vec<StateStorage> {
        self.storage
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl MemorySink {
    /// The policy fallbacks recorded so far, in order: owner, key id and why.
    #[must_use]
    pub fn policy_fallbacks(&self) -> Vec<(u32, String, PolicyFault)> {
        self.policy_fallbacks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl AuditSink for MemorySink {
    fn record_policy_fallback(
        &self,
        owner: u32,
        key_id: &str,
        fault: PolicyFault,
    ) -> Result<(), AuditError> {
        self.policy_fallbacks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((owner, key_id.to_owned(), fault));
        Ok(())
    }

    fn record_state_storage(&self, storage: StateStorage) -> Result<(), AuditError> {
        self.storage
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(storage);
        Ok(())
    }

    fn record_operation(&self, entry: &OperationEntry) -> Result<(), AuditError> {
        self.operations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry.clone());
        Ok(())
    }

    fn record(&self, entry: &Entry) -> Result<(), AuditError> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry.clone());
        Ok(())
    }
}

/// Always fails.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailingSink;

impl AuditSink for FailingSink {
    fn record(&self, _entry: &Entry) -> Result<(), AuditError> {
        Err(AuditError::Io(io::ErrorKind::Other))
    }

    fn record_operation(&self, _entry: &OperationEntry) -> Result<(), AuditError> {
        Err(AuditError::Io(io::ErrorKind::Other))
    }
}
