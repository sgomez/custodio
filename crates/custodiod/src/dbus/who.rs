//! What a request knows about its caller: the app-id case for the journal and the program for the polkit dialog.

use std::os::fd::{AsFd, OwnedFd};
use std::time::Instant;

use super::Custodio;
use crate::app_id::AppIdOutcome;
use crate::credentials::CallerCredentials;
use crate::dialog::clean;
use crate::dialog::message::{Details, Operation, Program, details};
use crate::polkit::Authorizer;

/// What a request knows about its caller for the journal and for the dialog.
pub(crate) struct Who {
    pub(crate) app_id: AppIdOutcome,
    pub(crate) program: Program,
}

impl Who {
    /// The polkit details of `operation` on the key `id` (`None` for an operation without a key), for this caller.
    pub(crate) fn details(
        &self,
        operation: fn(Option<clean::KeyId>) -> Operation,
        id: &str,
    ) -> Details {
        details(&self.program, &operation(clean::key_id(id)))
    }

    /// The polkit details of a `SignBatch` of `count` signatures with key `id`.
    pub(crate) fn batch_details(
        &self,
        id: &str,
        count: usize,
        title: Option<clean::Title>,
    ) -> Details {
        let operation = Operation::SignBatch {
            key: clean::key_id(id),
            count: u32::try_from(count).unwrap_or(u32::MAX),
            title,
        };
        details(&self.program, &operation)
    }

    /// The polkit details of the import of a `.p12`, which names no key.
    pub(crate) fn import_details(&self) -> Details {
        details(&self.program, &Operation::ImportP12)
    }
}

impl<A: Authorizer + Sync, C: CallerCredentials + Sync> Custodio<A, C> {
    /// The app-id case and the program of a caller, asked once per call. A caller with no pinned process is
    /// unknown. Identification never fails the call.
    pub(super) async fn who(&self, known: (&Option<OwnedFd>, &Option<Vec<u8>>), uid: u32) -> Who {
        let (pidfd, label) = known;
        let start = Instant::now();
        let app_id = self.app_id_of(pidfd.as_ref(), uid).await;
        let program = match pidfd {
            Some(pidfd) => {
                self.programs
                    .identify_after(pidfd.as_fd(), label.as_deref(), app_id.clone(), start)
                    .await
            }
            None => Program::Unknown,
        };
        Who { app_id, program }
    }
}
