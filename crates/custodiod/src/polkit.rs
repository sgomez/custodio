//! polkit authorization. Every signature asks polkit; nothing is cached.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::os::fd::BorrowedFd;
use std::pin::Pin;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::retry_on_intr;

use zbus::names::UniqueName;

use crate::dialog::message::Details;
use zbus::{Connection, Message};
use zbus::{Fd, Variant};

/// polkit action that guards every signature.
pub const ACTION_ID: &str = "com.rfirma.custodio.sign";
/// polkit action that guards every `SignBatch`: one question for the whole list.
pub const BATCH_ACTION_ID: &str = "com.rfirma.custodio.sign-batch";
/// polkit action that guards every import of a `.p12`.
pub const IMPORT_ACTION_ID: &str = "com.rfirma.custodio.import-certificate";
/// polkit action that guards every deletion of a key.
pub const DELETE_ACTION_ID: &str = "com.rfirma.custodio.delete-certificate";
/// polkit action that guards every replacement of a key.
pub const REPLACE_ACTION_ID: &str = "com.rfirma.custodio.replace-certificate";
/// polkit action that guards every change of a key's policy to `15s`.
pub const POLICY_ACTION_ID: &str = "com.rfirma.custodio.change-policy";

const POLKIT_NAME: &str = "org.freedesktop.PolicyKit1";
const POLKIT_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const POLKIT_INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";

/// `CheckAuthorizationFlags::AllowUserInteraction`.
const ALLOW_USER_INTERACTION: u32 = 1;

/// Why a call was not authorized.
#[derive(Debug)]
pub enum AuthError {
    /// The sender is not a unique D-Bus name such as `:1.42`.
    BadSender,
    /// polkit answered and refused (or needs an authentication it was not allowed to ask for).
    Denied,
    /// polkit could not be asked or its answer was not understood. Treated as a refusal.
    Unavailable(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadSender => f.write_str("sender is not a unique bus name"),
            Self::Denied => f.write_str("not authorized"),
            Self::Unavailable(why) => write!(f, "polkit unavailable: {why}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Decides whether the D-Bus sender may make one call under a polkit action. Tests use fakes.
pub trait Authorizer {
    /// Returns `Ok(())` only if the person approved this one call under `action`.
    fn authorize(
        &self,
        sender: &str,
        action: &str,
        details: &Details,
    ) -> impl Future<Output = Result<(), AuthError>> + Send;
}

/// Real polkit on the system bus (or any bus given to [`PolkitAuthorizer::new`]).
#[derive(Debug, Clone)]
pub struct PolkitAuthorizer {
    connection: Connection,
}

impl PolkitAuthorizer {
    #[must_use]
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }
}

/// Arguments of `CheckAuthorization`: subject, action, details, flags, cancellation id.
type Request<'a> = (
    (&'static str, HashMap<&'static str, Variant<'a>>),
    &'a str,
    HashMap<&'static str, &'a str>,
    u32,
    &'static str,
);

/// Builds the `CheckAuthorization` arguments for the sender: a `system-bus-name` subject, so
/// polkit resolves the caller itself, and `AllowUserInteraction`.
fn request<'a>(
    sender: &'a str,
    action: &'a str,
    details: &'a Details,
) -> Result<Request<'a>, AuthError> {
    // `UniqueName` also accepts some well-known-looking names, so require the `:` explicitly.
    if !sender.starts_with(':') || UniqueName::try_from(sender).is_err() {
        return Err(AuthError::BadSender);
    }
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Variant::from(sender))]),
    );
    Ok((
        subject,
        action,
        detail_map(details),
        ALLOW_USER_INTERACTION,
        "",
    ))
}

/// The details of a question as polkit takes them: the message, the gettext domain and the cleaned values.
fn detail_map(details: &Details) -> HashMap<&'static str, &str> {
    details.0.iter().map(|(k, v)| (*k, v.as_str())).collect()
}

/// Reads the `(is_authorized, is_challenge, details)` reply. Only a plain "authorized" passes.
fn interpret(reply: &Message) -> Result<(), AuthError> {
    let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) = reply
        .body()
        .deserialize()
        .map_err(|e| AuthError::Unavailable(e.to_string()))?;
    if authorized {
        Ok(())
    } else {
        Err(AuthError::Denied)
    }
}

impl Authorizer for PolkitAuthorizer {
    async fn authorize(
        &self,
        sender: &str,
        action: &str,
        details: &Details,
    ) -> Result<(), AuthError> {
        let body = request(sender, action, details)?;
        let reply = self
            .connection
            .call_method(
                Some(POLKIT_NAME),
                POLKIT_PATH,
                Some(POLKIT_INTERFACE),
                "CheckAuthorization",
                &body,
            )
            .await
            .map_err(|e| AuthError::Unavailable(e.to_string()))?;
        interpret(&reply)
    }
}

/// A boxed future, so the process authorizer can be held as a trait object.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Decides whether the process behind a pidfd, running as `uid`, may make one call under a polkit action. The
/// subject is the process itself (`unix-process` with `pidfd` and `uid`); no bus name, no pid, no start time.
pub trait ProcessAuthorizer: Send + Sync {
    /// Returns `Ok(())` only if the person approved this one call under `action`.
    fn authorize_process<'a>(
        &'a self,
        pidfd: BorrowedFd<'a>,
        uid: u32,
        action: &'a str,
        details: &'a Details,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// `CheckAuthorization` arguments for a `unix-process` subject. Every error of polkit, a polkit that does not know
/// the `pidfd` key included, ends in [`AuthError::Unavailable`]: there is no retry with another subject.
fn process_request<'a>(
    pidfd: BorrowedFd<'a>,
    uid: i32,
    action: &'a str,
    details: &'a Details,
) -> Request<'a> {
    let subject = (
        "unix-process",
        HashMap::from([
            ("pidfd", Variant::from(Fd::from(pidfd))),
            // polkit reads `uid` as an int32 and ignores any other type
            ("uid", Variant::from(uid)),
        ]),
    );
    (
        subject,
        action,
        detail_map(details),
        ALLOW_USER_INTERACTION,
        "",
    )
}

impl ProcessAuthorizer for PolkitAuthorizer {
    fn authorize_process<'a>(
        &'a self,
        pidfd: BorrowedFd<'a>,
        uid: u32,
        action: &'a str,
        details: &'a Details,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            // a uid polkit cannot name is not asked about: fail closed
            let uid = i32::try_from(uid)
                .map_err(|_| AuthError::Unavailable("the uid is out of range".to_owned()))?;
            let body = process_request(pidfd, uid, action, details);
            let reply = self
                .connection
                .call_method(
                    Some(POLKIT_NAME),
                    POLKIT_PATH,
                    Some(POLKIT_INTERFACE),
                    "CheckAuthorization",
                    &body,
                )
                .await
                .map_err(|e| AuthError::Unavailable(e.to_string()))?;
            interpret(&reply)
        })
    }
}

/// Whether the process behind `pidfd` has exited: a pidfd becomes readable then. An unreadable state counts as
/// exited, so the answer errs towards refusing.
#[must_use]
pub fn process_has_exited(pidfd: BorrowedFd<'_>) -> bool {
    let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Only "nothing is ready" means the process is still there.
    !matches!(retry_on_intr(|| poll(&mut fds, Some(&zero))), Ok(0))
}

#[cfg(test)]
mod tests;
