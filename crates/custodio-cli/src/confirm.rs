//! `custodio confirm <id> 15s|always`, and the second step of `custodio import --confirm=15s`.
//!
//! The policy is set by the service's `SetKeyPolicy`, which asks polkit: the dialog is the consent,
//! this command asks nothing of its own. Before it asks for `15s` it says what that costs.

use std::fmt;
use std::io::Write;

use custodio_client::{POLICY_15S, POLICY_ALWAYS};

use crate::cert_text::escape;
use crate::failure::ServiceFailure;
use crate::report::{self, Line, State};

/// What a key does when something asks it to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Every signature asks polkit.
    Always,
    /// An approval is remembered for 15 seconds.
    FifteenSeconds,
}

impl Policy {
    /// The word on the command line and on the bus.
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Always => POLICY_ALWAYS,
            Self::FifteenSeconds => POLICY_15S,
        }
    }

    /// The policy named by `word`, exactly as written.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        [Self::Always, Self::FifteenSeconds]
            .into_iter()
            .find(|p| p.wire() == word)
    }
}

/// What `15s` costs, one point per line: the three of the service's list of what is not guaranteed.
pub const COST: [&str; 3] = [
    "For 15 seconds after you approve one signature, a compromised program, or any code in the same process, can sign anything with this key, unseen.",
    "A Flatpak's processes share that approval.",
    "A polkit rule added meanwhile applies only from the next dialog.",
];

/// The service side of `SetKeyPolicy`.
pub trait PolicySetter {
    /// # Errors
    /// A [`ServiceFailure`], with a fixed message.
    fn set_key_policy(&self, id: &str, policy: &str) -> Result<(), ServiceFailure>;
}

/// The cost of `15s`, written before the call; nothing for `always`.
fn say_cost<W: Write>(policy: Policy, out: &mut W) {
    if policy == Policy::FifteenSeconds {
        for point in COST {
            // A closed output must not stop the call: the policy dialog is the consent.
            let _ = writeln!(out, "{point}");
        }
        let _ = out.flush();
    }
}

/// The line printed once the policy is set.
#[must_use]
pub fn set_line(id: &str, policy: Policy) -> Line {
    let text = match policy {
        Policy::Always => "asks every time",
        Policy::FifteenSeconds => "approval remembered for 15 seconds",
    };
    Line::new(State::Ok, escape(id), text)
}

/// Why a policy was not set.
#[derive(Debug)]
pub struct ConfirmFailure {
    pub id: String,
    pub failure: ServiceFailure,
}

impl fmt::Display for ConfirmFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the policy of '{}' was not changed: {}",
            escape(&self.id),
            self.failure
        )
    }
}

impl std::error::Error for ConfirmFailure {}

/// Says the cost of `15s`, then sets the policy through `setter`, and prints the line.
///
/// # Errors
/// [`ConfirmFailure`] when the service refuses or cannot be reached; the key is as it was.
pub fn set_policy<S: PolicySetter, W: Write>(
    id: &str,
    policy: Policy,
    setter: &S,
    out: &mut W,
    colour: bool,
) -> Result<(), ConfirmFailure> {
    say_cost(policy, out);
    setter
        .set_key_policy(id, policy.wire())
        .map_err(|failure| ConfirmFailure {
            id: id.to_owned(),
            failure,
        })?;
    // The policy is set: an output error must not turn that into a failure.
    let _ = out.write_all(report::render(&[set_line(id, policy)], colour).as_bytes());
    Ok(())
}

/// The command that sets `15s` on `id`, as the person can type it.
#[must_use]
pub fn retry_command(id: &str) -> String {
    let dashes = if id.starts_with('-') { "-- " } else { "" };
    format!("custodio confirm {dashes}{} 15s", escape(id))
}

/// `custodio import`: [`crate::import_command`], then, for `--confirm=15s`, the policy of the key just
/// imported. If that call fails the key stays imported as `always`, and the failure says so.
///
/// # Errors
/// The import's own failure, with no policy call made; or [`ImportFailure::PolicyNotSet`].
pub fn import_confirm_command<
    P: crate::PasswordPrompt,
    I: crate::Importer + PolicySetter,
    S: crate::StorageReader,
    W: Write,
    E: Write,
>(
    args: &crate::ImportArgs,
    prompt: &mut P,
    importer: &I,
    storage: &S,
    out: &mut W,
    err: &mut E,
    colour: bool,
) -> Result<(), crate::ImportFailure> {
    crate::import_command(args, prompt, importer, storage, out, err, colour)?;
    if args.confirm {
        set_policy(&args.id, Policy::FifteenSeconds, importer, out, colour)
            .map_err(crate::ImportFailure::PolicyNotSet)?;
    }
    Ok(())
}
