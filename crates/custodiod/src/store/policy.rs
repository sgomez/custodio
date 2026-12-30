//! The confirmation policy of a key: `always` (every signature asks) or `15s` (the owner chose a
//! short remembered approval, F235 onwards).
//!
//! `always` is stored as nothing: a version 1 record, byte for byte what v0.10.0 writes and reads.
//! `15s` is a version 2 record, which is the version 1 layout followed by the policy as `len(u8)
//! bytes`. A build that does not know version 2 refuses the record (`UnknownVersion`): the key stays
//! listed and can be deleted, but is never signed with, so a downgrade never turns `15s` into
//! something weaker. A policy this build cannot read reads as `always` and says why.

use std::fmt;

/// How often a key asks its owner. Never more permissive than `Always` when in doubt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// Every signature asks.
    #[default]
    Always,
    /// The approval is remembered for 15 seconds.
    Fifteen,
}

/// What the stored value of a `15s` key is spelled as.
const FIFTEEN: &[u8] = b"15s";

impl Policy {
    /// The wire string.
    #[must_use]
    pub fn wire(self) -> &'static str {
        match self {
            Self::Always => custodio_client::POLICY_ALWAYS,
            Self::Fifteen => custodio_client::POLICY_15S,
        }
    }

    /// The policy a wire string names; `None` for anything else, case included.
    #[must_use]
    pub fn from_wire(wire: &str) -> Option<Self> {
        [Self::Always, Self::Fifteen]
            .into_iter()
            .find(|p| p.wire() == wire)
    }

    /// The trailer of a version 2 record, or `None` for `Always`, which has none.
    pub(super) fn trailer(self) -> Option<Vec<u8>> {
        match self {
            Self::Always => None,
            Self::Fifteen => {
                let mut out = vec![u8::try_from(FIFTEEN.len()).unwrap_or(u8::MAX)];
                out.extend_from_slice(FIFTEEN);
                Some(out)
            }
        }
    }

    /// Reads the trailer of a version 2 record. Anything but exactly `15s` is `Always` with the
    /// reason it is not.
    pub(super) fn from_trailer(trailer: &[u8]) -> (Self, Option<PolicyFault>) {
        let Some((&len, value)) = trailer.split_first() else {
            return (Self::Always, Some(PolicyFault::Unreadable));
        };
        if usize::from(len) != value.len() {
            return (Self::Always, Some(PolicyFault::Unreadable));
        }
        if value == FIFTEEN {
            (Self::Fifteen, None)
        } else {
            (Self::Always, Some(PolicyFault::Unknown))
        }
    }
}

/// Why a stored policy read as `always` although there was something stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFault {
    /// A well-formed value this build does not know.
    Unknown,
    /// Bytes that are not a policy at all (missing, cut short or followed by more).
    Unreadable,
}

impl PolicyFault {
    /// The word the journal entry carries.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unreadable => "unreadable",
        }
    }
}

impl fmt::Display for PolicyFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
