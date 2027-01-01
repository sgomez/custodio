//! Why an audit entry was not recorded.

use std::fmt;
use std::io;

/// Why an entry was not recorded. Carries no path and no entry content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// The socket refused, was missing, was full or failed otherwise.
    Io(io::ErrorKind),
    /// The encoded entry is larger than the sink allows.
    TooLarge,
    /// The datagram was sent only in part.
    ShortSend { sent: usize, expected: usize },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "audit entry not recorded: {kind}"),
            Self::TooLarge => f.write_str("audit entry too large"),
            Self::ShortSend { sent, expected } => {
                write!(f, "audit entry sent partially: {sent} of {expected} bytes")
            }
        }
    }
}

impl std::error::Error for AuditError {}
