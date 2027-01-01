//! The outcome of a signing request.

/// What happened to a signing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Approved and signed.
    Signed,
    /// Approved but signing failed.
    SigningFailed,
    /// Denied.
    Denied,
    /// Authorization was not possible.
    AuthorizationUnavailable,
}

impl Outcome {
    /// Syslog priority of the outcome.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Signed => 6,
            Self::Denied => 5,
            Self::AuthorizationUnavailable => 4,
            Self::SigningFailed => 3,
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::SigningFailed => "signing_failed",
            Self::Denied => "denied",
            Self::AuthorizationUnavailable => "authorization_unavailable",
        }
    }

    /// The text of `MESSAGE` of a batch entry.
    pub(super) const fn batch_phrase(self) -> &'static str {
        match self {
            Self::Signed => "batch signed",
            Self::SigningFailed => "batch signing failed after approval, no signature returned",
            Self::Denied => "batch denied",
            Self::AuthorizationUnavailable => "batch authorization unavailable, no signature",
        }
    }

    pub(super) const fn phrase(self) -> &'static str {
        match self {
            Self::Signed => "signature made",
            Self::SigningFailed => "signing failed after approval",
            Self::Denied => "signature denied",
            Self::AuthorizationUnavailable => "authorization unavailable, no signature",
        }
    }
}
