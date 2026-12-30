//! The outcomes of the operations that are not an import, a delete or a replace: a purge and a policy change.

/// Result of a purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeOutcome {
    /// The key of the earlier format was removed, or is about to be: the entry goes out first.
    Purged,
}

impl PurgeOutcome {
    /// Every outcome; the exhaustive match stops compiling when a variant is added.
    #[must_use]
    pub const fn all() -> [Self; 1] {
        match Self::Purged {
            Self::Purged => [Self::Purged],
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Purged => "purged",
        }
    }

    /// Syslog priority: a warning, since a key of a user is removed.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Purged => 4,
        }
    }

    pub(super) const fn phrase(self) -> &'static str {
        match self {
            Self::Purged => "key of the earlier format purged",
        }
    }
}

/// Result of a change of a key's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyOutcome {
    /// Approved (or no approval needed) and stored.
    Changed,
    /// polkit denied the change to `15s`.
    Denied,
    /// polkit could not decide, or the caller was unknown; nothing changed.
    AuthorizationUnavailable,
}

impl PolicyOutcome {
    /// Every outcome; the exhaustive match stops compiling when a variant is added.
    #[must_use]
    pub const fn all() -> [Self; 3] {
        match Self::Changed {
            Self::Changed | Self::Denied | Self::AuthorizationUnavailable => {
                [Self::Changed, Self::Denied, Self::AuthorizationUnavailable]
            }
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Denied => "denied",
            Self::AuthorizationUnavailable => "authorization_unavailable",
        }
    }

    /// Syslog priority.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Changed => 6,
            Self::Denied => 5,
            Self::AuthorizationUnavailable => 4,
        }
    }

    pub(super) const fn phrase(self) -> &'static str {
        match self {
            Self::Changed => "key policy changed",
            Self::Denied => "key policy change denied",
            Self::AuthorizationUnavailable => {
                "key policy change authorization unavailable, nothing changed"
            }
        }
    }
}
