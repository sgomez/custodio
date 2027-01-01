//! The outcomes of an import, a delete and a replace certificate, and the key type of an import.

/// Type of an imported key, by fixed name only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKeyType {
    Rsa2048,
    EcdsaP256,
}

impl AuditKeyType {
    /// Every key type; the exhaustive match stops compiling when a variant is added.
    #[must_use]
    pub const fn all() -> [Self; 2] {
        match Self::Rsa2048 {
            Self::Rsa2048 | Self::EcdsaP256 => [Self::Rsa2048, Self::EcdsaP256],
        }
    }

    /// Value of `CUSTODIO_KEY_TYPE`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rsa2048 => "rsa_2048",
            Self::EcdsaP256 => "ecdsa_p256",
        }
    }
}

/// Result of an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    /// Approved, decoded and stored.
    Stored,
    /// polkit denied the request.
    Denied,
    /// polkit could not decide, or the caller was unknown.
    AuthorizationUnavailable,
    /// Approved, but the password did not open the file.
    WrongPassword,
    /// Approved, but the file is not readable PKCS#12 or holds no usable key and certificate.
    UnreadableFile,
    /// Approved, but the file holds no key Custodio accepts.
    UnsupportedKey,
    /// Approved, but the key could not be stored.
    StorageFailure,
}

/// Result of a delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// Approved and removed.
    Deleted,
    /// polkit denied the request.
    Denied,
    /// polkit could not decide, or the caller was unknown.
    AuthorizationUnavailable,
    /// Reserved: delete never emits it. The entry goes out before the files are removed, so a
    /// removal that fails afterwards cannot change what it says.
    StorageFailure,
}

/// Result of a replace certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceOutcome {
    /// Approved and replaced.
    Replaced,
    /// polkit denied the request.
    Denied,
    /// polkit could not decide, or the caller was unknown.
    AuthorizationUnavailable,
    /// Approved, but the certificate does not belong to the key.
    CertificateMismatch,
    /// Approved, but the certificate could not be stored.
    StorageFailure,
}

impl ImportOutcome {
    /// Every outcome; the exhaustive match stops compiling when a variant is added.
    #[must_use]
    pub const fn all() -> [Self; 7] {
        match Self::Stored {
            Self::Stored
            | Self::Denied
            | Self::AuthorizationUnavailable
            | Self::WrongPassword
            | Self::UnreadableFile
            | Self::UnsupportedKey
            | Self::StorageFailure => [
                Self::Stored,
                Self::Denied,
                Self::AuthorizationUnavailable,
                Self::WrongPassword,
                Self::UnreadableFile,
                Self::UnsupportedKey,
                Self::StorageFailure,
            ],
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Denied => "denied",
            Self::AuthorizationUnavailable => "authorization_unavailable",
            Self::WrongPassword => "wrong_password",
            Self::UnreadableFile => "unreadable_file",
            Self::UnsupportedKey => "unsupported_key",
            Self::StorageFailure => "storage_failure",
        }
    }

    /// Syslog priority.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Stored => 6,
            Self::Denied => 5,
            Self::AuthorizationUnavailable
            | Self::WrongPassword
            | Self::UnreadableFile
            | Self::UnsupportedKey => 4,
            Self::StorageFailure => 3,
        }
    }

    pub(super) const fn phrase(self) -> &'static str {
        match self {
            Self::Stored => "key imported",
            Self::Denied => "import denied",
            Self::AuthorizationUnavailable => "import authorization unavailable, nothing stored",
            Self::WrongPassword => "import failed, wrong password",
            Self::UnreadableFile => "import failed, unreadable file",
            Self::UnsupportedKey => "import failed, unsupported key",
            Self::StorageFailure => "import failed after approval, key not stored",
        }
    }
}

impl DeleteOutcome {
    /// Every outcome; the exhaustive match stops compiling when a variant is added.
    #[must_use]
    pub const fn all() -> [Self; 4] {
        match Self::Deleted {
            Self::Deleted
            | Self::Denied
            | Self::AuthorizationUnavailable
            | Self::StorageFailure => [
                Self::Deleted,
                Self::Denied,
                Self::AuthorizationUnavailable,
                Self::StorageFailure,
            ],
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Denied => "denied",
            Self::AuthorizationUnavailable => "authorization_unavailable",
            Self::StorageFailure => "storage_failure",
        }
    }

    /// Syslog priority.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Deleted => 6,
            Self::Denied => 5,
            Self::AuthorizationUnavailable => 4,
            Self::StorageFailure => 3,
        }
    }

    pub(super) const fn phrase(self) -> &'static str {
        match self {
            Self::Deleted => "key deleted",
            Self::Denied => "delete denied",
            Self::AuthorizationUnavailable => "delete authorization unavailable, nothing deleted",
            Self::StorageFailure => "delete failed after approval, key not removed",
        }
    }
}

impl ReplaceOutcome {
    /// Every outcome; the exhaustive match stops compiling when a variant is added.
    #[must_use]
    pub const fn all() -> [Self; 5] {
        match Self::Replaced {
            Self::Replaced
            | Self::Denied
            | Self::AuthorizationUnavailable
            | Self::CertificateMismatch
            | Self::StorageFailure => [
                Self::Replaced,
                Self::Denied,
                Self::AuthorizationUnavailable,
                Self::CertificateMismatch,
                Self::StorageFailure,
            ],
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Replaced => "replaced",
            Self::Denied => "denied",
            Self::AuthorizationUnavailable => "authorization_unavailable",
            Self::CertificateMismatch => "certificate_mismatch",
            Self::StorageFailure => "storage_failure",
        }
    }

    /// Syslog priority.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Replaced => 6,
            Self::Denied => 5,
            Self::AuthorizationUnavailable | Self::CertificateMismatch => 4,
            Self::StorageFailure => 3,
        }
    }

    pub(super) const fn phrase(self) -> &'static str {
        match self {
            Self::Replaced => "certificate replaced",
            Self::Denied => "certificate replacement denied",
            Self::AuthorizationUnavailable => {
                "certificate replacement authorization unavailable, nothing changed"
            }
            Self::CertificateMismatch => {
                "certificate replacement refused, certificate does not match the key"
            }
            Self::StorageFailure => {
                "certificate replacement failed after approval, nothing changed"
            }
        }
    }
}
