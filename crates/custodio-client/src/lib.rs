//! What the clients (`custodio-cli`, `custodio-pkcs11`) and the service (`custodiod`) agree on.
//!
//! The bus name, the object path, the documented bounds and the D-Bus error names live here, so
//! the clients never link the service.
#![forbid(unsafe_code)]

mod kind;

pub use kind::{KNOWN_KINDS, Kind};

/// Well-known bus name of the service.
pub const BUS_NAME: &str = "com.rfirma.Custodio1";
/// Object path of the service.
pub const OBJECT_PATH: &str = "/com/rfirma/Custodio1";
/// Largest `.p12` accepted. Real files are a few kilobytes.
pub const MAX_P12_LEN: usize = 1024 * 1024;
/// Largest DER certificate `ReplaceCertificate` accepts. Real certificates are one to a few kilobytes.
pub const MAX_CERT_LEN: usize = 16 * 1024;

/// Method that signs a closed list with one approval: `(key id, mechanism, hash, salt length, items, title)`.
pub const METHOD_SIGN_BATCH: &str = "SignBatch";
/// Most items of one `SignBatch`. The service rejects more, and `docs/api.md` states the same number.
pub const MAX_BATCH_ITEMS: usize = 8;
/// Longest `SignBatch` title, in Unicode scalars; the empty title is none (`docs/api.md` has the allowed set).
pub const MAX_BATCH_TITLE_LEN: usize = 64;

/// Method that sets the policy of a key: `(key id, policy)`.
pub const METHOD_SET_KEY_POLICY: &str = "SetKeyPolicy";
/// Method that reads the policy of a key: `(key id)`, returns the policy.
pub const METHOD_KEY_POLICY: &str = "KeyPolicy";
/// The policy under which every signature asks.
pub const POLICY_ALWAYS: &str = "always";
/// The policy under which an approval is remembered for 15 seconds.
pub const POLICY_15S: &str = "15s";
/// Every policy value, in the order the document lists them.
pub const POLICIES: [&str; 2] = [POLICY_ALWAYS, POLICY_15S];

/// The call was malformed: bad key id, mechanism, hash, salt length, data size or password size,
/// or a data length the mechanism cannot take.
pub const ERROR_INVALID_ARGS: &str = "com.rfirma.Custodio1.Error.InvalidArgs";
/// No key has the given id.
pub const ERROR_NO_SUCH_KEY: &str = "com.rfirma.Custodio1.Error.NoSuchKey";
/// A key with the given id is already stored.
pub const ERROR_KEY_ID_TAKEN: &str = "com.rfirma.Custodio1.Error.KeyIdTaken";
/// polkit refused the signature.
pub const ERROR_POLKIT_DENIED: &str = "com.rfirma.Custodio1.Error.PolkitDenied";
/// The caller could not be identified or polkit could not be asked, so nothing was signed.
pub const ERROR_AUTHORIZATION_UNAVAILABLE: &str =
    "com.rfirma.Custodio1.Error.AuthorizationUnavailable";
/// A `.p12` without a MAC that does not decrypt: a wrong password and a corrupt file look the same.
pub const ERROR_WRONG_PASSWORD_OR_BAD_P12: &str =
    "com.rfirma.Custodio1.Error.WrongPasswordOrBadP12";
/// The `.p12` has a MAC and it does not verify with the password: retype the password.
pub const ERROR_WRONG_PASSWORD: &str = "com.rfirma.Custodio1.Error.WrongPassword";
/// The `.p12` is not readable PKCS#12, or holds no usable key and certificate, whatever the password.
pub const ERROR_UNREADABLE_P12: &str = "com.rfirma.Custodio1.Error.UnreadableP12";
/// The key is neither RSA 2048 nor ECDSA P-256.
pub const ERROR_UNSUPPORTED_KEY_TYPE: &str = "com.rfirma.Custodio1.Error.UnsupportedKeyType";
/// No certificate in the `.p12` carries the public key of the private key.
pub const ERROR_CERTIFICATE_MISMATCH: &str = "com.rfirma.Custodio1.Error.CertificateMismatch";
/// The audit entry could not be recorded, so the call was refused.
pub const ERROR_AUDIT_UNAVAILABLE: &str = "com.rfirma.Custodio1.Error.AuditUnavailable";
/// The TPM failed or cannot be used for an import: the key was not stored, and no weaker storage was tried.
pub const ERROR_TPM_FAILED: &str = "com.rfirma.Custodio1.Error.TpmFailed";
/// The credential service is unavailable or refused an import: the key was not stored.
pub const ERROR_CREDENTIALS_UNAVAILABLE: &str = "com.rfirma.Custodio1.Error.CredentialsUnavailable";
/// `Sign`: the stored key can no longer be used (its TPM blob does not load, or its credential
/// cannot be decrypted). Retrying does not help; the key stays listed and can be deleted.
pub const ERROR_KEY_LOST: &str = "com.rfirma.Custodio1.Error.KeyLost";
/// `Sign`: the TPM or the credential service cannot be used right now. The key is intact; try again later.
pub const ERROR_TEMPORARILY_UNAVAILABLE: &str = "com.rfirma.Custodio1.Error.TemporarilyUnavailable";
/// The key store, a stored key or the signing operation failed.
pub const ERROR_INTERNAL: &str = "com.rfirma.Custodio1.Error.Internal";

/// Every `ERROR_*` name above, once. The contract check compares this list with the service and the document,
/// so a name added above must be added here.
pub const ERROR_NAMES: [&str; 16] = [
    ERROR_INVALID_ARGS,
    ERROR_NO_SUCH_KEY,
    ERROR_KEY_ID_TAKEN,
    ERROR_POLKIT_DENIED,
    ERROR_AUTHORIZATION_UNAVAILABLE,
    ERROR_WRONG_PASSWORD_OR_BAD_P12,
    ERROR_WRONG_PASSWORD,
    ERROR_UNREADABLE_P12,
    ERROR_UNSUPPORTED_KEY_TYPE,
    ERROR_CERTIFICATE_MISMATCH,
    ERROR_AUDIT_UNAVAILABLE,
    ERROR_TPM_FAILED,
    ERROR_CREDENTIALS_UNAVAILABLE,
    ERROR_KEY_LOST,
    ERROR_TEMPORARILY_UNAVAILABLE,
    ERROR_INTERNAL,
];

#[cfg(test)]
mod tests;
