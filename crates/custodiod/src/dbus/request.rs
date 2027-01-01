//! The checks of the arguments of a request, before any key is touched. Plain functions, so they can be fuzzed.

use std::fmt;

use secrecy::SecretString;

use super::{
    CERT_SUFFIX, CKM_ECDSA, CKM_RSA_PKCS, CKM_RSA_PKCS_PSS, CKM_SHA256, CKM_SHA384, CKM_SHA512,
    MAX_BATCH_ITEMS, MAX_ID_LEN, MAX_PASSWORD_LEN, MAX_SIGN_DATA_LEN,
};
use crate::dialog::clean::{self, Title, TitleOutcome};
use crate::import::MAX_P12_LEN;
use crate::sign::{Mechanism, PssHash};

/// Why a request was refused before any key was touched.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestError {
    BadId,
    BadMechanism,
    BadHash,
    BadSaltLength,
    DataTooLarge,
    PasswordTooLarge,
    /// A batch with no item or more than [`MAX_BATCH_ITEMS`].
    BadBatchSize,
    /// A batch title that fails `dialog::clean::title`.
    BadTitle,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadId => "invalid key id",
            Self::BadMechanism => "unsupported mechanism",
            Self::BadHash => "unsupported or unexpected hash for the mechanism",
            Self::BadSaltLength => "unexpected salt length for the mechanism",
            Self::DataTooLarge => "data too large",
            Self::PasswordTooLarge => "password too large",
            Self::BadBatchSize => "a batch needs between one and the maximum number of items",
            Self::BadTitle => "invalid title",
        })
    }
}

impl std::error::Error for RequestError {}

/// A checked `Sign` request.
#[derive(Debug, PartialEq, Eq)]
pub struct SignRequest {
    pub id: String,
    pub mechanism: Mechanism,
}

/// A checked `SignBatch` request.
#[derive(Debug, PartialEq, Eq)]
pub struct BatchRequest {
    pub sign: SignRequest,
    /// The cleaned title, none if the client gave none.
    pub title: Option<Title>,
}

/// A checked `ImportP12` request.
pub struct ImportRequest {
    pub id: String,
    pub password: SecretString,
}

impl fmt::Debug for ImportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportRequest")
            .field("id", &self.id)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// An id a client may name: valid for the store, and not one of the `-cert` entries.
pub(super) fn check_id(id: &str) -> Result<(), RequestError> {
    let valid = !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && !id.ends_with(CERT_SUFFIX)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(RequestError::BadId)
    }
}

/// Check the argument of `DeleteKey`: the id. `delete_call` runs this same check.
///
/// # Errors
/// [`RequestError::BadId`].
pub fn parse_delete_request(id: &str) -> Result<(), RequestError> {
    check_id(id)
}

/// Check the arguments of `Sign`.
///
/// `hash` and `salt_len` are only meaningful for `CKM_RSA_PKCS_PSS`; they must be 0 otherwise.
///
/// # Errors
/// See [`RequestError`].
pub fn parse_sign_request(
    id: &str,
    mechanism: u32,
    hash: u32,
    salt_len: u32,
    data: &[u8],
) -> Result<SignRequest, RequestError> {
    check_id(id)?;
    if data.len() > MAX_SIGN_DATA_LEN {
        return Err(RequestError::DataTooLarge);
    }
    let mechanism = match mechanism {
        CKM_RSA_PKCS | CKM_ECDSA if hash != 0 => return Err(RequestError::BadHash),
        CKM_RSA_PKCS | CKM_ECDSA if salt_len != 0 => return Err(RequestError::BadSaltLength),
        CKM_RSA_PKCS => Mechanism::RsaPkcs,
        CKM_ECDSA => Mechanism::Ecdsa,
        CKM_RSA_PKCS_PSS => {
            let hash = match hash {
                CKM_SHA256 => PssHash::Sha256,
                CKM_SHA384 => PssHash::Sha384,
                CKM_SHA512 => PssHash::Sha512,
                _ => return Err(RequestError::BadHash),
            };
            let salt_len = usize::try_from(salt_len).map_err(|_| RequestError::BadSaltLength)?;
            Mechanism::RsaPkcsPss { hash, salt_len }
        }
        _ => return Err(RequestError::BadMechanism),
    };
    Ok(SignRequest {
        id: id.to_owned(),
        mechanism,
    })
}

/// Check the arguments of `SignBatch`: the arguments of `Sign` for the key and for every item, the number of items and
/// the title. Any failure rejects the whole call.
///
/// # Errors
/// See [`RequestError`].
pub fn parse_sign_batch_request(
    id: &str,
    (mechanism, hash, salt_len): (u32, u32, u32),
    items: &[Vec<u8>],
    title: &str,
) -> Result<BatchRequest, RequestError> {
    if items.is_empty() || items.len() > MAX_BATCH_ITEMS {
        return Err(RequestError::BadBatchSize);
    }
    let sign = parse_sign_request(id, mechanism, hash, salt_len, &[])?;
    for item in items {
        parse_sign_request(id, mechanism, hash, salt_len, item)?;
    }
    let title = match clean::title(title) {
        TitleOutcome::None => None,
        TitleOutcome::Valid(t) => Some(t),
        TitleOutcome::Refused => return Err(RequestError::BadTitle),
    };
    Ok(BatchRequest { sign, title })
}

/// Check the arguments of `ImportP12`. The file itself is checked by `parse_p12`.
///
/// # Errors
/// See [`RequestError`].
pub fn parse_import_request(
    id: &str,
    data: &[u8],
    password: &str,
) -> Result<ImportRequest, RequestError> {
    check_id(id)?;
    if data.len() > MAX_P12_LEN {
        return Err(RequestError::DataTooLarge);
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(RequestError::PasswordTooLarge);
    }
    Ok(ImportRequest {
        id: id.to_owned(),
        password: SecretString::from(password.to_owned()),
    })
}
