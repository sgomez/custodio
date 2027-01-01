//! The two journal fields of the caller's app-id case.

use crate::app_id::AppId;
use crate::audit::AppIdOutcome;

/// Field holding which of the three app-id cases an entry records.
pub const APP_ID_STATE_FIELD: &str = "CUSTODIO_APP_ID_STATE";
/// Field holding the validated flatpak app-id; only with the state `read`.
pub const APP_ID_FIELD: &str = "CUSTODIO_APP_ID";

/// Value of [`APP_ID_STATE_FIELD`] for a case.
#[must_use]
pub const fn app_id_state(app_id: &AppIdOutcome) -> &'static str {
    match app_id {
        AppIdOutcome::Read(_) => "read",
        AppIdOutcome::None => "none",
        AppIdOutcome::Undetermined => "undetermined",
    }
}

/// Appends the app-id fields. The only text that goes in is an [`AppId`], which is validated.
pub(crate) fn push_app_id(f: &mut Vec<(&'static str, String)>, app_id: &AppIdOutcome) {
    f.push((APP_ID_STATE_FIELD, app_id_state(app_id).to_owned()));
    if let AppIdOutcome::Read(id) = app_id {
        f.push((APP_ID_FIELD, AppId::as_str(id).to_owned()));
    }
}
