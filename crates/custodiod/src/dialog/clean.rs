//! Cleaning of the values inserted into a polkit dialog (SPEC Design 2, `docs/findings/F228.md`).
//!
//! A value is accepted whole or not at all; nothing is ever rewritten. The allowed set is ASCII letters and digits,
//! U+0020, `. , _ - ( ) [ ] : ; + @ # ' / ! ?` and the precomposed Latin letters with diacritics (U+00C0–U+024F except
//! U+00D7 and U+00F7). Spaces are single: none leading, trailing or next to another (the conservative reading of
//! F228's "single spaces"). The bound is 64 Unicode scalars. A program name or key id that fails is *unusable* (the
//! caller shows unknown); a title that fails is *refused* (the caller answers `InvalidArgs`); the empty title is none.
//! A client's U+200B is outside the set: it only enters the text through [`Cleaned::dialog_text`].

/// Longest value, in Unicode scalars.
pub const MAX_LEN: usize = 64;
/// Longest batch title, in Unicode scalars: the value `custodio-client` and `docs/api.md` give.
pub const MAX_TITLE_LEN: usize = custodio_client::MAX_BATCH_TITLE_LEN;
/// Characters without a space after which the dialog text gets a break (gnome-shell clips longer runs, F229).
pub const RUN_BREAK: usize = 20;
/// The break: ZERO WIDTH SPACE.
pub const BREAK: char = '\u{200B}';

const PUNCTUATION: &str = ".,_-()[]:;+@#'/!?";

fn allowed_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || c == ' '
        || PUNCTUATION.contains(c)
        || (('\u{C0}'..='\u{24F}').contains(&c) && c != '\u{D7}' && c != '\u{F7}')
}

/// Whether `s` is a non-empty value within the allowed set and the bound.
fn passes(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.chars().count() <= max
        && s.chars().all(allowed_char)
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.contains("  ")
}

/// A value that passed the cleaning. Only the functions of this module build one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cleaned(String);

impl Cleaned {
    /// The value as it was given, for validation and everything but the dialog.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The value for the dialog: [`BREAK`] before the character that would make a run of [`RUN_BREAK`] characters
    /// without a space longer.
    #[must_use]
    pub fn dialog_text(&self) -> String {
        let mut out = String::with_capacity(self.0.len() + 8);
        let mut run = 0;
        for c in self.0.chars() {
            if c == ' ' {
                run = 0;
            } else {
                if run == RUN_BREAK {
                    out.push(BREAK);
                    run = 0;
                }
                run += 1;
            }
            out.push(c);
        }
        out
    }
}

/// A cleaned program name (snap name, Flatpak app id or process name).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProgramName(Cleaned);

/// A cleaned key id.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeyId(Cleaned);

/// A cleaned, non-empty batch title.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Title(Cleaned);

macro_rules! cleaned_access {
    ($t:ty) => {
        impl $t {
            /// The value as it was given.
            #[must_use]
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }

            /// The value for the dialog, with the layout breaks.
            #[must_use]
            pub fn dialog_text(&self) -> String {
                self.0.dialog_text()
            }
        }
    };
}
cleaned_access!(ProgramName);
cleaned_access!(KeyId);
cleaned_access!(Title);

/// What the cleaning of a title says. No variant but `Valid` carries text.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TitleOutcome {
    /// The empty title: none.
    None,
    /// A title that passed.
    Valid(Title),
    /// A title that failed: the call is `InvalidArgs`.
    Refused,
}

/// Cleans a program name; `None` means unusable (shown as unknown).
#[must_use]
pub fn program_name(raw: &str) -> Option<ProgramName> {
    passes(raw, MAX_LEN).then(|| ProgramName(Cleaned(raw.to_owned())))
}

/// Cleans a key id; `None` means unusable (shown as unknown).
#[must_use]
pub fn key_id(raw: &str) -> Option<KeyId> {
    passes(raw, MAX_LEN).then(|| KeyId(Cleaned(raw.to_owned())))
}

/// Cleans a batch title.
#[must_use]
pub fn title(raw: &str) -> TitleOutcome {
    if raw.is_empty() {
        TitleOutcome::None
    } else if passes(raw, MAX_TITLE_LEN) {
        TitleOutcome::Valid(Title(Cleaned(raw.to_owned())))
    } else {
        TitleOutcome::Refused
    }
}

#[cfg(test)]
mod tests;
