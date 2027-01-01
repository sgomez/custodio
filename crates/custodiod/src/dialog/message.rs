//! The polkit details of every operation (SPEC Design 2): a fixed English sentence in `polkit.message`, with only
//! `$(…)` keys in it, and the cleaned values as the other details. The inputs are the types of [`super::clean`], so a
//! raw string cannot be inserted.

use super::clean::{KeyId, ProgramName, Title};

/// The `polkit.gettext_domain` of the sentences, for translations shipped later (F228 §0.1).
pub const GETTEXT_DOMAIN: &str = "custodio";

/// What identified the program (SPEC Design 1). The kinds read differently in the dialog.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Program {
    /// A snap, by its name.
    Snap(ProgramName),
    /// A Flatpak app, by its app id.
    Flatpak(ProgramName),
    /// A native program, by its process name.
    Native(ProgramName),
    /// Nothing usable was found.
    Unknown,
}

impl Program {
    /// The program of a raw name of the given kind; a name that fails the cleaning is [`Program::Unknown`].
    #[must_use]
    pub fn from_raw(kind: fn(ProgramName) -> Program, raw: &str) -> Program {
        super::clean::program_name(raw).map_or(Program::Unknown, kind)
    }

    /// The sentence's subject, with its `$(program)` key when there is a name.
    fn subject(&self) -> &'static str {
        match self {
            Program::Snap(_) => "The snap $(program)",
            Program::Flatpak(_) => "The Flatpak app $(program)",
            Program::Native(_) => "The program $(program)",
            Program::Unknown => "An unknown program",
        }
    }

    fn name(&self) -> Option<&ProgramName> {
        match self {
            Program::Snap(n) | Program::Flatpak(n) | Program::Native(n) => Some(n),
            Program::Unknown => None,
        }
    }
}

/// What is asked. A key that failed the cleaning is `None` and reads "unknown key".
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Operation {
    /// `Sign` on a key whose policy is `always`.
    Sign(Option<KeyId>),
    /// `Sign` on a key whose policy is `15s`.
    SignRemembered(Option<KeyId>),
    /// `SignBatch`: the number of signatures and the title, if any.
    SignBatch {
        /// The key.
        key: Option<KeyId>,
        /// The number of signatures.
        count: u32,
        /// The title; `None` when the client gave none.
        title: Option<Title>,
    },
    /// `DeleteKey`.
    DeleteKey(Option<KeyId>),
    /// `ReplaceCertificate`.
    ReplaceCertificate(Option<KeyId>),
    /// `ImportP12`: no key yet.
    ImportP12,
    /// The change of a key's policy to `15s`.
    ChangeTo15s(Option<KeyId>),
}

/// The details of one polkit check, in the order they are sent.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Details(pub Vec<(&'static str, String)>);

impl Details {
    /// The value of a detail.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Builds the details of `operation` asked by `program`.
#[must_use]
pub fn details(program: &Program, operation: &Operation) -> Details {
    let subject = program.subject();
    let mut values: Vec<(&'static str, String)> = Vec::new();
    if let Some(name) = program.name() {
        values.push(("program", name.dialog_text()));
    }
    let mut key_value = |key: &Option<KeyId>| -> &'static str {
        match key {
            Some(k) => {
                values.push(("key", k.dialog_text()));
                "the key $(key)"
            }
            None => "an unknown key",
        }
    };
    let message = match operation {
        Operation::Sign(key) => format!("{subject} asks to sign with {}.", key_value(key)),
        Operation::SignRemembered(key) => format!(
            "{subject} asks to sign with {}. If you approve, this program may sign again with this key for 15 seconds.",
            key_value(key)
        ),
        Operation::SignBatch { key, count, title } => {
            let k = key_value(key);
            values.push(("count", count.to_string()));
            let quote = title.as_ref().map(|t| {
                values.push(("title", t.dialog_text()));
                " The program says it is \"$(title)\"."
            });
            format!(
                "{subject} asks for $(count) signatures with {k}.{}",
                quote.unwrap_or("")
            )
        }
        Operation::DeleteKey(key) => format!(
            "{subject} asks to delete the certificate of {}.",
            key_value(key)
        ),
        Operation::ReplaceCertificate(key) => format!(
            "{subject} asks to replace the certificate of {}.",
            key_value(key)
        ),
        Operation::ImportP12 => format!("{subject} asks to import a certificate and key."),
        Operation::ChangeTo15s(key) => format!(
            "{subject} asks to let {} sign without asking again for 15 seconds after each approval, for the same program.",
            key_value(key)
        ),
    };
    let mut out = vec![
        ("polkit.message", message),
        ("polkit.gettext_domain", GETTEXT_DOMAIN.to_owned()),
    ];
    out.append(&mut values);
    Details(out)
}

#[cfg(test)]
mod tests;
