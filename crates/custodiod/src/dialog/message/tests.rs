use super::*;
use crate::dialog::clean::{BREAK, TitleOutcome, key_id, title};
use std::collections::BTreeSet;

fn key(raw: &str) -> Option<KeyId> {
    let k = key_id(raw);
    assert!(k.is_some(), "{raw}");
    k
}

fn the_title(raw: &str) -> Option<Title> {
    match title(raw) {
        TitleOutcome::Valid(t) => Some(t),
        other => {
            assert!(matches!(other, TitleOutcome::Valid(_)), "{other:?}");
            None
        }
    }
}

fn native(raw: &str) -> Program {
    Program::from_raw(Program::Native, raw)
}

fn message(d: &Details) -> &str {
    d.get("polkit.message").unwrap_or_else(|| unreachable!())
}

fn placeholders(template: &str) -> BTreeSet<String> {
    template
        .split("$(")
        .skip(1)
        .filter_map(|rest| rest.split_once(')'))
        .map(|(name, _)| name.to_owned())
        .collect()
}

fn names(d: &Details) -> Vec<&str> {
    d.0.iter().map(|(k, _)| *k).collect()
}

fn all_operations() -> Vec<Operation> {
    vec![
        Operation::Sign(key("k1")),
        Operation::SignRemembered(key("k1")),
        Operation::SignBatch {
            key: key("k1"),
            count: 8,
            title: the_title("Contrato"),
        },
        Operation::SignBatch {
            key: key("k1"),
            count: 2,
            title: None,
        },
        Operation::DeleteKey(key("k1")),
        Operation::ReplaceCertificate(key("k1")),
        Operation::ImportP12,
        Operation::ChangeTo15s(key("k1")),
    ]
}

fn all_programs() -> Vec<Program> {
    vec![
        Program::from_raw(Program::Snap, "firefox"),
        Program::from_raw(Program::Flatpak, "org.mozilla.firefox"),
        native("rfirma"),
        Program::Unknown,
    ]
}

#[test]
fn sign_on_an_always_key() {
    let d = details(&native("rfirma"), &Operation::Sign(key("mi-clave")));
    assert_eq!(
        d.0,
        vec![
            (
                "polkit.message",
                "The program $(program) asks to sign with the key $(key).".to_owned()
            ),
            ("polkit.gettext_domain", "custodio".to_owned()),
            ("program", "rfirma".to_owned()),
            ("key", "mi-clave".to_owned()),
        ]
    );
}

#[test]
fn sign_on_a_15s_key_says_the_approval_is_remembered() {
    let d = details(
        &native("rfirma"),
        &Operation::SignRemembered(key("mi-clave")),
    );
    assert_eq!(
        message(&d),
        "The program $(program) asks to sign with the key $(key). If you approve, this program may sign again with this key for 15 seconds."
    );
    assert_eq!(
        names(&d),
        ["polkit.message", "polkit.gettext_domain", "program", "key"]
    );
    assert_ne!(
        message(&d),
        message(&details(
            &native("rfirma"),
            &Operation::Sign(key("mi-clave"))
        ))
    );
}

#[test]
fn batch_with_a_title_quotes_it_as_the_programs_words() {
    let d = details(
        &native("rfirma"),
        &Operation::SignBatch {
            key: key("mi-clave"),
            count: 12,
            title: the_title("Contrato Peñíscola.pdf"),
        },
    );
    assert_eq!(
        d.0,
        vec![
            (
                "polkit.message",
                "The program $(program) asks for $(count) signatures with the key $(key). The program says it is \"$(title)\"."
                    .to_owned()
            ),
            ("polkit.gettext_domain", "custodio".to_owned()),
            ("program", "rfirma".to_owned()),
            ("key", "mi-clave".to_owned()),
            ("count", "12".to_owned()),
            ("title", "Contrato Peñíscola.pdf".to_owned()),
        ]
    );
}

#[test]
fn batch_without_a_title_has_no_title_line_and_no_detail() {
    let d = details(
        &native("rfirma"),
        &Operation::SignBatch {
            key: key("mi-clave"),
            count: 3,
            title: None,
        },
    );
    assert_eq!(
        message(&d),
        "The program $(program) asks for $(count) signatures with the key $(key)."
    );
    assert_eq!(d.get("title"), None);
    assert_eq!(d.get("count"), Some("3"));
}

#[test]
fn batch_title_at_the_bound_is_whole_apart_from_the_breaks() {
    let long = "T".repeat(64);
    let d = details(
        &native("p"),
        &Operation::SignBatch {
            key: key("k"),
            count: 8,
            title: the_title(&long),
        },
    );
    assert_eq!(d.get("title").map(|t| t.replace(BREAK, "")), Some(long));
}

#[test]
fn delete_replace_and_import() {
    let d = details(&native("rfirma"), &Operation::DeleteKey(key("mi-clave")));
    assert_eq!(
        message(&d),
        "The program $(program) asks to delete the certificate of the key $(key)."
    );
    assert_eq!(d.get("key"), Some("mi-clave"));
    let d = details(
        &native("rfirma"),
        &Operation::ReplaceCertificate(key("mi-clave")),
    );
    assert_eq!(
        message(&d),
        "The program $(program) asks to replace the certificate of the key $(key)."
    );
    assert_eq!(d.get("key"), Some("mi-clave"));
    let d = details(&native("rfirma"), &Operation::ImportP12);
    assert_eq!(
        message(&d),
        "The program $(program) asks to import a certificate and key."
    );
    assert_eq!(
        names(&d),
        ["polkit.message", "polkit.gettext_domain", "program"]
    );
}

#[test]
fn change_to_15s_says_what_15s_allows() {
    let d = details(&native("rfirma"), &Operation::ChangeTo15s(key("mi-clave")));
    assert_eq!(
        message(&d),
        "The program $(program) asks to let the key $(key) sign without asking again for 15 seconds after each approval, for the same program."
    );
    assert_eq!(d.get("key"), Some("mi-clave"));
}

#[test]
fn the_four_program_kinds_read_differently() {
    let sentences: Vec<String> = all_programs()
        .iter()
        .map(|p| message(&details(p, &Operation::ImportP12)).to_owned())
        .collect();
    let [snap, flatpak, plain, unknown] = sentences.as_slice() else {
        unreachable!("four programs")
    };
    assert_eq!(
        snap,
        "The snap $(program) asks to import a certificate and key."
    );
    assert_eq!(
        flatpak,
        "The Flatpak app $(program) asks to import a certificate and key."
    );
    assert_eq!(
        plain,
        "The program $(program) asks to import a certificate and key."
    );
    assert_eq!(
        unknown,
        "An unknown program asks to import a certificate and key."
    );
    let distinct: BTreeSet<&String> = sentences.iter().collect();
    assert_eq!(distinct.len(), 4);
}

#[test]
fn an_unknown_program_has_no_program_detail() {
    let d = details(&Program::Unknown, &Operation::Sign(key("k1")));
    assert_eq!(d.get("program"), None);
    assert_eq!(
        message(&d),
        "An unknown program asks to sign with the key $(key)."
    );
}

#[test]
fn a_hostile_program_name_or_key_is_unknown() {
    for hostile in [
        "<b>evil</b>",
        "a\u{1b}[2J",
        "$(key)",
        "x\ny",
        &"a".repeat(65),
        "",
    ] {
        let p = native(hostile);
        assert_eq!(p, Program::Unknown, "{hostile:?}");
        assert!(key_id(hostile).is_none());
    }
    let d = details(&Program::Unknown, &Operation::DeleteKey(None));
    assert_eq!(
        message(&d),
        "An unknown program asks to delete the certificate of an unknown key."
    );
    assert_eq!(names(&d), ["polkit.message", "polkit.gettext_domain"]);
}

#[test]
fn every_sentence_is_fixed_and_every_key_has_a_detail() {
    for program in all_programs() {
        for op in all_operations() {
            let d = details(&program, &op);
            assert_eq!(d.get("polkit.gettext_domain"), Some("custodio"));
            let template = message(&d);
            assert!(
                template.starts_with(|c: char| c.is_ascii_uppercase()),
                "{template}"
            );
            assert!(template.ends_with('.'), "{template}");
            assert!(template.is_ascii(), "{template}");
            let keys = placeholders(template);
            let given: BTreeSet<String> =
                d.0.iter()
                    .map(|(k, _)| (*k).to_owned())
                    .filter(|k| !k.starts_with("polkit."))
                    .collect();
            assert_eq!(keys, given, "{template}");
            // No value text in the template.
            for (k, v) in &d.0 {
                if !k.starts_with("polkit.") && v.len() > 2 {
                    assert!(!template.contains(v.as_str()), "{template} contains {v}");
                }
            }
        }
    }
}

#[test]
fn detail_values_are_in_the_allowed_set_and_breaks_only_at_runs_of_twenty() {
    let long_name = "n".repeat(64);
    let long_key = "k".repeat(59);
    let long_title = format!("{} {}", "t".repeat(41), "u".repeat(22));
    let program = native(&long_name);
    let ops = [
        Operation::SignBatch {
            key: key(&long_key),
            count: 8,
            title: the_title(&long_title),
        },
        Operation::Sign(key("Peñíscola ñ")),
    ];
    for op in &ops {
        let d = details(&program, op);
        for (k, v) in d.0.iter().filter(|(k, _)| !k.starts_with("polkit.")) {
            let bare = v.replace(BREAK, "");
            assert!(
                bare.chars().all(|c| c.is_ascii_alphanumeric()
                    || c == ' '
                    || ('\u{C0}'..='\u{24F}').contains(&c)),
                "{k}: {v:?}"
            );
            // U+200B only where a run of 20 characters without a space precedes it.
            let mut run = 0;
            for c in v.chars() {
                match c {
                    BREAK => {
                        assert_eq!(run, 20, "{k}: {v:?}");
                        run = 0;
                    }
                    ' ' => run = 0,
                    _ => run += 1,
                }
                assert!(run <= 20);
            }
        }
    }
    let d = details(&program, &ops[0]);
    assert_eq!(d.get("program").map(|v| v.matches(BREAK).count()), Some(3));
    assert_eq!(d.get("key").map(|v| v.matches(BREAK).count()), Some(2));
    assert_eq!(d.get("title").map(|v| v.matches(BREAK).count()), Some(3));
}

#[test]
fn the_policy_messages_are_complete_sentences_for_the_fallback() {
    let policy = include_str!("../../../../../data/com.rfirma.custodio.policy");
    let messages: Vec<&str> = policy
        .split("<message>")
        .skip(1)
        .filter_map(|r| r.split_once("</message>"))
        .map(|(m, _)| m)
        .collect();
    assert!(messages.len() >= 4, "{messages:?}");
    for m in messages {
        assert!(m.starts_with(|c: char| c.is_ascii_uppercase()), "{m}");
        assert!(!m.contains("$("), "{m}");
        assert_ne!(m.trim(), "");
    }
}
