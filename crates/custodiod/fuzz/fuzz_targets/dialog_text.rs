#![no_main]

use custodiod::dialog::clean::{TitleOutcome, key_id, program_name, title};
use libfuzzer_sys::fuzz_target;

/// The allowed set of `docs/findings/F228.md`, restated here on purpose: ranges, not the code's own predicate, so
/// that a wrong set in the code fails the target.
fn spec_char(c: char) -> bool {
    matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | ' ' | '.' | ',' | '_' | '-' | '(' | ')' | '[' | ']' | ':' | ';' | '+' | '@' | '#' | '\'' | '/' | '!' | '?')
        || (('\u{C0}'..='\u{24F}').contains(&c) && c != '\u{D7}' && c != '\u{F7}')
}

/// Non-empty, at most 64 scalars, all in the set, and spaces single and inside.
fn spec_allows(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 64
        && s.chars().all(spec_char)
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.contains("  ")
}

// Characters at the edges of the set and of the classes it bars, so that a short input reaches them.
const EDGES: &[char] = &[
    'a', 'Z', '0', ' ', ' ', '.', '_', '-', '(', '\'', '/', '?', '\u{BF}', '\u{C0}', '\u{D6}', '\u{D7}', '\u{D8}', '\u{F6}',
    '\u{F7}', '\u{F8}', '\u{24F}', '\u{250}', '\u{301}', '\u{200B}', '\u{202E}', '\u{1b}', '\u{9b}', '\n', '<', '&', '"',
    '$', '%', '\\', '{', '|', '\u{A0}', '\0',
];

fn check(raw: &str) {
    let allowed = spec_allows(raw);
    let program = program_name(raw);
    let key = key_id(raw);
    assert_eq!(program.is_some(), allowed);
    assert_eq!(key.is_some(), allowed);
    if let Some(p) = program {
        assert_eq!(p.as_str(), raw);
        assert_eq!(p.dialog_text().replace('\u{200B}', ""), raw);
    }
    if let Some(k) = key {
        assert_eq!(k.as_str(), raw);
    }
    match title(raw) {
        TitleOutcome::None => assert!(raw.is_empty()),
        TitleOutcome::Valid(t) => {
            assert!(allowed);
            assert_eq!(t.as_str(), raw);
        }
        TitleOutcome::Refused => assert!(!raw.is_empty() && !allowed),
    }
}

fuzz_target!(|input: (&str, Vec<u8>)| {
    let (text, picks) = input;
    check(text);
    let built: String = picks.iter().map(|b| EDGES[usize::from(*b) % EDGES.len()]).collect();
    check(&built);
});
