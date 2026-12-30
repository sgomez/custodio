use super::*;

fn usable(raw: &str) -> bool {
    program_name(raw).is_some()
}

/// Every cleaning of the three kinds of value agrees on `raw`.
fn passes_everywhere(raw: &str) -> bool {
    let p = program_name(raw).is_some();
    let k = key_id(raw).is_some();
    let t = matches!(title(raw), TitleOutcome::Valid(_));
    assert_eq!(p, k, "program and key disagree on {raw:?}");
    assert_eq!(p, t, "program and title disagree on {raw:?}");
    p
}

fn fails_everywhere(raw: &str) {
    assert!(!passes_everywhere(raw), "{raw:?} must fail");
    assert_eq!(title(raw), TitleOutcome::Refused, "{raw:?}");
}

#[test]
fn file_names_and_diacritics_pass_unchanged() {
    for raw in [
        "Contrato Peñíscola.pdf",
        "á ñ ü ç",
        "org.mozilla.firefox_dev-1",
        "a(b)[c]:d;e+f@g#h'i/j!k?l,m",
        "snap 123",
        "\u{C0}\u{24F}",
        "a",
    ] {
        assert!(passes_everywhere(raw), "{raw:?}");
        assert_eq!(
            program_name(raw).map(|p| p.as_str().to_owned()).as_deref(),
            Some(raw)
        );
        assert_eq!(
            key_id(raw).map(|p| p.as_str().to_owned()).as_deref(),
            Some(raw)
        );
        assert_eq!(
            title(raw),
            TitleOutcome::Valid(Title(Cleaned(raw.to_owned())))
        );
    }
}

#[test]
fn edges_of_the_latin_range() {
    assert!(passes_everywhere("\u{C0}"));
    assert!(passes_everywhere("\u{D6}\u{D8}"));
    assert!(passes_everywhere("\u{F6}\u{F8}"));
    assert!(passes_everywhere("\u{24F}"));
    fails_everywhere("\u{BF}");
    fails_everywhere("\u{D7}");
    fails_everywhere("\u{F7}");
    fails_everywhere("\u{250}");
    fails_everywhere("a\u{BF}");
}

#[test]
fn markup_is_refused() {
    for raw in [
        "<b>x</b>",
        "a<b",
        "a>b",
        "a&amp;b",
        "a&b",
        "say \"hi\"",
        "<a href=x>y</a>",
    ] {
        fails_everywhere(raw);
    }
}

#[test]
fn line_breaks_are_refused() {
    for raw in [
        "a\nb",
        "a\rb",
        "a\r\nb",
        "a\u{2028}b",
        "a\u{2029}b",
        "a\u{85}b",
        "a\u{B}b",
        "a\u{C}b",
    ] {
        fails_everywhere(raw);
    }
}

#[test]
fn c0_tab_del_and_c1_are_refused() {
    for raw in [
        "a\u{7}b", "a\u{8}b", "a\tb", "a\u{7F}b", "a\0b", "a\u{9B}b", "\u{80}", "\u{9F}",
        "a\u{1F}b",
    ] {
        fails_everywhere(raw);
    }
}

#[test]
fn escape_sequences_are_refused() {
    for raw in [
        "\u{1b}[2J",
        "a\u{1b}]0;title\u{7}",
        "\u{1b}[3A\u{1b}[2K",
        "ok\u{1b}",
    ] {
        fails_everywhere(raw);
    }
}

#[test]
fn bidirectional_controls_are_refused() {
    for c in [
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}',
    ] {
        fails_everywhere(&format!("a{c}b"));
    }
}

#[test]
fn combining_characters_are_refused() {
    fails_everywhere("a\u{301}");
    fails_everywhere("n\u{303}");
    fails_everywhere(&format!("a{}", "\u{301}".repeat(40)));
    fails_everywhere("\u{300}");
}

#[test]
fn zero_width_and_other_blanks_are_refused() {
    // U+200B stays outside the set: it only enters through the layout step (`layout_breaks_are_not_accepted_back`).
    for raw in [
        "a\u{200B}b",
        "\u{200B}",
        "a\u{200C}b",
        "a\u{200D}b",
        "a\u{FEFF}b",
        "a\u{A0}b",
        "a\u{3000}b",
        "a\u{E000}b",
        "a\u{2009}b",
    ] {
        fails_everywhere(raw);
    }
}

#[test]
fn polkit_substitution_and_other_specials_are_refused() {
    for raw in [
        "$",
        "a$b",
        "$(",
        "$(key)",
        "x $(key) y",
        "a$(b",
        "%s",
        "100%",
        "a\\b",
        "{0}",
        "a{b",
        "a}b",
        "a|b",
        "a=b",
        "a`b",
        "a~b",
        "a*b",
        "a^b",
    ] {
        fails_everywhere(raw);
    }
}

#[test]
fn spaces_are_single_and_inside() {
    assert!(passes_everywhere("a b c"));
    fails_everywhere("a  b");
    fails_everywhere(" a");
    fails_everywhere("a ");
    fails_everywhere(" ");
    fails_everywhere("a   b");
}

#[test]
fn bound_is_64_scalars_not_bytes() {
    for ch in ["a", "ñ", "Ǆ"] {
        assert!(passes_everywhere(&ch.repeat(64)), "64 x {ch}");
        fails_everywhere(&ch.repeat(65));
    }
    assert_eq!(MAX_LEN, 64);
}

#[test]
fn empty_is_unusable_and_the_empty_title_is_none() {
    assert!(!usable(""));
    assert!(key_id("").is_none());
    assert_eq!(title(""), TitleOutcome::None);
}

#[test]
fn a_failed_value_carries_no_text() {
    assert_eq!(title("<b>"), TitleOutcome::Refused);
    assert_eq!(program_name("<b>"), None);
    assert_eq!(key_id("<b>"), None);
}

#[test]
fn layout_leaves_a_run_of_twenty_alone() {
    let name = program_name(&"a".repeat(19)).unwrap_or_else(|| unreachable!());
    assert_eq!(name.dialog_text(), "a".repeat(19));
    let name = program_name(&"a".repeat(20)).unwrap_or_else(|| unreachable!());
    assert_eq!(name.dialog_text(), "a".repeat(20));
}

#[test]
fn layout_breaks_after_twenty_characters() {
    let name = program_name(&"a".repeat(21)).unwrap_or_else(|| unreachable!());
    assert_eq!(name.dialog_text(), format!("{}{BREAK}a", "a".repeat(20)));
    assert_eq!(
        name.as_str(),
        "a".repeat(21),
        "the validated value is unchanged"
    );
}

#[test]
fn layout_at_the_bound_has_three_breaks() {
    let key = key_id(&"Ǆ".repeat(64)).unwrap_or_else(|| unreachable!());
    let text = key.dialog_text();
    assert_eq!(text.matches(BREAK).count(), 3);
    assert_eq!(
        text,
        format!(
            "{0}{BREAK}{0}{BREAK}{0}{BREAK}{1}",
            "Ǆ".repeat(20),
            "Ǆ".repeat(4)
        )
    );
    let sixty = key_id(&"b".repeat(60)).unwrap_or_else(|| unreachable!());
    assert_eq!(
        sixty.dialog_text().matches(BREAK).count(),
        2,
        "no break after the last character"
    );
}

#[test]
fn layout_runs_restart_at_a_space() {
    let t = match title(&format!(
        "{} {} {}",
        "a".repeat(15),
        "b".repeat(15),
        "c".repeat(15)
    )) {
        TitleOutcome::Valid(t) => t,
        other => unreachable!("{other:?}"),
    };
    assert!(!t.dialog_text().contains(BREAK));
    let t = match title(&format!("{} {}", "a".repeat(25), "b".repeat(20))) {
        TitleOutcome::Valid(t) => t,
        other => unreachable!("{other:?}"),
    };
    assert_eq!(
        t.dialog_text(),
        format!(
            "{}{BREAK}{} {}",
            "a".repeat(20),
            "a".repeat(5),
            "b".repeat(20)
        )
    );
}

#[test]
fn layout_breaks_are_not_accepted_back() {
    // The text that goes into the dialog is outside the allowed set: a later change that whitelists U+200B for
    // the layout would make this fail.
    let text = program_name(&"a".repeat(21))
        .unwrap_or_else(|| unreachable!())
        .dialog_text();
    assert!(text.contains(BREAK));
    assert!(program_name(&text).is_none());
    assert!(key_id(&text).is_none());
    assert_eq!(title(&text), TitleOutcome::Refused);
}
