//! The Flatpak override edits: parser bounds, add, remove, round trip (SPEC Design 1.3 and 2.3).

use custodio_cli::flatpak_override::{
    AddOutcome, Edit, Error, MAX_FILE_LEN, MAX_LINE_LEN, MAX_LINES, Record, RemoveOutcome, add,
    only_dropped, parse, remove,
};

const ADDED: &str = "[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
const ADDED_RECORD: Record = Record {
    added_key: true,
    created_group: true,
    created_file: false,
};
const CREATED_RECORD: Record = Record {
    added_key: true,
    created_group: true,
    created_file: true,
};

fn value(text: &str) -> Option<String> {
    parse(text.as_bytes()).expect("parses")
}

fn added(text: &str) -> String {
    let out = add(Some(text.as_bytes())).expect("adds");
    assert_eq!(out.outcome, AddOutcome::Added);
    assert_eq!(
        parse(&out.bytes).expect("round trip").as_deref(),
        Some("talk")
    );
    String::from_utf8(out.bytes).expect("utf-8")
}

fn removed(text: &str, record: Option<Record>) -> (Edit, RemoveOutcome) {
    let r = remove(text.as_bytes(), record).expect("removes");
    (r.edit, r.outcome)
}

fn written(text: &str, record: Option<Record>) -> String {
    match removed(text, record).0 {
        Edit::Write(b) => String::from_utf8(b).expect("utf-8"),
        Edit::DeleteFile => panic!("deleted"),
    }
}

#[test]
fn parser_reads_the_effective_value() {
    assert_eq!(value(""), None);
    assert_eq!(value("[System Bus Policy]\n"), None);
    assert_eq!(value(ADDED).as_deref(), Some("talk"));
    for v in ["none", "see", "own", "weird"] {
        assert_eq!(
            value(&format!("[System Bus Policy]\ncom.rfirma.Custodio1={v}\n")).as_deref(),
            Some(v)
        );
    }
    assert_eq!(value("[Other]\ncom.rfirma.Custodio1=talk\n"), None);
    assert_eq!(
        value("# c\n\n[System Bus Policy]\n# c\n\ncom.rfirma.Custodio1 =  see \r\n").as_deref(),
        Some("see")
    );
    assert_eq!(
        value("[System Bus Policy]\ncom.rfirma.Custodio1=talk"),
        Some("talk".into())
    );
}

#[test]
fn locale_suffixed_key_is_not_ours() {
    let text = "[System Bus Policy]\ncom.rfirma.Custodio1[xx]=talk\n";
    assert_eq!(value(text), None);
    let out = added(text);
    assert_eq!(
        out,
        "[System Bus Policy]\ncom.rfirma.Custodio1[xx]=talk\ncom.rfirma.Custodio1=talk\n"
    );
    let both = "[System Bus Policy]\ncom.rfirma.Custodio1[xx]=talk\n";
    assert_eq!(written(both, Some(ADDED_RECORD)), both);
}

#[test]
fn duplicate_groups_merge_and_the_last_key_is_effective() {
    let two =
        "[System Bus Policy]\na=1\n[Other]\nx=y\n[System Bus Policy]\ncom.rfirma.Custodio1=none\n";
    assert_eq!(value(two).as_deref(), Some("none"));
    let split = "[System Bus Policy]\na=1\n[Other]\nx=y\n[System Bus Policy]\nb=2\n";
    assert_eq!(
        added(split),
        "[System Bus Policy]\na=1\ncom.rfirma.Custodio1=talk\n[Other]\nx=y\n[System Bus Policy]\nb=2\n"
    );
    let twice = "[System Bus Policy]\ncom.rfirma.Custodio1=none\ncom.rfirma.Custodio1=talk\n";
    assert_eq!(value(twice).as_deref(), Some("talk"));
    // Remove drops only the effective (last) line; the earlier one stays.
    assert_eq!(
        written(twice, Some(ADDED_RECORD)),
        "[System Bus Policy]\ncom.rfirma.Custodio1=none\n"
    );
    // A group with another place in the file keeps its header.
    let header_twice =
        "[System Bus Policy]\n[Other]\n[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
    assert_eq!(
        written(header_twice, Some(ADDED_RECORD)),
        "[System Bus Policy]\n[Other]\n[System Bus Policy]\n"
    );
}

#[test]
fn limits_accept_at_the_limit_and_refuse_above() {
    let line = |n: usize| format!("[G]\n# {}\n", "a".repeat(n - 2));
    assert!(parse(line(MAX_LINE_LEN).as_bytes()).is_ok());
    assert_eq!(
        parse(line(MAX_LINE_LEN + 1).as_bytes()),
        Err(Error::LineTooLong(2))
    );
    let crlf = format!("[G]\r\n# {}\r\n", "a".repeat(MAX_LINE_LEN - 3));
    assert!(parse(crlf.as_bytes()).is_ok());
    let lines = |n: usize| format!("[G]\n{}", "#\n".repeat(n - 1));
    assert!(parse(lines(MAX_LINES).as_bytes()).is_ok());
    assert_eq!(
        parse(lines(MAX_LINES + 1).as_bytes()),
        Err(Error::TooManyLines)
    );
    let size = |n: usize| {
        let mut s = String::from("[G]\n");
        while s.len() + MAX_LINE_LEN / 2 + 1 < n {
            s.push('#');
            s.push_str(&"a".repeat(MAX_LINE_LEN / 2 - 1));
            s.push('\n');
        }
        let rest = n - s.len() - 1;
        s.push('#');
        s.push_str(&"a".repeat(rest));
        s
    };
    assert_eq!(size(MAX_FILE_LEN).len(), MAX_FILE_LEN);
    assert!(parse(size(MAX_FILE_LEN).as_bytes()).is_ok());
    assert_eq!(
        parse(size(MAX_FILE_LEN + 1).as_bytes()),
        Err(Error::TooLarge)
    );
}

#[test]
fn refused_files_are_refused_by_every_edit() {
    let bad: [&[u8]; 6] = [
        b"com.rfirma.Custodio1=talk\n",
        b"[System Bus Policy\n",
        b"[System Bus Policy]\nno equals\n",
        b"[System Bus Policy]\n\xff\n",
        b"[]\n",
        b"[System Bus Policy]\n=talk\n",
    ];
    for input in bad {
        assert!(parse(input).is_err(), "{input:?}");
        assert!(add(Some(input)).is_err());
        for record in [None, Some(ADDED_RECORD), Some(CREATED_RECORD)] {
            assert!(remove(input, record).is_err());
        }
    }
    let big = vec![b'#'; MAX_FILE_LEN + 1];
    assert!(add(Some(&big)).is_err());
    assert!(remove(&big, None).is_err());
}

#[test]
fn add_to_a_missing_or_empty_file_gives_only_group_and_key() {
    let out = add(None).expect("adds");
    assert_eq!(out.bytes, ADDED.as_bytes());
    assert_eq!(out.outcome, AddOutcome::Added);
    assert_eq!(added(""), ADDED);
}

#[test]
fn add_keeps_every_other_byte() {
    let text = "# top\n\n[Context]\nshared=network;\n\n# note\n[Environment]\nA=b\n";
    assert_eq!(added(text), format!("{text}{ADDED}"));
    // Our group is present without the key: the key goes after its last key line.
    let mine = "[Context]\nx=y\n\n[System Bus Policy]\n# keep\nb=2\n\n[Last]\nz=1\n";
    assert_eq!(
        added(mine),
        "[Context]\nx=y\n\n[System Bus Policy]\n# keep\nb=2\ncom.rfirma.Custodio1=talk\n\n[Last]\nz=1\n"
    );
    assert_eq!(added("[System Bus Policy]\n"), ADDED);
    // No final newline: the added lines have none either.
    assert_eq!(
        added("[Context]\nx=y"),
        "[Context]\nx=y\n[System Bus Policy]\ncom.rfirma.Custodio1=talk"
    );
    assert_eq!(
        added("[System Bus Policy]\nb=2"),
        "[System Bus Policy]\nb=2\ncom.rfirma.Custodio1=talk"
    );
    assert_eq!(
        added("[System Bus Policy]\r\nb=2\r\n"),
        "[System Bus Policy]\r\nb=2\r\ncom.rfirma.Custodio1=talk\r\n"
    );
}

#[test]
fn add_changes_nothing_when_the_key_exists() {
    let text = "[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
    let out = add(Some(text.as_bytes())).expect("ok");
    assert_eq!(
        (out.bytes.as_slice(), out.outcome),
        (text.as_bytes(), AddOutcome::AlreadyTalk)
    );
    for v in ["none", "see", "own", "other"] {
        let text = format!("[System Bus Policy]\ncom.rfirma.Custodio1={v}\n");
        let out = add(Some(text.as_bytes())).expect("ok");
        assert_eq!(out.bytes, text.as_bytes());
        assert_eq!(out.outcome, AddOutcome::SetByPerson(v.into()));
    }
}

#[test]
fn remove_takes_back_only_what_was_added() {
    // Another key in the group: the group stays.
    let shared = "[System Bus Policy]\nb=2\ncom.rfirma.Custodio1=talk\n[Other]\nx=y\n";
    let (edit, outcome) = removed(shared, Some(ADDED_RECORD));
    assert_eq!(
        edit,
        Edit::Write(b"[System Bus Policy]\nb=2\n[Other]\nx=y\n".to_vec())
    );
    assert_eq!(
        outcome,
        RemoveOutcome::Removed {
            group_removed: false
        }
    );
    // Only our key: the group goes, the neighbours' bytes stay.
    let alone = "# c\n[Other]\nx=y\n[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
    let (edit, outcome) = removed(alone, Some(ADDED_RECORD));
    assert_eq!(edit, Edit::Write(b"# c\n[Other]\nx=y\n".to_vec()));
    assert_eq!(
        outcome,
        RemoveOutcome::Removed {
            group_removed: true
        }
    );
    // A comment in the group keeps it.
    assert_eq!(
        written(
            "[System Bus Policy]\n# mine\ncom.rfirma.Custodio1=talk\n",
            Some(ADDED_RECORD)
        ),
        "[System Bus Policy]\n# mine\n"
    );
}

#[test]
fn remove_deletes_the_file_only_if_created_and_then_empty() {
    assert_eq!(removed(ADDED, Some(CREATED_RECORD)).0, Edit::DeleteFile);
    assert_eq!(written(ADDED, Some(ADDED_RECORD)), "");
    let other = "[Other]\nx=y\n[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
    assert_eq!(written(other, Some(CREATED_RECORD)), "[Other]\nx=y\n");
    // Only blank lines left: bytes remain, the file stays.
    assert_eq!(
        written(
            "\n[System Bus Policy]\ncom.rfirma.Custodio1=talk\n",
            Some(CREATED_RECORD)
        ),
        "\n"
    );
}

#[test]
fn remove_leaves_the_file_alone_without_the_facts() {
    let changed = "[System Bus Policy]\ncom.rfirma.Custodio1=own\n";
    assert_eq!(
        removed(changed, Some(CREATED_RECORD)),
        (
            Edit::Write(changed.into()),
            RemoveOutcome::ChangedByPerson("own".into())
        )
    );
    assert_eq!(
        removed(ADDED, None),
        (Edit::Write(ADDED.into()), RemoveOutcome::NoRecord)
    );
    for created in [false, true] {
        let record = Some(Record {
            added_key: false,
            created_group: created,
            created_file: created,
        });
        assert_eq!(
            removed(ADDED, record),
            (Edit::Write(ADDED.into()), RemoveOutcome::NotAdded)
        );
    }
    let absent = "[System Bus Policy]\nb=2\n";
    assert_eq!(
        removed(absent, Some(CREATED_RECORD)),
        (Edit::Write(absent.into()), RemoveOutcome::KeyAbsent)
    );
    assert_eq!(
        removed("", Some(CREATED_RECORD)),
        (Edit::Write(Vec::new()), RemoveOutcome::KeyAbsent)
    );
}

#[test]
fn add_then_remove_gives_back_the_original() {
    let fixtures = [
        "",
        "# top\n\n[Context]\nshared=network;\n",
        "[Context]\nx=y",
        "[Context]\r\nx=y\r\n",
        "[Context]\nx=y\n\n[System Bus Policy]\n# c\nb=2\n\n[Last]\nz=1\n",
        "[System Bus Policy]\nb=2",
        "[System Bus Policy]\r\nb=2\r\n[Z]\r\n",
        "[A]\n[System Bus Policy]\nx=1\n[B]\n[System Bus Policy]\ny=2",
        // An empty group that was already there is not ours to remove.
        "[System Bus Policy]\n",
        "[System Bus Policy]\n\n[Z]\nx=y\n",
    ];
    for original in fixtures {
        let out = add(Some(original.as_bytes())).expect("adds");
        let record = Record {
            added_key: true,
            created_group: out.created_group,
            created_file: false,
        };
        let with = added(original);
        assert_eq!(written(&with, Some(record)), original, "{original:?}");
    }
    assert!(
        !add(Some(b"[System Bus Policy]\n"))
            .expect("adds")
            .created_group
    );
    assert!(add(Some(b"[A]\n")).expect("adds").created_group);
    let created = add(None).expect("adds");
    assert_eq!(
        remove(&created.bytes, Some(CREATED_RECORD))
            .expect("ok")
            .edit,
        Edit::DeleteFile
    );
}

#[test]
fn the_fuzz_entry_point_holds_on_the_fixtures() {
    for input in [
        &b""[..],
        ADDED.as_bytes(),
        b"[System Bus Policy]\n",
        b"[A]\nx=y",
        b"[System Bus Policy]\ncom.rfirma.Custodio1=none\n",
    ] {
        assert_eq!(
            custodio_cli::flatpak_override::fuzz_flatpak_override(input),
            Ok(())
        );
    }
    for input in [&b"\xff"[..], b"k=v", b"[A]\n=v\n", b"[A]\nk\x01=v\n"] {
        assert!(custodio_cli::flatpak_override::fuzz_flatpak_override(input).is_err());
    }
}

#[test]
fn error_messages_name_the_problem() {
    assert!(Error::TooLarge.to_string().contains("larger than 65536"));
    assert!(Error::LineTooLong(3).to_string().contains("line 3"));
    assert!(Error::TooManyLines.to_string().contains("2048"));
    assert!(Error::NotUtf8.to_string().contains("UTF-8"));
    assert!(Error::Malformed(7).to_string().contains("line 7"));
}

#[test]
fn only_dropped_accepts_our_lines_and_nothing_else() {
    let before = b"[A]\nx=y\n[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
    assert!(!only_dropped(before, b"[A]\nx=y\n", false));
    assert!(only_dropped(before, b"[A]\nx=y\n", true));
    assert!(!only_dropped(before, before, true));
    assert!(only_dropped(
        before,
        b"[A]\nx=y\n[System Bus Policy]\n",
        false
    ));
    assert!(!only_dropped(
        before,
        b"[A]\nx=y\n[System Bus Policy]\ncom.rfirma.Custodio1=talk\nz\n",
        true
    ));
    assert!(!only_dropped(b"\xff", b"", true));
    // A header dropped from a group that still has keys, or a key outside our group, is not ours to drop.
    let keys = b"[A]\nx=y\n[System Bus Policy]\nb=2\ncom.rfirma.Custodio1=talk\n";
    assert!(!only_dropped(keys, b"[A]\nx=y\nb=2\n", true));
    assert!(only_dropped(
        keys,
        b"[A]\nx=y\n[System Bus Policy]\nb=2\n",
        false
    ));
    let other = b"[A]\ncom.rfirma.Custodio1=talk\n";
    assert!(!only_dropped(other, b"[A]\n", true));
    // Whitespace inside a kept line is compared too.
    assert!(!only_dropped(before, b"[A]\nx=y \n", true));
}

#[test]
fn group_names_and_keys_with_control_characters_are_refused() {
    assert_eq!(parse(b"[a\x01b]\n"), Err(Error::Malformed(1)));
    assert_eq!(parse(b"[A]\nk\x01=v\n"), Err(Error::Malformed(2)));
}

#[test]
fn remove_keeps_the_group_when_other_keys_follow_our_key() {
    let text = "[System Bus Policy]\ncom.rfirma.Custodio1=talk\nother=x\n";
    assert_eq!(
        written(text, Some(ADDED_RECORD)),
        "[System Bus Policy]\nother=x\n"
    );
}
