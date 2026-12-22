//! The Flatpak user override file of an app (`~/.local/share/flatpak/overrides/<app>`, a `GKeyFile`) and the two edits
//! `custodio setup browsers` makes to it: add `com.rfirma.Custodio1=talk` to `[System Bus Policy]` (Design 1.3) and take
//! back only what that added (Design 2.3). Pure: bytes in, bytes out, no file system and no `flatpak`.
//!
//! The parser is bounded ([`MAX_FILE_LEN`], [`MAX_LINE_LEN`], [`MAX_LINES`]) and strict: an over-limit, non-UTF-8 or
//! malformed file is an [`Error`] and no edit returns bytes for it, so a file is never partially edited. It reads
//! lines as `GKeyFile` does: blank lines and lines starting with `#` are ignored, whitespace around a key, a value and a
//! group header is dropped, `\r\n` ends a line, a group that appears twice is one group, and for a key that appears
//! twice the last one is effective. `key[xx]` is a different key (a translation), never ours.
//!
//! Rules this module pins:
//! - the key is added to the end of the first `[System Bus Policy]` group, after its last key line;
//! - when the file's last line has no newline, the added lines have none either, and the remove edit gives the
//!   original bytes back;
//! - the remove edit drops only the effective line of the key (an earlier duplicate stays);
//! - a group is empty when it has nothing but its header and blank lines; the remove edit then drops the header
//!   (blank lines stay) unless the group appears in another place of the file;
//! - the file is deleted only when the remove edit removed something and no byte is left.

use std::fmt;

/// The group of the permission.
pub const GROUP: &str = "System Bus Policy";
/// The key of the permission.
pub const KEY: &str = "com.rfirma.Custodio1";
/// The value Custodio adds.
pub const TALK: &str = "talk";
/// A file is refused above this many bytes.
pub const MAX_FILE_LEN: usize = 64 * 1024;
/// A line is refused above this many bytes (its line ending not counted).
pub const MAX_LINE_LEN: usize = 4096;
/// A file is refused above this many lines.
pub const MAX_LINES: usize = 2048;

/// Why a file is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    LineTooLong(usize),
    TooManyLines,
    NotUtf8,
    /// The 1-based line that is not `GKeyFile` syntax.
    Malformed(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "the override file is larger than {MAX_FILE_LEN} bytes"),
            Self::LineTooLong(n) => write!(
                f,
                "line {n} of the override file is longer than {MAX_LINE_LEN} bytes"
            ),
            Self::TooManyLines => write!(f, "the override file has more than {MAX_LINES} lines"),
            Self::NotUtf8 => write!(f, "the override file is not valid UTF-8"),
            Self::Malformed(n) => write!(f, "line {n} of the override file is not valid"),
        }
    }
}

impl std::error::Error for Error {}

/// The effective value of [`KEY`] in [`GROUP`], or `None` when absent.
///
/// # Errors
/// The file is over a limit, not UTF-8 or malformed.
pub fn parse(input: &[u8]) -> Result<Option<String>, Error> {
    let lines = scan(checked_text(input)?)?;
    Ok(effective(&lines).map(|i| value_of(&lines[i]).to_owned()))
}

/// What [`add`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddOutcome {
    /// The key was added.
    Added,
    /// The key was already `talk`: not added.
    AlreadyTalk,
    /// The key has another value: the person set it, nothing changed.
    SetByPerson(String),
}

/// The result of [`add`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub bytes: Vec<u8>,
    pub outcome: AddOutcome,
}

/// The add edit. `current` is `None` when the file is missing.
///
/// # Errors
/// The file is refused by [`parse`]; no bytes are returned.
pub fn add(current: Option<&[u8]>) -> Result<Added, Error> {
    let input = current.unwrap_or_default();
    let text = checked_text(input)?;
    let lines = scan(text)?;
    if let Some(i) = effective(&lines) {
        let value = value_of(&lines[i]);
        let outcome = if value == TALK {
            AddOutcome::AlreadyTalk
        } else {
            AddOutcome::SetByPerson(value.to_owned())
        };
        return Ok(Added {
            bytes: input.to_vec(),
            outcome,
        });
    }
    let entry = format!("{KEY}={TALK}");
    let mut bytes = Vec::new();
    if let Some((header, end)) = first_section(&lines) {
        // The last key or group line before `end` is the section's last key, or its header.
        let at = lines[..end]
            .iter()
            .rposition(|l| matches!(l.kind, Kind::Key { .. } | Kind::Group(_)))
            .unwrap_or(header);
        bytes.extend_from_slice(&input[..lines[at].end]);
        push_line(&mut bytes, &lines[at], &entry);
        bytes.extend_from_slice(&input[lines[at].end..]);
    } else {
        bytes.extend_from_slice(input);
        let unterminated = lines.last().is_some_and(|l| !l.terminated());
        if unterminated {
            bytes.push(b'\n');
        }
        let tail = if unterminated { "" } else { "\n" };
        bytes.extend_from_slice(format!("[{GROUP}]\n{entry}{tail}").as_bytes());
    }
    Ok(Added {
        bytes,
        outcome: AddOutcome::Added,
    })
}

/// What the record says: this is `Some` only when a record exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub added_key: bool,
    pub created_file: bool,
}

/// What the remove edit tells the file system to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    /// Write these bytes (the same as the input when nothing was removed).
    Write(Vec<u8>),
    /// Delete the file.
    DeleteFile,
}

/// What [`remove`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveOutcome {
    /// There is no record: nothing removed.
    NoRecord,
    /// The record says Custodio did not add the key.
    NotAdded,
    /// The key is not in the file any more.
    KeyAbsent,
    /// The key has another value than `talk` now: it stays.
    ChangedByPerson(String),
    /// The key was removed, and the group too when `group_removed`.
    Removed { group_removed: bool },
}

/// The result of [`remove`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub edit: Edit,
    pub outcome: RemoveOutcome,
}

/// The remove edit. Without a record, or when the record says the key was not added, nothing is removed.
///
/// # Errors
/// The file is refused by [`parse`]; no bytes are returned.
pub fn remove(input: &[u8], record: Option<Record>) -> Result<Removal, Error> {
    let text = checked_text(input)?;
    let lines = scan(text)?;
    let unchanged = |outcome| Removal {
        edit: Edit::Write(input.to_vec()),
        outcome,
    };
    let Some(record) = record else {
        return Ok(unchanged(RemoveOutcome::NoRecord));
    };
    if !record.added_key {
        return Ok(unchanged(RemoveOutcome::NotAdded));
    }
    let Some(key_line) = effective(&lines) else {
        return Ok(unchanged(RemoveOutcome::KeyAbsent));
    };
    let value = value_of(&lines[key_line]);
    if value != TALK {
        return Ok(unchanged(RemoveOutcome::ChangedByPerson(value.to_owned())));
    }
    let mut dropped = vec![key_line];
    let header = (0..key_line)
        .rev()
        .find(|&i| matches!(lines[i].kind, Kind::Group(_)))
        .unwrap_or(0);
    let end = lines
        .iter()
        .enumerate()
        .skip(key_line)
        .find(|(_, l)| matches!(l.kind, Kind::Group(_)))
        .map_or(lines.len(), |(i, _)| i);
    let others = lines
        .iter()
        .enumerate()
        .filter(|(i, l)| *i != header && matches!(&l.kind, Kind::Group(g) if g == GROUP));
    let empty = (header + 1..end).all(|i| i == key_line || matches!(lines[i].kind, Kind::Blank));
    let group_removed = empty && others.count() == 0;
    if group_removed {
        dropped.push(header);
    }
    let mut bytes = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if !dropped.contains(&i) {
            bytes.extend_from_slice(&input[line.start..line.end]);
        }
    }
    // The last line had no newline and is gone: the newline before it was only a separator.
    if lines.last().is_some_and(|l| !l.terminated())
        && dropped.contains(&(lines.len() - 1))
        && bytes.last() == Some(&b'\n')
    {
        bytes.pop();
    }
    let edit = if record.created_file && bytes.is_empty() {
        Edit::DeleteFile
    } else {
        Edit::Write(bytes)
    };
    Ok(Removal {
        edit,
        outcome: RemoveOutcome::Removed { group_removed },
    })
}

fn checked_text(input: &[u8]) -> Result<&str, Error> {
    if input.len() > MAX_FILE_LEN {
        return Err(Error::TooLarge);
    }
    std::str::from_utf8(input).map_err(|_| Error::NotUtf8)
}

#[derive(Debug)]
enum Kind {
    Blank,
    Comment,
    Group(String),
    /// `ours` is whether the key is in [`GROUP`].
    Key {
        name: String,
        value: String,
        ours: bool,
    },
}

#[derive(Debug)]
struct Line {
    start: usize,
    /// Before the `\n`.
    body_end: usize,
    /// After the `\n`.
    end: usize,
    crlf: bool,
    kind: Kind,
}

impl Line {
    fn terminated(&self) -> bool {
        self.end > self.body_end
    }
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\x0b' | '\x0c')
}

/// Splits into lines and classifies them; the bounds and the syntax are checked here and nowhere else.
fn scan(text: &str) -> Result<Vec<Line>, Error> {
    let mut lines = Vec::new();
    let mut group: Option<String> = None;
    let mut start = 0;
    for raw in text.split_inclusive('\n') {
        let n = lines.len() + 1;
        if n > MAX_LINES {
            return Err(Error::TooManyLines);
        }
        let end = start + raw.len();
        let body = raw.strip_suffix('\n').unwrap_or(raw);
        if body.len() > MAX_LINE_LEN {
            return Err(Error::LineTooLong(n));
        }
        let trimmed = body.trim_matches(is_space);
        let kind = if trimmed.is_empty() {
            Kind::Blank
        } else if trimmed.starts_with('#') {
            Kind::Comment
        } else if let Some(rest) = trimmed.strip_prefix('[') {
            let name = rest.strip_suffix(']').ok_or(Error::Malformed(n))?;
            if name.is_empty() || name.contains(['[', ']']) || name.chars().any(char::is_control) {
                return Err(Error::Malformed(n));
            }
            group = Some(name.to_owned());
            Kind::Group(name.to_owned())
        } else {
            let (name, value) = trimmed.split_once('=').ok_or(Error::Malformed(n))?;
            let name = name.trim_matches(is_space);
            let in_group = group.as_deref().ok_or(Error::Malformed(n))?;
            if name.is_empty() || name.chars().any(char::is_control) {
                return Err(Error::Malformed(n));
            }
            Kind::Key {
                name: name.to_owned(),
                value: value.trim_matches(is_space).to_owned(),
                ours: in_group == GROUP,
            }
        };
        lines.push(Line {
            start,
            body_end: start + body.len(),
            end,
            crlf: body.ends_with('\r') && raw.ends_with('\n'),
            kind,
        });
        start = end;
    }
    Ok(lines)
}

/// The index of the line that holds the effective value of our key: the last one.
fn effective(lines: &[Line]) -> Option<usize> {
    lines
        .iter()
        .rposition(|l| matches!(&l.kind, Kind::Key { name, ours: true, .. } if name == KEY))
}

fn value_of(line: &Line) -> &str {
    match &line.kind {
        Kind::Key { value, .. } => value,
        _ => "",
    }
}

/// The header and the end (exclusive) of the first section of [`GROUP`].
fn first_section(lines: &[Line]) -> Option<(usize, usize)> {
    let header = lines
        .iter()
        .position(|l| matches!(&l.kind, Kind::Group(g) if g == GROUP))?;
    let end = (header + 1..lines.len())
        .find(|&i| matches!(lines[i].kind, Kind::Group(_)))
        .unwrap_or(lines.len());
    Some((header, end))
}

/// Appends `entry` as a line after `after`, in the line ending of `after`; nothing is added at its end when `after` had
/// no line ending of its own, and the separator goes first.
fn push_line(bytes: &mut Vec<u8>, after: &Line, entry: &str) {
    if after.terminated() {
        bytes.extend_from_slice(entry.as_bytes());
        bytes.extend_from_slice(if after.crlf { b"\r\n" } else { b"\n" });
    } else {
        bytes.push(b'\n');
        bytes.extend_from_slice(entry.as_bytes());
    }
}

/// Fuzz entry point.
///
/// For input that parses: `add` then `remove` (record facts from the outcome) gives the input back, except that an empty
/// `[System Bus Policy]` group in the input is dropped; `remove` on the raw input, with every record, keeps the input
/// byte for byte unless the key is `talk` and added, and then drops only our key line and an empty group header.
/// Input that is refused gives an error, and no bytes, from every edit.
///
/// # Errors
/// The input is refused by [`parse`]; the fuzz target ignores it.
///
/// # Panics
/// When an invariant breaks, which is what fails a fuzz run.
#[must_use = "an Err is input that was refused"]
pub fn fuzz_flatpak_override(data: &[u8]) -> Result<(), Error> {
    let records = [
        None,
        Some(Record {
            added_key: false,
            created_file: false,
        }),
        Some(Record {
            added_key: false,
            created_file: true,
        }),
        Some(Record {
            added_key: true,
            created_file: false,
        }),
        Some(Record {
            added_key: true,
            created_file: true,
        }),
    ];
    let missing = add(None).expect("a missing file is added to");
    let back = remove(
        &missing.bytes,
        Some(Record {
            added_key: true,
            created_file: true,
        }),
    )
    .expect("own output parses");
    assert_eq!(back.edit, Edit::DeleteFile);

    let value = match parse(data) {
        Ok(value) => value,
        Err(e) => {
            assert!(add(Some(data)).is_err());
            for record in records {
                assert!(remove(data, record).is_err());
            }
            return Err(e);
        }
    };
    let added = add(Some(data)).expect("input that parses is added to");
    assert_eq!(
        parse(&added.bytes).expect("own output parses").as_deref(),
        value.as_deref().or(Some(TALK))
    );
    if added.outcome == AddOutcome::Added {
        let record = Record {
            added_key: true,
            created_file: false,
        };
        match remove(&added.bytes, Some(record))
            .expect("own output parses")
            .edit
        {
            Edit::Write(bytes) => assert!(bytes == data || only_dropped(data, &bytes, 1)),
            Edit::DeleteFile => panic!("a file that was not created is never deleted"),
        }
    } else {
        assert_eq!(added.bytes, data);
    }
    for record in records {
        let removal = remove(data, record).expect("input that parses is removed from");
        let removes = record.is_some_and(|r| r.added_key) && value.as_deref() == Some(TALK);
        match removal.edit {
            Edit::Write(bytes) if !removes => assert_eq!(bytes, data),
            Edit::Write(bytes) => {
                assert!(matches!(removal.outcome, RemoveOutcome::Removed { .. }));
                assert!(only_dropped(data, &bytes, 2));
                assert!(parse(&bytes).is_ok());
            }
            Edit::DeleteFile => {
                assert!(removes && record.is_some_and(|r| r.created_file));
            }
        }
    }
    Ok(())
}

/// `after` is `before` without at most `max` lines, each our key or the header of our group (compared without the
/// whitespace around the lines).
#[must_use]
pub fn only_dropped(before: &[u8], after: &[u8], max: usize) -> bool {
    let (Ok(before), Ok(after)) = (std::str::from_utf8(before), std::str::from_utf8(after)) else {
        return false;
    };
    let mut kept = after.lines().map(str::trim).peekable();
    let mut dropped = 0;
    for line in before.lines().map(str::trim) {
        if kept.peek() == Some(&line) {
            kept.next();
        } else if line == format!("[{GROUP}]")
            || line.split_once('=').is_some_and(|(k, _)| k.trim() == KEY)
        {
            dropped += 1;
        } else {
            return false;
        }
    }
    kept.next().is_none() && dropped <= max
}
