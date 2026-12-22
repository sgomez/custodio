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
    /// [`add`] wrote the `[System Bus Policy]` header itself (it was not in the file).
    pub created_group: bool,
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
            created_group: false,
        });
    }
    let entry = format!("{KEY}={TALK}");
    let mut bytes = Vec::new();
    let created_group = first_section(&lines).is_none();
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
        created_group,
    })
}

/// What the record says: this is `Some` only when a record exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub added_key: bool,
    /// The group header was written by Custodio: only then may it be removed.
    pub created_group: bool,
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

/// The remove edit. The group header goes only when the record says Custodio created it and it is then empty (a header
/// that was in the file before stays, so `disable` after `enable` gives the original bytes). Without a record, or when the record says the key was not added, nothing is removed.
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
    let group_removed = record.created_group && empty && others.count() == 0;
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
/// For input that parses: `add` then `remove` (record facts from add's result) gives the input back exactly; `remove` on
/// the raw input, with every record, keeps the input byte for byte unless the key is `talk` and added, and then drops
/// only our key line and, when `created_group` is set, the header of a group left with nothing but blank lines.
/// Input that is refused gives an error, and no bytes, from every edit.
///
/// # Errors
/// The input is refused by [`parse`]; the fuzz target ignores it.
///
/// # Panics
/// When an invariant breaks, which is what fails a fuzz run.
#[must_use = "an Err is input that was refused"]
pub fn fuzz_flatpak_override(data: &[u8]) -> Result<(), Error> {
    let mut records = vec![None];
    for added_key in [false, true] {
        for created_group in [false, true] {
            for created_file in [false, true] {
                records.push(Some(Record {
                    added_key,
                    created_group,
                    created_file,
                }));
            }
        }
    }
    let missing = add(None).expect("a missing file is added to");
    assert!(missing.created_group);
    let back = remove(
        &missing.bytes,
        Some(Record {
            added_key: true,
            created_group: true,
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
            created_group: added.created_group,
            created_file: false,
        };
        let back = remove(&added.bytes, Some(record)).expect("own output parses");
        assert_eq!(back.edit, Edit::Write(data.to_vec()));
    } else {
        assert_eq!(added.bytes, data);
        assert!(!added.created_group);
    }
    for record in records {
        let removal = remove(data, record).expect("input that parses is removed from");
        let removes = record.is_some_and(|r| r.added_key) && value.as_deref() == Some(TALK);
        match removal.edit {
            Edit::Write(bytes) if !removes => assert_eq!(bytes, data),
            Edit::Write(bytes) => {
                assert!(matches!(removal.outcome, RemoveOutcome::Removed { .. }));
                assert!(only_dropped(
                    data,
                    &bytes,
                    record.is_some_and(|r| r.created_group)
                ));
                assert!(parse(&bytes).is_ok());
            }
            Edit::DeleteFile => {
                assert!(removes && record.is_some_and(|r| r.created_file));
            }
        }
    }
    Ok(())
}

/// `after` is `before` without our key line (one line, in a [`GROUP`] group) and, only when `group_may_go`, without the
/// header of a group that had nothing but blank lines once our key was gone. Other lines are compared byte for byte.
#[must_use]
pub fn only_dropped(before: &[u8], after: &[u8], group_may_go: bool) -> bool {
    let (Ok(before), Ok(after)) = (std::str::from_utf8(before), std::str::from_utf8(after)) else {
        return false;
    };
    let before: Vec<&str> = before.lines().collect();
    let is_header = |l: &str| l.trim().starts_with('[');
    let is_key = |l: &str| l.split_once('=').is_some_and(|(k, _)| k.trim() == KEY);
    let mut kept = after.lines().peekable();
    let mut dropped = Vec::new();
    for (i, line) in before.iter().enumerate() {
        if kept.peek() == Some(line) {
            kept.next();
        } else {
            dropped.push(i);
        }
    }
    if kept.next().is_some() {
        return false;
    }
    let group_of = |i: usize| (0..i).rev().find(|&j| is_header(before[j]));
    let (keys, headers): (Vec<usize>, Vec<usize>) =
        dropped.iter().partition(|&&i| !is_header(before[i]));
    let [key] = keys[..] else {
        return false;
    };
    if !is_key(before[key])
        || group_of(key).is_none_or(|h| before[h].trim() != format!("[{GROUP}]"))
    {
        return false;
    }
    match headers[..] {
        [] => true,
        [h] => {
            let end = (h + 1..before.len())
                .find(|&j| is_header(before[j]))
                .unwrap_or(before.len());
            group_may_go
                && group_of(key) == Some(h)
                && (h + 1..end).all(|j| j == key || before[j].trim().is_empty())
        }
        _ => false,
    }
}
