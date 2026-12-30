//! The confirmation policy of a key: stored with the record, `always` as v0.10.0 writes it.
// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::records::one_of_each;
use super::*;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// The record files written by v0.10.0 (`docs/findings/F234.md` has the command), one per kind.
fn v0_10_0() -> Vec<(String, Vec<u8>)> {
    ["tpm", "encrypted-tpm", "encrypted-host"]
        .map(|k| {
            let bytes = fs::read(format!("{FIXTURES}/v0.10.0-{k}.record")).unwrap();
            (k.to_owned(), bytes)
        })
        .into()
}

/// The bytes of `record` with the policy trailer replaced by `trailer`, as a version 2 record.
fn v2_with(record: &Record, trailer: &[u8]) -> Vec<u8> {
    let mut bytes = record.encode().unwrap();
    bytes[record::MAGIC.len()] = 2;
    bytes.extend_from_slice(trailer);
    bytes
}

#[test]
fn v0_10_0_records_read_always_and_encode_to_the_same_bytes() {
    for (kind, bytes) in v0_10_0() {
        let record = Record::decode(&bytes).unwrap();
        assert_eq!(record.id(), kind);
        assert_eq!(record.policy(), Policy::Always);
        assert_eq!(record.policy_fault(), None);
        assert_eq!(record.encode().unwrap(), bytes, "{kind}");
    }
}

#[test]
fn always_record_is_version_1_with_no_extra_bytes() {
    for record in one_of_each() {
        let always = record.encode().unwrap();
        assert_eq!(always[record::MAGIC.len()], 1);
        let fifteen = record
            .clone()
            .with_policy(Policy::Fifteen)
            .encode()
            .unwrap();
        assert_eq!(fifteen[record::MAGIC.len()], 2);
        assert_eq!(fifteen[record::MAGIC.len() + 1..], {
            let mut rest = always[record::MAGIC.len() + 1..].to_vec();
            rest.extend_from_slice(b"\x0315s");
            rest
        });
    }
}

#[test]
fn each_value_survives_reopening_the_store() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("s");
    let store = KeyStore::open(&dir)?;
    for (i, policy) in [Policy::Always, Policy::Fifteen].into_iter().enumerate() {
        let record = rec(OWNER, &format!("k{i}"), b"cert").with_policy(policy);
        store.put(&record)?;
    }
    drop(store);
    let store = KeyStore::open(&dir)?;
    for (id, policy) in [("k0", Policy::Always), ("k1", Policy::Fifteen)] {
        let got = store.get(OWNER, id)?;
        assert_eq!((got.policy(), got.policy_fault()), (policy, None));
    }
    assert_eq!(Policy::Always.wire(), "always");
    assert_eq!(Policy::Fifteen.wire(), "15s");
    Ok(())
}

#[test]
fn unknown_policy_reads_always_and_says_unknown() {
    let base = rec(OWNER, "k", b"cert");
    for value in [&b"30s"[..], b"always", b"", b"15S", b"15s "] {
        let mut trailer = vec![u8::try_from(value.len()).unwrap()];
        trailer.extend_from_slice(value);
        let got = Record::decode(&v2_with(&base, &trailer)).unwrap();
        assert_eq!(got.policy(), Policy::Always, "{value:?}");
        assert_eq!(got.policy_fault(), Some(PolicyFault::Unknown), "{value:?}");
        assert_eq!(got.certificate(), b"cert");
    }
}

#[test]
fn unreadable_garbage_policy_reads_always_and_says_unreadable() {
    let base = rec(OWNER, "k", b"cert");
    for trailer in [
        &b""[..],          // a version 2 record with no policy at all
        b"\x03",           // length with no value
        b"\x0315",         // cut short
        b"\x0315s\0",      // followed by more
        b"\x02\xff\xfe",   // not text
        b"\x0315s\x0315s", // doubled
    ] {
        let got = Record::decode(&v2_with(&base, trailer)).unwrap();
        assert_eq!(got.policy(), Policy::Always, "{trailer:?}");
        assert!(
            matches!(
                got.policy_fault(),
                Some(PolicyFault::Unreadable | PolicyFault::Unknown)
            ),
            "{trailer:?}"
        );
    }
    let cut = Record::decode(&v2_with(&base, b"\x0315")).unwrap();
    assert_eq!(cut.policy_fault(), Some(PolicyFault::Unreadable));
    let long = Record::decode(&v2_with(&base, b"\x0315s\0")).unwrap();
    assert_eq!(long.policy_fault(), Some(PolicyFault::Unreadable));
    let none = Record::decode(&v2_with(&base, b"")).unwrap();
    assert_eq!(none.policy_fault(), Some(PolicyFault::Unreadable));
    assert_eq!(PolicyFault::Unknown.name(), "unknown");
    assert_eq!(PolicyFault::Unreadable.name(), "unreadable");
}

#[test]
fn a_record_with_a_broken_policy_is_still_a_key_in_the_store() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = KeyStore::open(tmp.path().join("s"))?;
    let record = rec(OWNER, "broken", b"cert");
    store.put(&rec(OWNER, "fine", b"other"))?;
    let path = area(&store).join("broken");
    write_synced(&path, &v2_with(&record, b"\x02\xff\xfe"))?;
    let got = store.get(OWNER, "broken")?;
    assert_eq!(got.policy(), Policy::Always);
    assert_eq!(got.policy_fault(), Some(PolicyFault::Unknown));
    assert!(store.get(OWNER, "fine")?.policy_fault().is_none());
    assert_eq!(store.list(OWNER)?, ["broken", "fine"]);
    // Replacing the certificate rewrites the record as `always`, without the fault.
    store.replace_certificate(OWNER, "broken", b"new")?;
    assert_eq!(store.get(OWNER, "broken")?.policy_fault(), None);
    Ok(())
}

#[test]
fn replace_certificate_keeps_the_policy() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = KeyStore::open(tmp.path().join("s"))?;
    store.put(&rec(OWNER, "k", b"old").with_policy(Policy::Fifteen))?;
    store.replace_certificate(OWNER, "k", b"new")?;
    let got = store.get(OWNER, "k")?;
    assert_eq!(
        (got.policy(), got.certificate()),
        (Policy::Fifteen, &b"new"[..])
    );
    Ok(())
}

#[test]
fn delete_drops_the_policy_and_a_new_key_does_not_inherit_it() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = KeyStore::open(tmp.path().join("s"))?;
    store.put(&rec(OWNER, "k", b"old").with_policy(Policy::Fifteen))?;
    store.remove(OWNER, "k")?;
    assert_eq!(
        fs::read_dir(area(&store))?.count(),
        0,
        "nothing of the key is left"
    );
    store.put(&rec(OWNER, "k", b"new"))?;
    assert_eq!(store.get(OWNER, "k")?.policy(), Policy::Always);
    Ok(())
}

#[test]
fn a_fifteen_second_key_does_not_break_list_or_another_key() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = KeyStore::open(tmp.path().join("s"))?;
    store.put(&rec(OWNER, "a", b"a").with_policy(Policy::Fifteen))?;
    store.put(&rec(OWNER, "b", b"b"))?;
    assert_eq!(store.list(OWNER)?, ["a", "b"]);
    assert_eq!(store.get(OWNER, "b")?.policy(), Policy::Always);
    assert_eq!(mode(&area(&store).join("a"))?, 0o600);
    Ok(())
}
