//! The confirmation policy of a key as the service keeps it: a new import is `always` with the bytes
//! of v0.10.0, a policy that cannot be used reads as `always`, keeps the key usable and is journalled
//! once per read, and a deleted key's policy goes with it. Private bus, fake polkit that approves.

// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use crate::bus;
use crate::common;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use custodiod::audit::MemorySink;
use custodiod::store::{KeyStore, Policy, PolicyFault, Record};

use bus::{Answer, Fixture, TestResult, call, sign};
use common::{CKM_ECDSA, EC_P12, PASSWORD, digest, import_via_bus, uid};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

async fn start() -> Result<(Fixture, Arc<MemorySink>), Box<dyn std::error::Error>> {
    let sink = Arc::new(MemorySink::default());
    let f = common::fixture(Answer::Yes, &sink).await?;
    Ok((f, sink))
}

fn key_file(f: &Fixture, id: &str) -> PathBuf {
    f.store.dir().join(uid().to_string()).join(id)
}

/// Rewrites the key's file as a version 2 record with `trailer` after the v0.10.0 layout.
fn write_policy(f: &Fixture, id: &str, trailer: &[u8]) -> TestResult {
    let mut bytes = f.store.get(uid(), id)?.encode()?;
    bytes[8] = 2;
    bytes.extend_from_slice(trailer);
    fs::write(key_file(f, id), bytes)?;
    Ok(())
}

fn set_policy(f: &Fixture, id: &str, policy: Policy) -> TestResult {
    let record = f.store.get(uid(), id)?.with_policy(policy);
    f.store.remove(uid(), id)?;
    f.store.put(&record)?;
    Ok(())
}

async fn signs(f: &Fixture, id: &str) -> TestResult {
    let sig = sign(&f.client, id, CKM_ECDSA, &digest()).await?;
    assert_ne!(sig.len(), 0);
    Ok(())
}

#[test]
fn import_is_always() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start().await?;
        import_via_bus(&f, "k", EC_P12, PASSWORD).await?;
        let record = f.store.get(uid(), "k")?;
        assert_eq!(
            (record.policy(), record.policy_fault()),
            (Policy::Always, None)
        );
        signs(&f, "k").await?;
        assert_eq!(sink.policy_fallbacks().len(), 0);
        Ok(())
    })
}

#[test]
fn always_bytes_after_import() -> TestResult {
    zbus::block_on(async {
        let (f, _sink) = start().await?;
        import_via_bus(&f, "k", EC_P12, PASSWORD).await?;
        let bytes = fs::read(key_file(&f, "k"))?;
        // The v0.10.0 layout, version 1, and no file besides the record.
        assert_eq!(bytes[8], 1);
        assert_eq!(bytes, f.store.get(uid(), "k")?.encode()?);
        let fixture = fs::read(format!("{FIXTURES}/v0.10.0-encrypted-host.record"))?;
        assert_eq!(fixture[8], 1);
        let names: Vec<_> = fs::read_dir(key_file(&f, "k").parent().ok_or("area")?)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<Result<_, _>>()?;
        assert_eq!(names, ["k"]);
        Ok(())
    })
}

#[test]
fn old_key_reads_always() -> TestResult {
    let (tmp, sink) = (tempfile::tempdir()?, MemorySink::default());
    let store = KeyStore::open(tmp.path().join("s"))?;
    let area = store.dir().join("1000");
    fs::create_dir(&area)?;
    fs::set_permissions(&area, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    for kind in ["tpm", "encrypted-tpm", "encrypted-host"] {
        let file = area.join(kind);
        fs::write(
            &file,
            fs::read(format!("{FIXTURES}/v0.10.0-{kind}.record"))?,
        )?;
        fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        let record = store.get(1000, kind)?;
        assert_eq!(
            (record.policy(), record.policy_fault()),
            (Policy::Always, None)
        );
        custodiod::audit::report_policy_fallback(&sink, &record);
    }
    assert_eq!(sink.policy_fallbacks().len(), 0);
    Ok(())
}

#[test]
fn each_value_is_stored_and_the_key_still_signs() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start().await?;
        import_via_bus(&f, "k", EC_P12, PASSWORD).await?;
        for policy in [Policy::Fifteen, Policy::Always] {
            set_policy(&f, "k", policy)?;
            let reopened = KeyStore::open(f.store.dir())?;
            assert_eq!(reopened.get(uid(), "k")?.policy(), policy);
            assert_eq!(
                fs::read(key_file(&f, "k"))?[8],
                if policy == Policy::Always { 1 } else { 2 }
            );
            signs(&f, "k").await?;
        }
        assert_eq!(sink.policy_fallbacks().len(), 0);
        Ok(())
    })
}

#[test]
fn unknown_value_reads_always_and_journals_once_per_read() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start().await?;
        import_via_bus(&f, "k", EC_P12, PASSWORD).await?;
        write_policy(&f, "k", b"\x0330s")?;
        assert_eq!(f.store.get(uid(), "k")?.policy(), Policy::Always);
        signs(&f, "k").await?;
        assert_eq!(
            sink.policy_fallbacks(),
            vec![(uid(), "k".to_owned(), PolicyFault::Unknown)]
        );
        signs(&f, "k").await?;
        assert_eq!(sink.policy_fallbacks().len(), 2);
        Ok(())
    })
}

#[test]
fn unreadable_garbage_policy_reads_always_and_journals() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start().await?;
        import_via_bus(&f, "k", EC_P12, PASSWORD).await?;
        import_via_bus(&f, "other", EC_P12, PASSWORD).await?;
        write_policy(&f, "k", b"\x09\xff")?;
        signs(&f, "k").await?;
        signs(&f, "other").await?;
        assert_eq!(
            sink.policy_fallbacks(),
            vec![(uid(), "k".to_owned(), PolicyFault::Unreadable)]
        );
        let listed: Vec<(String, String, String, Vec<u8>)> = call(&f.client, "ListKeys", &())
            .await?
            .body()
            .deserialize()?;
        assert_eq!(listed.len(), 2);
        Ok(())
    })
}

#[test]
fn reimport_same_id() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start().await?;
        import_via_bus(&f, "k", EC_P12, PASSWORD).await?;
        set_policy(&f, "k", Policy::Fifteen)?;
        call(&f.client, "DeleteKey", &("k",)).await?;
        let area = key_file(&f, "k").parent().ok_or("area")?.to_owned();
        assert_eq!(
            fs::read_dir(&area)?.count(),
            0,
            "nothing of the key is left"
        );
        import_via_bus(&f, "k", EC_P12, PASSWORD).await?;
        let record: Record = f.store.get(uid(), "k")?;
        assert_eq!(
            (record.policy(), record.policy_fault()),
            (Policy::Always, None)
        );
        assert_eq!(fs::read_dir(&area)?.count(), 1);
        assert_eq!(sink.policy_fallbacks().len(), 0);
        Ok(())
    })
}
