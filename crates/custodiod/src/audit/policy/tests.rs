// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use super::*;
use crate::audit::MemorySink;
use crate::creds::memory::MemoryCreds;
use crate::store::{Kind, Protected};

#[test]
fn fields_carry_the_id_the_key_and_the_reason_and_nothing_secret() {
    for fault in [PolicyFault::Unknown, PolicyFault::Unreadable] {
        let f = fields(1000, "my-key", fault);
        let get = |n: &str| f.iter().find(|(k, _)| *k == n).map(|(_, v)| v.as_str());
        assert_eq!(get("MESSAGE_ID"), Some(POLICY_FALLBACK_MESSAGE_ID));
        assert_eq!(get("PRIORITY"), Some("4"));
        assert_eq!(get("SYSLOG_IDENTIFIER"), Some("custodiod"));
        assert_eq!(get("CUSTODIO_OWNER_UID"), Some("1000"));
        assert_eq!(get("CUSTODIO_KEY_ID"), Some("my-key"));
        assert_eq!(get(POLICY_FAULT_FIELD), Some(fault.name()));
        assert!(get("MESSAGE").is_some_and(|m| m.contains("my-key") && m.contains(fault.name())));
        assert_eq!(f.len(), 7, "no caller, certificate or key field");
    }
}

#[test]
fn report_journals_a_fallback_once_per_read_and_a_clean_key_never() {
    let sink = MemorySink::default();
    let plain = secrecy::SecretSlice::from(b"x".to_vec());
    let sealed = crate::creds::seal(&MemoryCreds::host(), "t", &plain)
        .unwrap_or_else(|e| panic!("seal: {e:?}"));
    let clean = Record::new(
        7,
        "k",
        Kind::EncryptedHost,
        b"c",
        Protected::from_sealed(&sealed),
    )
    .unwrap_or_else(|e| panic!("record: {e}"));
    report(&sink, &clean);
    assert_eq!(sink.policy_fallbacks().len(), 0);
    let mut bytes = clean.encode().unwrap_or_else(|e| panic!("encode: {e}"));
    bytes[8] = 2;
    bytes.extend_from_slice(b"\x02xy");
    let broken = Record::decode(&bytes).unwrap_or_else(|e| panic!("decode: {e}"));
    report(&sink, &broken);
    report(&sink, &broken);
    assert_eq!(
        sink.policy_fallbacks(),
        vec![(7, "k".to_owned(), PolicyFault::Unknown); 2]
    );
}
