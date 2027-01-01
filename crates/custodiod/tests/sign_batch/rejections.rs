//! Every argument the call refuses as `InvalidArgs` before anything else, and the order of the checks after that.

use super::{Rig, item, params, start, start_as};
use crate::bus::TestResult;
use crate::common::{CKM_ECDSA, CKM_RSA_PKCS, EC_P12, NoCredentials, PASSWORD, uid};
use custodiod::audit::MemorySink;
use std::sync::Arc;
use zbus::Connection;

const INVALID: &str = "com.rfirma.Custodio1.Error.InvalidArgs";
const NO_SUCH_KEY: &str = "com.rfirma.Custodio1.Error.NoSuchKey";

fn ec_items(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| item(CKM_ECDSA, i)).collect()
}

async fn refused(rig: &Rig, id: &str, p: (u32, u32, u32), items: &[Vec<u8>], title: &str) {
    assert_eq!(
        rig.batch(id, p, items, title).await,
        Err(INVALID.to_owned()),
        "{id} {p:?} {} items {title:?}",
        items.len()
    );
}

#[test]
fn every_rejected_argument_fails_the_whole_call_and_asks_nothing() -> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        let (_, ec) = params(CKM_ECDSA);
        let good = ec_items(2);
        // The list: empty, one more than the maximum of 8 (docs/findings/F228.md).
        refused(&rig, "ec", ec, &[], "").await;
        refused(&rig, "ec", ec, &ec_items(9), "").await;
        // One item outside `Sign`'s bound, first, in the middle and last.
        let big = vec![7u8; 1025];
        for at in 0..3 {
            let mut items = ec_items(3);
            items[at] = big.clone();
            refused(&rig, "ec", ec, &items, "").await;
        }
        // The key id, the mechanism, the hash and the salt, as for `Sign`.
        refused(&rig, "bad id!", ec, &good, "").await;
        refused(&rig, "ec", (0x9999, 0, 0), &good, "").await;
        refused(&rig, "ec", (CKM_ECDSA, 1, 0), &good, "").await;
        refused(&rig, "ec", (CKM_ECDSA, 0, 1), &good, "").await;
        refused(&rig, "rsa", (super::CKM_RSA_PKCS_PSS, 0, 32), &good, "").await;
        refused(&rig, "rsa", (CKM_RSA_PKCS, super::CKM_SHA256, 0), &good, "").await;
        // The title: markup, a control character, a line break, too long.
        for title in ["<b>x</b>", "a\u{1}b", "two\nlines", &"t".repeat(65)] {
            refused(&rig, "ec", ec, &good, title).await;
        }
        rig.nothing_happened();
        // The bounds themselves are accepted: the same call with 8 items and a title of 64 characters signs.
        let signed = rig.batch("ec", ec, &ec_items(8), &"t".repeat(64)).await;
        assert_eq!(signed.map(|s| s.len()), Ok(8));
        Ok(())
    })
}

#[test]
fn a_bad_argument_with_a_missing_key_is_invalid_args_not_no_such_key() -> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        let (_, ec) = params(CKM_ECDSA);
        refused(&rig, "nobody", ec, &[], "").await;
        refused(&rig, "nobody", ec, &ec_items(1), "<").await;
        rig.nothing_happened();
        Ok(())
    })
}

#[test]
fn a_missing_key_and_another_users_key_are_no_such_key_and_ask_nothing() -> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        let (_, ec) = params(CKM_ECDSA);
        let other = uid().wrapping_add(1);
        custodiod::import::import_p12(
            &rig.f.store,
            &custodiod::creds::memory::MemoryCreds::host(),
            &custodiod::tpm::open::NoTpm,
            other,
            "theirs",
            EC_P12,
            &secrecy::SecretString::from(PASSWORD.to_owned()),
        )?;
        for id in ["nobody", "theirs"] {
            assert_eq!(
                rig.batch(id, ec, &ec_items(2), "").await,
                Err(NO_SUCH_KEY.to_owned())
            );
        }
        rig.nothing_happened();
        Ok(())
    })
}

#[test]
fn a_caller_that_cannot_be_identified_is_refused_before_polkit() -> TestResult {
    zbus::block_on(async {
        let sink = Arc::new(MemorySink::default());
        let rig = start_as(|_: &Connection| NoCredentials, sink.clone(), sink).await?;
        let (_, ec) = params(CKM_ECDSA);
        assert_eq!(
            rig.batch("ec", ec, &ec_items(2), "").await,
            Err("com.rfirma.Custodio1.Error.AuthorizationUnavailable".to_owned())
        );
        // No question, no signature and no entry of any kind: the call never reached polkit.
        rig.nothing_happened();
        Ok(())
    })
}
