//! A `15s` key: a batch neither uses nor creates a remembered approval.

use super::{Rig, start};
use crate::bus::{TestResult, sign};
use crate::common::{CKM_ECDSA, digest, uid};
use custodiod::store::Policy;

async fn sign_one(rig: &Rig) -> Result<(), String> {
    sign(&rig.f.client, "ec", CKM_ECDSA, &digest())
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let rig = start().await?;
    rig.f.store.set_policy(uid(), "ec", Policy::Fifteen)?;
    Ok(rig)
}

#[test]
fn an_approved_sign_does_not_cover_a_batch() -> TestResult {
    zbus::block_on(async {
        let rig = rig().await?;
        sign_one(&rig).await?;
        sign_one(&rig).await?;
        assert_eq!(rig.questions(), 1, "the approval of the Sign is live");
        rig.batch_of(CKM_ECDSA, 2).await?;
        assert_eq!(rig.questions(), 2, "the batch asked");
        rig.batch_of(CKM_ECDSA, 2).await?;
        assert_eq!(rig.questions(), 3, "and asks again");
        // The approval of the Sign is as it was.
        sign_one(&rig).await?;
        assert_eq!(rig.questions(), 3);
        Ok(())
    })
}

#[test]
fn an_approved_batch_creates_no_approval_for_sign() -> TestResult {
    zbus::block_on(async {
        let rig = rig().await?;
        rig.batch_of(CKM_ECDSA, 3).await?;
        assert_eq!(rig.questions(), 1);
        sign_one(&rig).await?;
        assert_eq!(rig.questions(), 2, "the Sign asked");
        sign_one(&rig).await?;
        assert_eq!(
            rig.questions(),
            2,
            "the Sign's own approval is the one in use"
        );
        Ok(())
    })
}
