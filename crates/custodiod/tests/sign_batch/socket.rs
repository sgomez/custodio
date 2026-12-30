//! The snap socket does not serve `SignBatch`: an unknown method, and nothing is asked.

use crate::bus::TestResult;
use crate::snap_socket_sign::{Options, Rig};
use custodiod::dbus::{BUS_NAME, OBJECT_PATH};

#[test]
fn the_snap_socket_does_not_know_sign_batch() -> TestResult {
    let rig = Rig::start(&Options::default())?;
    let client = rig.client()?;
    let body = ("ec", 0x1041_u32, 0_u32, 0_u32, vec![vec![1_u8; 32]], "");
    let reply = zbus::block_on(client.call_method(
        None::<&str>,
        OBJECT_PATH,
        Some(BUS_NAME),
        "SignBatch",
        &body,
    ));
    let unknown = zbus::block_on(client.call_method(
        None::<&str>,
        OBJECT_PATH,
        Some(BUS_NAME),
        "NoSuchMethodAtAll",
        &(),
    ));
    let name = |r: zbus::Result<zbus::Message>| {
        r.err().map(|e| {
            e.to_string()
                .split(':')
                .next()
                .unwrap_or_default()
                .to_owned()
        })
    };
    let wanted = name(unknown);
    assert_eq!(
        wanted.as_deref(),
        Some("org.freedesktop.DBus.Error.UnknownMethod")
    );
    assert_eq!(name(reply), wanted);
    assert!(rig.calls().is_empty());
    assert_eq!(rig.sink.entries().len(), 0);
    assert_eq!(rig.sink.operation_entries().len(), 0);
    Ok(())
}
