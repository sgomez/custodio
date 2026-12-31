#!/usr/bin/python3 -I
"""One SignBatch call on the system bus, as the user running it, for the batch-* cases (F242). The PKCS#11 module and the CLI do not offer batches, so this is the client
(GLib's D-Bus, from python3-gi, keeps the error name that busctl drops: e2e/owner-call.py). Usage: batch-call.py DIR NAME KEY rsa|ec TITLE [COUNT]
Makes COUNT items (default 3; DIR/item0.bin.. must exist), hashes each with SHA-256 (RSA: the DigestInfo, CKM_RSA_PKCS; EC: the digest, CKM_ECDSA, and the raw r||s is turned into
DER for openssl) and calls SignBatch with a timeout of 120 s, longer than the person's answer. Writes DIR/NAME.pid, NAME.title (the title's bytes), NAME.reply (`ok`, or
`error <D-Bus error name>`), NAME.seconds (the time from the call to the reply or the error, on a monotonic clock) and, for a reply, NAME.sig0.. one per signature. Exit 0 when a reply or an error reply was recorded."""
import hashlib
import os
import sys
import time

from gi.repository import Gio, GLib

NAME = "com.rfirma.Custodio1"
PATH = "/com/rfirma/Custodio1"
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
DEFAULT_COUNT = 3


def der_int(raw):
    raw = raw.lstrip(b"\0") or b"\0"
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def der_sig(raw):
    body = der_int(raw[:32]) + der_int(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


def record_seconds(d, name, started):
    with open(os.path.join(d, name + ".seconds"), "w") as f:
        f.write("%.3f\n" % (time.monotonic() - started))


def main(argv):
    d, name, key, kind, title = argv[:5]
    count = int(argv[5]) if len(argv) > 5 else DEFAULT_COUNT
    with open(os.path.join(d, name + ".pid"), "w") as f:
        f.write("%d\n" % os.getpid())
    with open(os.path.join(d, name + ".title"), "wb") as f:
        f.write(title.encode("utf-8", "surrogateescape"))
    items = []
    for i in range(count):
        with open(os.path.join(d, "item%d.bin" % i), "rb") as f:
            digest = hashlib.sha256(f.read()).digest()
        items.append(SHA256_PREFIX + digest if kind == "rsa" else digest)
    mechanism = 0x1 if kind == "rsa" else 0x1041
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    started = time.monotonic()
    try:
        reply = bus.call_sync(NAME, PATH, NAME, "SignBatch", GLib.Variant("(suuuaays)", (key, mechanism, 0, 0, items, title)), None, Gio.DBusCallFlags.NONE, 120000, None)
    except GLib.Error as err:
        record_seconds(d, name, started)
        if not Gio.DBusError.is_remote_error(err):
            print("batch-call: not a D-Bus error reply: " + err.message, file=sys.stderr)
            return 2
        with open(os.path.join(d, name + ".reply"), "w") as f:
            f.write("error %s\n" % Gio.DBusError.get_remote_error(err))
        return 0
    record_seconds(d, name, started)
    sigs = [bytes(s) for s in reply.unpack()[0]]
    for i, sig in enumerate(sigs):
        with open(os.path.join(d, "%s.sig%d" % (name, i)), "wb") as f:
            f.write(der_sig(sig) if kind == "ec" else sig)
    with open(os.path.join(d, name + ".reply"), "w") as f:
        f.write("ok\n" if len(sigs) == count else "wrong number of signatures: %d\n" % len(sigs))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
