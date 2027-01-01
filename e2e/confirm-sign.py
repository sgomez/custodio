#!/usr/bin/python3 -I
"""One client process that signs several times through the installed PKCS#11 module (F239). Every `C_Sign` of the module makes its own connection to the service
(crates/custodio-pkcs11/src/backend.rs, `connect()` in `sign`), so the signatures of one process come over new connections. Usage:
confirm-sign.py MODULE TOKEN-LABEL INPUT-FILE DIR NAME STEPS
STEPS is a comma list: `s` signs (DIR/NAME.sigN, and the line "N PID" in DIR/NAME.ops once the signature is made), `w` waits until 15.5 s have passed on CLOCK_BOOTTIME since the
first signature returned (a wait on the clock, not a fixed sleep), `g` waits for the file DIR/gate (so the steps after it do not run while other recordings are still being made), `r` asks for a restart of the service (creates DIR/restart.req) and waits for DIR/restart.done.
Exit 0, or 1 with the error on stderr."""
import ctypes as C
import os
import sys
import time

UL = C.c_ulong
P = C.c_void_p
CKM_SHA256_RSA_PKCS = 0x40
WINDOW = 15.5


class Attr(C.Structure):
    _fields_ = [("type", UL), ("value", P), ("len", UL)]


class Mech(C.Structure):
    _fields_ = [("mechanism", UL), ("param", P), ("param_len", UL)]


def boottime():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def wait_for(path, seconds=90):
    end = time.monotonic() + seconds
    while not os.path.exists(path):
        if time.monotonic() > end:
            sys.exit("timed out waiting for " + path)
        time.sleep(0.05)


def main(argv):
    module, label, inp, d, name, steps = argv
    lib = C.CDLL(module)
    lib.C_GetFunctionList.argtypes = [C.POINTER(P)]
    fl = P()
    if lib.C_GetFunctionList(C.byref(fl)):
        sys.exit("no function list")
    ptrs = (P * 70).from_address(fl.value + 8)

    def fn(i, *argtypes):
        return C.CFUNCTYPE(UL, *argtypes)(ptrs[i])

    initialize, get_slots, get_token, open_session = fn(0, P), fn(4, C.c_ubyte, P, C.POINTER(UL)), fn(6, UL, P), fn(12, UL, UL, P, P, C.POINTER(UL))
    find_init, find, find_final = fn(26, UL, P, UL), fn(27, UL, C.POINTER(UL), UL, C.POINTER(UL)), fn(28, UL)
    sign_init, sign = fn(42, UL, C.POINTER(Mech), UL), fn(43, UL, C.c_char_p, UL, P, C.POINTER(UL))
    if initialize(None):
        sys.exit("C_Initialize failed")
    n = UL(0)
    get_slots(1, None, C.byref(n))
    slots = (UL * n.value)()
    if get_slots(1, slots, C.byref(n)):
        sys.exit("C_GetSlotList failed")
    slot = None
    for s in slots[: n.value]:
        info = C.create_string_buffer(1024)
        if get_token(s, info) == 0 and info.raw[:32].rstrip(b" \0").decode() == label:
            slot = s
    if slot is None:
        sys.exit("no token " + label)
    sess = UL(0)
    if open_session(slot, 4, None, None, C.byref(sess)):
        sys.exit("C_OpenSession failed")
    cls = UL(3)  # CKO_PRIVATE_KEY
    tmpl = (Attr * 1)(Attr(0, C.cast(C.byref(cls), P), C.sizeof(UL)))
    if find_init(sess, tmpl, 1):
        sys.exit("C_FindObjectsInit failed")
    key, found = UL(0), UL(0)
    find(sess, C.byref(key), 1, C.byref(found))
    find_final(sess)
    if found.value != 1:
        sys.exit("no private key in " + label)
    data = open(inp, "rb").read()
    count = 0
    first_done = None
    for step in steps.split(","):
        if step == "s":
            mech = Mech(CKM_SHA256_RSA_PKCS, None, 0)
            if rv := sign_init(sess, C.byref(mech), key):
                sys.exit("C_SignInit failed: 0x%x" % rv)
            buf = C.create_string_buffer(512)
            ln = UL(512)
            if rv := sign(sess, data, len(data), buf, C.byref(ln)):
                sys.exit("C_Sign %d failed: 0x%x" % (count, rv))
            with open(os.path.join(d, "%s.sig%d" % (name, count)), "wb") as f:
                f.write(buf.raw[: ln.value])
            with open(os.path.join(d, name + ".ops"), "a") as f:
                f.write("%d %d\n" % (count, os.getpid()))
            if first_done is None:
                first_done = boottime()
            count += 1
        elif step == "w":
            while boottime() < first_done + WINDOW:
                time.sleep(0.05)
        elif step == "g":
            wait_for(os.path.join(d, "gate"), 120)
        elif step == "r":
            open(os.path.join(d, "restart.req"), "w").close()
            wait_for(os.path.join(d, "restart.done"))
        else:
            sys.exit("unknown step " + step)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
