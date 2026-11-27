#!/usr/bin/env python3
"""Bypass the Antigravity CLI ("agy") account-location eligibility check.

The CLI gets an eligibility verdict from the language server and stores the
failure text on its AuthStatus.  Every gate calls
backend.(*AuthStatus).EligibilityError(); an empty string means "eligible".
This replaces the function body with `xor eax,eax; xor ebx,ebx; ret`, i.e.
always return "".

Usage:
    python3 patch_agy.py                 # auto-detect the agy binary
    python3 patch_agy.py /path/to/agy
    python3 patch_agy.py --check
    python3 patch_agy.py --restore

Idempotent.  A backup is written next to the binary as
"<binary>.eligibility.bak" before the first patch.  Antigravity auto-updates
can replace the binary; re-run the script after an update.

shortcut: byte signature targets the 1.5.x Go layout; if a future build has no
match, pass --offset after locating the function with a disassembler.
"""

import argparse
import os
import re
import shutil
import sys
import tempfile

# xor eax,eax / xor ebx,ebx / ret  -> return an empty Go string
PATCH = bytes.fromhex("31c031dbc3")

# Everything after `jbe rel32`: frame push, nil guards, then the field call.
REST = (
    rb"\x55\x48\x89\xe5\x48\x83\xec."            # push rbp; mov rbp,rsp; sub $n,rsp
    rb"\x48\x85\xc0\x0f\x84...."                 # test rax,rax; je <nil receiver>
    rb"\x48\x8b\x48\x30\x90"                     # mov 0x30(rax),rcx; nop
    rb"\x48\x85\xc9\x0f\x84...."                 # test rcx,rcx; je <nil field>
    rb"\x48\x89\x44\x24\x78"                     # spill receiver
    rb"\x48\x8b\x40\x38\x48\x8b\x49\x18\xff\xd1"  # call *0x18(rcx)
)
SIG = re.compile(rb"\x49\x3b\x66\x10\x0f\x86...." + REST, re.DOTALL)
# The 5-byte patch also swallows the 0x0f of the jbe opcode.
PATCHED_SIG = re.compile(re.escape(PATCH) + rb"\x86...." + REST, re.DOTALL)

# End of function: loads the stored error string and its morestack stub.
TAIL = bytes.fromhex("488b4c2478488b4130488b5938c9c3")
NIL_RETURN = bytes.fromhex("31c031dbc9c3")

DEFAULT_PATHS = (
    "~/.local/bin/agy",
    "~/.antigravity/bin/agy",
    "~/bin/agy",
    "/usr/local/bin/agy",
    "/opt/homebrew/bin/agy",
)


def resolve(explicit):
    if explicit:
        return explicit
    env = os.environ.get("AGY_BIN")
    if env:
        return env
    found = shutil.which("agy")
    if found:
        return found
    for p in DEFAULT_PATHS:
        p = os.path.expanduser(p)
        if os.path.isfile(p):
            return p
    sys.exit("agy not found; pass the binary path explicitly")


def candidate_offsets(data):
    out = set()
    for pattern in (SIG, PATCHED_SIG):
        for m in pattern.finditer(data):
            off = m.start()
            window = data[off:off + 0x240]
            # Structural sanity: nil-receiver return and error-string tail exist.
            if NIL_RETURN not in window or TAIL not in window:
                continue
            out.add(off)
    return sorted(out)


def load(path):
    with open(path, "rb") as f:
        return f.read()


def save_atomic(path, data):
    mode = os.stat(path).st_mode
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def check_is_elf(data):
    if data[:4] != b"\x7fELF":
        print("note: not an ELF file (fine for Mach-O/fat, but verify the path)")
        return
    if data[4] != 2:
        sys.exit("not a 64-bit binary")
    if int.from_bytes(data[18:20], "little") != 0x3E:
        sys.exit("not x86-64")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary", nargs="?", help="path to agy (default: auto-detect)")
    ap.add_argument("--check", action="store_true", help="report state, change nothing")
    ap.add_argument("--restore", action="store_true", help="restore the backup")
    ap.add_argument("--offset", type=lambda s: int(s, 0),
                    help="patch this file offset instead of searching")
    args = ap.parse_args()

    path = resolve(args.binary)
    if not os.path.isfile(path):
        sys.exit(f"no such file: {path}")

    backup = path + ".eligibility.bak"

    if args.restore:
        if not os.path.isfile(backup):
            sys.exit(f"no backup at {backup}")
        shutil.copy2(backup, path)
        print(f"restored {path}")
        return

    data = load(path)
    check_is_elf(data)

    if args.offset is not None:
        off = args.offset
        if data[off:off + len(PATCH)] == PATCH:
            print(f"already patched at {off:#x}: {path}")
            return
        m = SIG.match(data, off) or PATCHED_SIG.match(data, off)
        if not m:
            print("warning: bytes at --offset do not look like the prologue")
        offsets = [off]
    else:
        offsets = candidate_offsets(data)

    if not offsets:
        sys.exit("signature not found; re-run with --offset after locating the function")

    todo = [o for o in offsets if data[o:o + len(PATCH)] != PATCH]
    if not todo:
        print(f"already patched ({len(offsets)} site(s)): {path}")
        return

    if args.check:
        print(f"unpatched ({len(todo)} site(s)): {path}")
        return

    if not os.path.isfile(backup):
        shutil.copy2(path, backup)
        print(f"backup: {backup}")

    buf = bytearray(data)
    for off in todo:
        print(f"patching {off:#x}: {buf[off:off+5].hex()} -> {PATCH.hex()}")
        buf[off:off + len(PATCH)] = PATCH
    save_atomic(path, buf)

    print(f"patched {len(todo)} site(s) in {path}")
    print("test: agy -p 'say hi'   (re-run after Antigravity updates)")


if __name__ == "__main__":
    main()
