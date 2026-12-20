"""Milestone 2 sign-off check: a memory dump taken after the chain key's window ends holds none of the earlier tokens.

Usage: python scripts/chain-memory-dump.py <chain_memory.exe> <outdir>
Runs the test program (crates/sentinel-core/examples/chain_memory.rs, built with --features reviewer-test), and
takes two full-memory dumps of it with Windows' MiniDumpWriteDump (the same kind of dump Task Manager or ProcDump
writes):
  1. while the tokens are held (the control: the search must find them, or it proves nothing),
  2. after the clock has moved past the window that made them and the one after it.
Each token is searched as its 16 raw bytes and as hex. The message text is searched as well. Writes report.txt.
"""
import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import sys

exe, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
tokens_file = os.path.join(out, "tokens.bin")
PROCESS_ALL_ACCESS = 0x1F0FFF
MiniDumpWithFullMemory = 0x2
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
dbg = ctypes.WinDLL("dbghelp", use_last_error=True)
k32.OpenProcess.restype = wt.HANDLE
k32.CreateFileW.restype = wt.HANDLE
dbg.MiniDumpWriteDump.argtypes = [wt.HANDLE, wt.DWORD, wt.HANDLE, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]


def dump(pid, path):
    h = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    assert h, ctypes.get_last_error()
    f = k32.CreateFileW(path, 0x40000000, 0, None, 2, 0x80, None)
    assert f != wt.HANDLE(-1).value, ctypes.get_last_error()
    ok = dbg.MiniDumpWriteDump(h, pid, f, MiniDumpWithFullMemory, None, None, None)
    k32.CloseHandle(f)
    k32.CloseHandle(h)
    assert ok, ctypes.get_last_error()
    return open(path, "rb").read()


items_file = os.path.join(out, "items.jsonl")
ITEMS = [
    {"channel": "sms", "from": "+1 202 555 0161",
     "body": "Harbor Financial: ref QX7PLANT01 needs you. Call 202-555-0177 now or visit https://harbor-qx7plant.example/unlock"},
    {"channel": "call", "from": "+1 800 555 0142"},
]
NL = chr(10)
with open(items_file, "w", encoding="utf-8", newline=NL) as fh:
    for it in ITEMS:
        fh.write(json.dumps(it, separators=(",", ":")) + NL)
    fh.write("https://harbor-qx7plant.example/unlock" + NL)
p = subprocess.Popen([exe, tokens_file, items_file], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
rep = []
first = p.stdout.readline().strip()
rep.append("program: " + first)
raw = open(tokens_file, "rb").read()
os.remove(tokens_file)
tokens = sorted({raw[i:i + 16] for i in range(0, len(raw), 16)})
texts = [b"QX7PLANT01", b"harbor-qx7plant.example/unlock", b"202-555-0177", b"+1 202 555 0161"]
image = open(exe, "rb").read()
in_image = [t.decode() for t in texts if t in image or t.decode().encode("utf-16-le") in image]
assert not in_image, f"search strings are in the program file itself: {in_image}"


def search(mem, label):
    found = [t for t in tokens if t in mem or t.hex().encode() in mem]
    tx = [t.decode() for t in texts if t in mem or t.decode().encode("utf-16-le") in mem]
    rep.append(f"{label}: dump {len(mem):,} bytes; tokens found {len(found)} of {len(tokens)}; message text found: {tx or 'none'}")
    return found, tx


d1 = dump(p.pid, os.path.join(out, "holding.dmp"))
f1, _ = search(d1, "dump 1, tokens held (control)")
p.stdin.write("\n")
p.stdin.flush()
rep.append("program: " + p.stdout.readline().strip())
d2 = dump(p.pid, os.path.join(out, "after.dmp"))
f2, t2 = search(d2, "dump 2, after both windows")
p.stdin.write("\n")
p.stdin.flush()
p.wait(timeout=30)
if not os.environ.get("KEEP_DUMPS"):
    for f in ("holding.dmp", "after.dmp"):
        os.remove(os.path.join(out, f))
else:
    open(os.path.join(out, "tokens.hex"), "w").write(" ".join(t.hex() for t in tokens) + " | after: " + " ".join(t.hex() for t in f2))
ok = len(tokens) > 0 and len(f1) == len(tokens) and not f2 and not t2
rep.append(f"RESULT: {'PASS' if ok else 'FAIL'}: control found {len(f1)} of {len(tokens)} tokens while held; "
           f"after the windows {len(f2)} tokens and {len(t2)} message strings remain")
open(os.path.join(out, "report.txt"), "w", encoding="utf-8").write("\n".join(rep) + "\n")
print("\n".join(rep))
sys.exit(0 if ok else 1)
