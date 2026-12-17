# wl_bn_checks.py - quick WailsLoader checks in Binary Ninja (Python console).
#
# Load once per open binary (after importing the gopclntab names):
#   exec(open("/home/kitsume/tools/gopclntab/wl_bn_checks.py").read())
#
# Then:
#   callees("main.(*App).GenerateTwoFAcode")         # what a function calls, saved to a file
#   refs("866869b20feeb5f73692cf38de51759c6d3051b9")   # who references a string (prefix is enough)
#   addr_refs()                                      # which 0x<40 hex> strings are used by package main
#
# Output files go to ~/wl_bn/<first 8 of the file name>_<what>.txt so you can diff two samples:
#   diff ~/wl_bn/65bb68bc_callees_*.txt ~/wl_bn/13737885_callees_*.txt

import os
import re
import struct

OUT = os.path.expanduser("~/wl_bn")
os.makedirs(OUT, exist_ok=True)
TAG = os.path.basename(bv.file.original_filename)[:8]


def _func(name):
    fs = bv.get_functions_by_name(name)
    if not fs:
        # tolerate homoglyphs or partial names: match by suffix
        fs = [f for f in bv.functions if f.name.endswith(name.split(".")[-1]) and f.name.startswith("main.")]
    if not fs:
        print("[-] function not found:", name)
        return None
    return fs[0]


def callees(name):
    """Print and save the sorted set of functions called by `name` (runtime noise removed)."""
    f = _func(name)
    if f is None:
        return
    names = sorted({c.name for c in f.callees
                    if not c.name.startswith(("runtime.", "sub_")) or c.name.startswith("runtime.convT")})
    safe = re.sub(r"[^A-Za-z0-9_.]", "_", f.name)
    path = os.path.join(OUT, f"{TAG}_callees_{safe}.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(names) + "\n")
    print(f"[+] {f.name} @ {f.start:#x}, size {f.total_bytes}, {len(names)} callees -> {path}")
    for n in names:
        print("   ", n)


def _find_all(needle):
    hits = []
    for item in bv.find_all_data(bv.start, bv.end, needle):
        hits.append(item[0] if isinstance(item, tuple) else item)
    return hits


def _users(a):
    """Who uses the string at `a`: direct code refs, plus Go string headers {ptr, len} that point to it
    and the code that references those headers."""
    out = []
    for r in bv.get_code_refs(a):
        out.append((None, None, r.address, r.function.name if r.function else "?"))
    for p in _find_all(struct.pack("<Q", a)):
        n = struct.unpack("<Q", bv.read(p + 8, 8))[0] if len(bv.read(p + 8, 8)) == 8 else 0
        if not 0 < n < 0x1000:
            continue  # not a string header
        users = list(bv.get_code_refs(p)) + [x for x in bv.get_code_refs(p + 8)]
        if not users:
            out.append((p, n, None, "(header, no code ref)"))
        for r in users:
            out.append((p, n, r.address, r.function.name if r.function else "?"))
    return out


def _fmt(a, p, n, ra, fn):
    s = bv.read(a, n if n else 80).split(b"\x00")[0].decode(errors="replace")
    hdr = f"header @ {p:#x} len {n}  " if p is not None else "direct ref  "
    ref = f"ref from {ra:#x} in {fn}" if ra is not None else fn
    return f"string @ {a:#x}  {hdr}{ref}\n    value: {s}"


def refs(text, window=3):
    """Find `text` and show who uses it. A Go string header gives the exact start and length."""
    hits = _find_all(text.encode())
    if not hits:
        print("[-] not found:", text)
        return
    lines = []
    for h in hits:
        for off in range(-window, 1):
            a = h + off
            for p, n, ra, fn in _users(a):
                lines.append(f"(hit{off:+d}) " + _fmt(a, p, n, ra, fn))
    if not lines:
        lines.append(f"[-] {len(hits)} hit(s), no code ref and no string header found near them")
    path = os.path.join(OUT, f"{TAG}_refs_{re.sub(r'[^A-Za-z0-9_.-]', '_', text[:24])}.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


def addr_refs(only_main=True):
    """List 0x<40 hex> strings that are used (directly or through a Go string header) by package main."""
    lines = []
    found = []
    # bv.read stops at unmapped gaps, so read segment by segment
    for seg in bv.segments:
        data = bv.read(seg.start, seg.end - seg.start)
        found += [seg.start + m.start() for m in re.finditer(rb"0x[0-9a-fA-F]{40}", data)]
    for a0 in found:
        for a in range(a0 - 3, a0 + 1):
            for p, n, ra, fn in _users(a):
                if only_main and not fn.startswith("main."):
                    continue
                lines.append(_fmt(a, p, n, ra, fn))
    path = os.path.join(OUT, f"{TAG}_addr_refs.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines) if lines else "[-] no 0x-address string used by main.* (try addr_refs(False))")


print(f"[+] wl_bn_checks loaded for {TAG}: callees(name), refs(text), addr_refs()")
