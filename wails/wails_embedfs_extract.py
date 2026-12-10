#!/usr/bin/env python3
"""
Extract the Go embed.FS frontend (frontend/dist/...) from a Wails v2 Windows PE, statically.

Go stores each embedded file as  { name string; data string; hash [16]byte }  =
  name_ptr(8) name_len(8) data_ptr(8) data_len(8) hash(16)   -> 48 bytes, entries contiguous.
We find the VA of every "frontend/dist" name string, then look for 16-byte (ptr,len) pairs
pointing at them, and read the data (ptr,len) that follows.

Usage: python3 -I wails_embedfs_extract.py <sample.bin> <out_dir> [prefix]
       python3 -I wails_embedfs_extract.py --scan <sample.bin>     (grep binding calls, any layout)
       python3 -I wails_embedfs_extract.py --diag <sample.bin>     (why extraction found nothing)
Default prefix: frontend/dist
Never executes the sample. Output files are inert copies of the embedded assets.
"""
import os
import re
import struct
import sys


def load_pe(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode(errors="replace")
        secs.append((name, base + s.VirtualAddress, s.get_data()))
    return base, secs


def va_to_bytes(secs, va, n):
    for _, sva, data in secs:
        if sva <= va and va + n <= sva + len(data):
            off = va - sva
            return data[off:off + n]
    return None


def scan(sample):
    """Layout-independent fallback: grep the raw file for Wails binding calls and dump context."""
    data = open(sample, "rb").read()
    pats = [
        rb"window\.go\.main\.App\.[\w$\\]+",
        rb"\[['\"]go['\"]\]\[['\"]main['\"]\]\[['\"]App['\"]\]\[['\"][^'\"]{1,40}['\"]\]",
        rb"go\.main\.App\[['\"][^'\"]{1,40}['\"]\]",
        rb"D\\u043[eE]",          # esbuild ASCII escape of Cyrillic o
        rb"D\xd0\xbe[\(\"'\]]",   # raw UTF-8 "Dо" followed by call/quote
    ]
    seen = set()
    for p in pats:
        for m in re.finditer(p, data):
            key = (m.start() // 64)
            if key in seen:
                continue
            seen.add(key)
            a, b = max(0, m.start() - 300), min(len(data), m.end() + 300)
            ctx = data[a:b].decode("utf-8", errors="replace").replace("\n", " ")
            print("== file offset 0x%x  match %r\n%s\n" % (m.start(), m.group(0)[:60], ctx))
    print("%d binding hits" % len(seen))


def diag(sample, prefix):
    base, secs = load_pe(sample)
    occ = []
    for name, sva, data in secs:
        for m in re.finditer(re.escape(prefix), data):
            occ.append((sva + m.start(), name))
    print("name occurrences of %r: %d" % (prefix, len(occ)))
    for va, name in occ[:5]:
        s = va_to_bytes(secs, va, 80)
        print("  0x%x in %s: %r" % (va, name, s))
        needle = struct.pack("<Q", va)
        for sname, sva, data in secs:
            i = data.find(needle)
            while i != -1 and i < len(data):
                q = struct.unpack_from("<6Q", data, i) if i + 48 <= len(data) else ()
                print("     ptr at 0x%x (%s, align %d): %s" % (sva + i, sname, (sva + i) % 8,
                                                         " ".join("%x" % x for x in q)))
                i = data.find(needle, i + 1)


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--scan":
        return scan(sys.argv[2])
    if len(sys.argv) >= 3 and sys.argv[1] == "--diag":
        return diag(sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else "frontend/dist").encode())
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    sample, outdir = sys.argv[1], sys.argv[2]
    prefix = (sys.argv[3] if len(sys.argv) > 3 else "frontend/dist").encode()
    base, secs = load_pe(sample)

    # 1) Candidate name strings: every occurrence of the prefix in any section.
    name_vas = {}
    for _, sva, data in secs:
        for m in re.finditer(re.escape(prefix), data):
            name_vas[sva + m.start()] = True

    # 2) Find (ptr,len) pairs that point at those strings; read the following (ptr,len) for data.
    entries = {}
    for sname, sva, data in secs:
        for off in range(0, len(data) - 48, 8):
            nptr, nlen = struct.unpack_from("<QQ", data, off)
            if nptr not in name_vas or not (0 < nlen < 512):
                continue
            name = va_to_bytes(secs, nptr, nlen)
            if not name or not name.startswith(prefix):
                continue
            try:
                name = name.decode("utf-8")
            except UnicodeDecodeError:
                continue
            dptr, dlen = struct.unpack_from("<QQ", data, off + 16)
            if name.endswith("/"):
                entries[name] = None  # directory entry
                continue
            if dlen == 0:
                entries[name] = b""
                continue
            if dlen > 64 * 1024 * 1024:
                continue
            blob = va_to_bytes(secs, dptr, dlen)
            if blob is None:
                continue
            entries[name] = blob

    files = {k: v for k, v in entries.items() if v is not None}
    os.makedirs(outdir, exist_ok=True)
    total = 0
    for name, blob in sorted(files.items()):
        rel = os.path.normpath(name).lstrip(os.sep)
        if rel.startswith(".."):
            continue
        dst = os.path.join(outdir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(blob)
        total += len(blob)
        print("%9d  %s" % (len(blob), name))
    print("\n%d files, %d bytes -> %s" % (len(files), total, outdir))

    # 3) Quick triage of the JS for the Go bindings that matter.
    pat = re.compile(r"(window\.go\.main\.App\.[^\s(\"']+|main\.App\.[\w\u0400-\u04ff]+|"
                     r"\\u04[0-9a-fA-F]{2}|D\u043e)")
    print("\nBinding references in JS/HTML:")
    for name, blob in sorted(files.items()):
        if not name.endswith((".js", ".html", ".mjs")):
            continue
        text = blob.decode("utf-8", errors="replace")
        hits = sorted(set(pat.findall(text)))
        if hits:
            print("  %s: %s" % (name, ", ".join(hits[:40])))


if __name__ == "__main__":
    main()
