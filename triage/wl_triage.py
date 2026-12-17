#!/usr/bin/env python3
"""wl_triage.py - static batch triage of WailsLoader candidates (never executes the samples).

For each file in a folder it collects:
  - SHA-256, size, PE version info (company, product, version)
  - Authenticode signer (CN, serial, SHA-1 thumbprint, issuer CN)
  - Go build info and functions, via gopclntab (Go version, module, Wails version)
  - functions in package main, homoglyph method names (non-ASCII) and their sizes
  - dead-drop marker, Telegram invites, 64-hex constants, 0x-addresses
  - C2 endpoint strings and telemetry header

Usage:
  python3 -I wl_triage.py --gopclntab ~/tools/gopclntab/gopclntab_linux <samples_dir> <out_dir>

Outputs in <out_dir>:
  triage.csv          one row per sample
  triage.md           the same as a Markdown table, sorted by Go version
  toolkit_matrix.md   which known toolkit functions each sample has
  json/<sha>.json     full record per sample
  funcs/<sha>.txt     all functions in package main (name, size)

Optional dependencies: pefile (version info), cryptography (signer).
"""
import argparse
import csv
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

TOOLKIT = [
    "maskToRegex", "GetCont", "GetConfig", "IsE", "AddrFromKey", "deriveKey", "Decrypt",
    "sendNotify", "checkup", "failureIF", "CheckCompatibilities", "sendCompatibility",
    "FindProcessByName", "RunMeElevated", "Rundll32", "RunDLLMiMain", "platformLaunch",
    "getAppDataFolder", "loadConfig",
]
# Substring matches in Go's packed string data; indicative only. "/config" and "/comp" are left
# out because they also appear in unrelated paths (e.g. "compress/").
ENDPOINTS = ["/changelog", "/roadmap", "/templates", "/themes", "/uptime", "/brand", "/beta",
             "/quests", "/forums", "/expect", "/faq"]

# Go packs strings back to back, so no boundary checks. Invite hashes are 16 characters.
RE_INVITE = re.compile(rb"https?://t\.me/\+[A-Za-z0-9_-]{16}")
RE_MASK = re.compile(rb"([A-Za-z0-9]{3,8})\*\1")
RE_HEXRUN = re.compile(rb"[0-9a-f]{64,}")
RE_ADDR = re.compile(rb"0x[0-9a-fA-F]{40}")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def version_info(path):
    try:
        import pefile
    except ImportError:
        return {"_note": "pefile not installed"}
    out = {}
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for fi in getattr(pe, "FileInfo", []) or []:
            for entry in fi:
                for st in getattr(entry, "StringTable", []) or []:
                    for k, v in st.entries.items():
                        out[k.decode(errors="replace")] = v.decode(errors="replace")
        pe.close()
    except Exception as e:  # malformed resources are common; keep going
        out["_error"] = str(e)
    return out


def security_blob(data):
    """Return the PKCS#7 blob from the PE security directory, or None."""
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return None
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        dd = opt + (112 if magic == 0x20B else 96)
        off, size = struct.unpack_from("<II", data, dd + 4 * 8)
        if not off or not size or off + size > len(data):
            return None
        length = struct.unpack_from("<I", data, off)[0]
        return data[off + 8:off + min(length, size)]
    except struct.error:
        return None


def signer_info(data):
    blob = security_blob(data)
    if not blob:
        return {"signed": False}
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7, Encoding
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        from cryptography import x509
    except ImportError:
        return {"signed": True, "_note": "cryptography not installed"}
    try:
        certs = pkcs7.load_der_pkcs7_certificates(blob)
    except Exception as e:
        return {"signed": True, "_error": str(e)}

    def cn(name):
        a = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return a[0].value if a else name.rfc4514_string()

    leaf = None
    for c in certs:
        try:
            eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            is_cs = ExtendedKeyUsageOID.CODE_SIGNING in eku
        except x509.ExtensionNotFound:
            is_cs = False
        try:
            is_ca = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if is_cs and not is_ca:
            leaf = c
            break
    if leaf is None:
        return {"signed": True, "_note": "no code-signing leaf found", "certs": [cn(c.subject) for c in certs]}
    from cryptography.hazmat.primitives import hashes
    return {
        "signed": True,
        "signer": cn(leaf.subject),
        "issuer": cn(leaf.issuer),
        "serial": format(leaf.serial_number, "X"),
        "thumbprint": leaf.fingerprint(hashes.SHA1()).hex().upper(),
        "not_before": leaf.not_valid_before_utc.date().isoformat() if hasattr(leaf, "not_valid_before_utc") else str(leaf.not_valid_before.date()),
        "not_after": leaf.not_valid_after_utc.date().isoformat() if hasattr(leaf, "not_valid_after_utc") else str(leaf.not_valid_after.date()),
    }


def run_gopclntab(tool, path):
    try:
        p = subprocess.run([tool, path], capture_output=True, timeout=300)
    except Exception as e:
        return None, str(e)
    if p.returncode != 0 or not p.stdout.strip():
        return None, p.stderr.decode(errors="replace").strip()[-300:]
    try:
        return json.loads(p.stdout), None
    except json.JSONDecodeError as e:
        return None, f"bad json: {e}"


def codepoints(name):
    return " ".join(f"U+{ord(c):04X}" for c in name if ord(c) > 127)


def triage(path, tool, outdir):
    with open(path, "rb") as f:
        data = f.read()
    rec = {"file": os.path.basename(path), "sha256": sha256(path), "size": len(data)}
    rec["version_info"] = version_info(path)
    rec["signature"] = signer_info(data)

    gp, err = run_gopclntab(tool, path)
    mainf = []
    if gp:
        bi = gp.get("BuildInfo") or {}
        rec["go_version"] = bi.get("GoVersion", "")
        rec["module"] = (bi.get("Main") or {}).get("Path", "")
        deps = {d.get("Path"): d.get("Version") for d in bi.get("Deps") or []}
        rec["wails"] = deps.get("github.com/wailsapp/wails/v2", "")
        rec["go_ethereum"] = deps.get("github.com/ethereum/go-ethereum", "")
        rec["wmi_libs"] = [p for p in deps if re.search(r"wmi|gopsutil", p)]
        for fn in gp.get("UserFunctions") or []:
            if fn.get("PackageName") == "main":
                mainf.append((fn["FullName"], fn["End"] - fn["Start"], fn["Start"]))
    else:
        rec["gopclntab_error"] = err
    rec["main_funcs"] = len(mainf)
    big = max((x for x in mainf if x[0] != "main.main"), key=lambda x: x[1], default=("", 0, 0))
    rec["largest_main"] = (big[0], big[1])
    homo = [(n, s, a) for n, s, a in mainf if any(ord(c) > 127 for c in n)]
    rec["homoglyphs"] = [{"name": n, "size": s, "va": hex(a), "codepoints": codepoints(n)} for n, s, a in homo]
    short = {n.split(".")[-1] for n, _, _ in mainf}
    rec["toolkit"] = {t: (t in short) for t in TOOLKIT}

    rec["invites"] = sorted({m.decode() for m in RE_INVITE.findall(data)})
    rec["markers"] = sorted({m.group(1).decode() for m in RE_MASK.finditer(data)
                             if re.search(rb"[A-Za-z]", m.group(1))})
    # Hex runs of 64+ chars; a key may be glued to neighbouring hex-looking text, so runs up to
    # 96 chars are kept whole. Values shared by every sample are framework noise (see hex64_unique).
    rec["hex64"] = sorted({m.decode() for m in RE_HEXRUN.findall(data) if len(m) <= 96 and len(set(m)) >= 10 and sum(c in b"abcdef" for c in m) >= 8})
    rec["addresses"] = sorted({m.decode() for m in RE_ADDR.findall(data)})
    low = data.lower()
    rec["endpoints"] = [e for e in ENDPOINTS if e.encode() in data]
    rec["expectd_header"] = b"expectd" in low
    rec["enc_tag"] = b'json:"enc"' in data

    os.makedirs(os.path.join(outdir, "funcs"), exist_ok=True)
    with open(os.path.join(outdir, "funcs", rec["sha256"] + ".txt"), "w", encoding="utf-8") as f:
        for n, s, a in sorted(mainf, key=lambda x: x[2]):
            f.write(f"{a:#x}\t{s}\t{n}\n")
    return rec


def gokey(v):
    m = re.match(r"go(\d+)\.(\d+)(?:\.(\d+))?", v or "")
    return tuple(int(x or 0) for x in m.groups()) if m else (0, 0, 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gopclntab", required=True, help="path to the gopclntab binary")
    ap.add_argument("samples")
    ap.add_argument("out")
    a = ap.parse_args()
    os.makedirs(os.path.join(a.out, "json"), exist_ok=True)

    recs = []
    for name in sorted(os.listdir(a.samples)):
        p = os.path.join(a.samples, name)
        if not os.path.isfile(p):
            continue
        with open(p, "rb") as f:
            if f.read(2) != b"MZ":
                print(f"[-] skip (not PE): {name}", file=sys.stderr)
                continue
        print(f"[+] {name}", file=sys.stderr)
        r = triage(p, a.gopclntab, a.out)
        recs.append(r)
        with open(os.path.join(a.out, "json", r["sha256"] + ".json"), "w", encoding="utf-8") as f:
            json.dump(r, f, indent=2, ensure_ascii=False)

    recs.sort(key=lambda r: gokey(r.get("go_version")))
    from collections import Counter
    seen = Counter(h for r in recs for h in set(r["hex64"]))
    for r in recs:
        r["hex64_unique"] = [h for h in r["hex64"] if seen[h] < max(2, len(recs) // 2)]
    cols = ["sha256", "size", "go_version", "module", "wails", "company", "product", "file_version",
            "signer", "serial", "thumbprint", "cert_issuer", "main_funcs", "homoglyph", "homoglyph_size",
            "largest_main", "largest_main_size", "marker", "invites", "addresses", "hex64_unique", "endpoints", "expectd", "enc_tag"]

    def row(r):
        vi, sg = r["version_info"], r["signature"]
        h = r["homoglyphs"][0] if r["homoglyphs"] else {}
        return {
            "sha256": r["sha256"], "size": r["size"], "go_version": r.get("go_version", ""),
            "module": r.get("module", ""), "wails": r.get("wails", ""),
            "company": vi.get("CompanyName", ""), "product": vi.get("ProductName", ""),
            "file_version": vi.get("FileVersion", "") or vi.get("ProductVersion", ""),
            "signer": sg.get("signer", "unsigned" if not sg.get("signed") else "?"),
            "serial": sg.get("serial", ""), "thumbprint": sg.get("thumbprint", ""), "cert_issuer": sg.get("issuer", ""),
            "main_funcs": r["main_funcs"],
            "homoglyph": "; ".join(f'{x["name"]} ({x["codepoints"]})' for x in r["homoglyphs"]),
            "homoglyph_size": h.get("size", ""),
            "largest_main": r["largest_main"][0], "largest_main_size": r["largest_main"][1],
            "marker": ";".join(r["markers"]), "invites": ";".join(r["invites"]),
            "addresses": ";".join(r["addresses"]), "hex64_unique": ";".join(r["hex64_unique"]),
            "endpoints": " ".join(r["endpoints"]), "expectd": r["expectd_header"], "enc_tag": r["enc_tag"],
        }

    rows = [row(r) for r in recs]
    with open(os.path.join(a.out, "triage.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    md_cols = ["sha256", "go_version", "module", "product", "signer", "main_funcs", "largest_main", "largest_main_size", "homoglyph", "marker", "invites"]
    with open(os.path.join(a.out, "triage.md"), "w", encoding="utf-8") as f:
        f.write("| " + " | ".join(md_cols) + " |\n|" + "---|" * len(md_cols) + "\n")
        for r in rows:
            vals = [str(r[c]) if c != "sha256" else r[c][:8] for c in md_cols]
            f.write("| " + " | ".join(v.replace("|", "/") for v in vals) + " |\n")

    with open(os.path.join(a.out, "toolkit_matrix.md"), "w", encoding="utf-8") as f:
        f.write("| function | " + " | ".join(r["sha256"][:8] for r in recs) + " |\n|" + "---|" * (len(recs) + 1) + "\n")
        for t in TOOLKIT:
            f.write(f"| {t} | " + " | ".join("x" if r["toolkit"][t] else "" for r in recs) + " |\n")

    print(open(os.path.join(a.out, "triage.md"), encoding="utf-8").read())


if __name__ == "__main__":
    main()
