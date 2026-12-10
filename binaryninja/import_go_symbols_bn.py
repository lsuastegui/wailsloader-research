# import_go_symbols_bn.py
# Import Go function names (GoReSym or gopclntab JSON) into Binary Ninja and flag non-ASCII (possible homoglyph) names.
# Usage: open the sample in Binary Ninja, then in the Python console:
#   exec(open("/path/to/import_go_symbols_bn.py").read())
# It asks for the JSON from GoReSym (GoReSym -t -d -p <sample> > out.json) or gopclntab (gopclntab <sample> > out.json).
#
# GoReSym names are the binary's own recovered Go symbols, so they are applied as-is.
# The ls_ / ls_rt_ prefixes stay reserved for functions renamed by hand after analysis.

import json
import unicodedata
from binaryninja import Symbol, SymbolType
from binaryninja.interaction import get_open_filename_input

path = get_open_filename_input("GoReSym JSON", "*.json")
if not path:
    raise SystemExit("No file selected")
if isinstance(path, bytes):
    path = path.decode()

# PowerShell's ">" writes UTF-16 LE with a BOM; detect the encoding from the first bytes.
with open(path, "rb") as fh:
    raw = fh.read()
if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
    text = raw.decode("utf-16")
elif raw.startswith(b"\xef\xbb\xbf"):
    text = raw.decode("utf-8-sig")
else:
    text = raw.decode("utf-8")
data = json.loads(text)

funcs = []
for key in ("UserFunctions", "StdFunctions"):
    for f in data.get(key) or []:
        funcs.append((key, f))

created = renamed = skipped = 0
out_of_range = []
non_ascii = []

bv.begin_undo_actions()
try:
    for key, f in funcs:
        addr = f.get("Start")
        name = f.get("FullName") or ""
        if not addr or not name:
            skipped += 1
            continue
        if not bv.is_valid_offset(addr):
            out_of_range.append((addr, name))
            continue
        if any(ord(c) > 127 for c in name):
            detail = ", ".join(
                "U+%04X %s" % (ord(c), unicodedata.name(c, "?")) for c in name if ord(c) > 127
            )
            non_ascii.append((addr, name, detail))
        func = bv.get_function_at(addr)
        if func is None:
            bv.create_user_function(addr)
            created += 1
        bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, name))
        renamed += 1
finally:
    bv.commit_undo_actions()

bv.update_analysis()

info = data.get("Version") or ""
build = data.get("BuildInfo") or {}
print("GoReSym import: %s" % path)
print("  Go version: %s" % (build.get("GoVersion") or info))
print("  Main module: %s" % ((build.get("Main") or {}).get("Path")))
print("  Named: %d | New functions: %d | Skipped: %d | Out of range: %d"
      % (renamed, created, skipped, len(out_of_range)))
if out_of_range:
    print("  WARNING: addresses outside this view (rebased?). First: 0x%x %s" % out_of_range[0])
if non_ascii:
    print("\n  Non-ASCII function names (check for Cyrillic homoglyphs):")
    for addr, name, detail in non_ascii:
        print("    0x%x  %s  [%s]" % (addr, name, detail))
else:
    print("  No non-ASCII function names found.")
