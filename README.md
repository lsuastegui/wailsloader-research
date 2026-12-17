# WailsLoader research tools

Tools and detections from my analysis of the WailsLoader build distributed as **2FA Code Engine**
(`65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25`),
and from hunting and triaging eleven related builds (Part 2).

The write-ups are on my blog:

- Part 1, [Bringing WailsLoader Back Without Its C2](https://lsuastegui.github.io/posts/BringingWailsLoaderBackWithoutItsC2/)
- Part 2, [Following WailsLoader From Test Build to Live C2](https://lsuastegui.github.io/posts/FollowingWailsLoader/)

The loader is a Go/Wails v2 application. By the time I analysed it, its Telegram dead drop had been
revoked, so the sample did nothing on its own. These tools recover the Go symbols, rebuild the C2
protocol from the binary, and emulate the dead drop and C2 in an isolated lab so the full chain can
be observed again.

> **Safety.** Only run the sample in an isolated VM with a snapshot. The emulator is meant for a
> lab network you control. It never contacts actor infrastructure, and the payload it serves is a
> harmless PowerShell snippet that writes `whoami` to `%TEMP%\wl_emu_proof.txt`.

## Contents

| Path | What it does |
| --- | --- |
| `gopclntab/` | Recovers Go function names and build info from a PE using only the Go standard library. Written because GoReSym v3.4.1 fails on Go 1.27 binaries. |
| `binaryninja/import_go_symbols_bn.py` | Imports GoReSym or gopclntab JSON into Binary Ninja and flags non-ASCII (homoglyph) function names. |
| `wails/wails_embedfs_extract.py` | Extracts the embedded Wails frontend (`embed.FS`) from a Wails v2 PE without running it. |
| `wailsloader/wailsloader_tools.py` | Key derivation, response decryption and dead-drop parsing for this build. |
| `wailsloader/wailsloader_c2_emu.py` | Emulates the Telegram dead drop (HTTPS) and the C2 (HTTP) with the exact wire format the loader expects. |
| `triage/wl_triage.py` | Static batch triage of WailsLoader candidates into one CSV/Markdown table (Part 2). Never executes samples. |
| `binaryninja/wl_bn_checks.py` | Binary Ninja console helpers: compare what two functions call, and resolve Go strings through their {ptr, len} headers (Part 2). |
| `detections/` | YARA, Sigma and network hunting notes. |

## gopclntab

Build it with a recent Go toolchain. The standard library's `debug/gosym` must know the pclntab
format of the target, so build with Go 1.20 or newer (1.24+ recommended).

```bash
cd gopclntab
go build -trimpath -o gopclntab .                              # Linux / macOS
GOOS=windows GOARCH=amd64 go build -trimpath -o gopclntab.exe .  # Windows
```

```bash
./gopclntab <sample> > out.json
```

Diagnostics go to stderr; the JSON goes to stdout. The output has `BuildInfo` (Go version, main
module, dependencies, build settings), `UserFunctions` and `StdFunctions` (`Start`, `End`,
`FullName`, `PackageName`).

Useful filters with `jq`:

```bash
# Build profile
jq -r '"Go: \(.BuildInfo.GoVersion)", "Module: \(.BuildInfo.Main.Path)",
       (.BuildInfo.Deps[] | "  \(.Path) \(.Version)")' out.json

# Largest functions in package main
jq -r '.UserFunctions[] | select(.PackageName=="main") | "\(.Start) \(.End-.Start) \(.FullName)"' out.json \
  | sort -k2,2nr | head -15 | awk '{printf "0x%x  %6d  %s\n",$1,$2,$3}'

# Function names with non-ASCII characters (homoglyphs)
jq -r '.UserFunctions[] | select(.PackageName=="main") | .FullName' out.json \
  | python3 -c "import sys;[print(l.strip(),' ',' '.join(f'U+{ord(c):04X}' for c in l.strip() if ord(c)>127)) for l in sys.stdin if any(ord(c)>127 for c in l)]"
```

If you keep samples on a `noexec` mount, run the binary from your tools folder and pass the sample
path as an argument.

## Binary Ninja import

Open the sample in Binary Ninja, then in the Python console:

```python
exec(open("/path/to/import_go_symbols_bn.py").read())
```

Pick the JSON when prompted. Names are applied as-is, and any name with non-ASCII characters is
logged with its code points (for example `main.(*App).Dо  U+043E`).

## Wails frontend extraction

```bash
pip install pefile
python3 -I wails/wails_embedfs_extract.py <sample> <out_dir>
python3 -I wails/wails_embedfs_extract.py --scan <sample>   # grep Wails binding calls
python3 -I wails/wails_embedfs_extract.py --diag <sample>   # explain an empty extraction
```

## WailsLoader helpers

```bash
pip install cryptography eth-keys
python3 wailsloader/wailsloader_tools.py selftest
python3 wailsloader/wailsloader_tools.py key
python3 wailsloader/wailsloader_tools.py decrypt <response_body_file>
python3 wailsloader/wailsloader_tools.py deaddrop <saved_telegram_page.html>
```

The constants (embedded key, static address, marker) are for the 2FA Code Engine build. Other
builds use their own key and Telegram invite.

## Batch triage (Part 2)

```bash
pip install pefile cryptography
python3 -I triage/wl_triage.py --gopclntab ./gopclntab/gopclntab <samples_dir> <out_dir>
```

It reads each PE without running it and writes `triage.csv`, `triage.md`, `toolkit_matrix.md`,
one JSON per sample and the list of `main` functions per sample. Columns include Go version, module,
signer and serial, homoglyph methods with code points, largest `main` function, dead-drop marker,
Telegram invite, Ethereum-style addresses and 64-hex key candidates.

Go stores string literals back to back with no terminator, so values extracted with regexes can carry
a neighbouring character (for example a key printed as `e866869b2...`). Confirm exact strings in a
disassembler with `wl_bn_checks.py`.

## Binary Ninja checks (Part 2)

In the Binary Ninja Python console, with the sample's tab active:

```python
exec(open("/path/to/wl_bn_checks.py").read())
callees("main.(*App).GenerateTwoFAcode")   # functions it calls, saved to ~/wl_bn/
refs("23b8baaecf5b0634ae14dc30")           # who uses a string, via its Go string header
addr_refs()                                # 0x<40 hex> strings used by package main
```

Diff the saved callee lists of two samples to see whether a renamed function is the same code:

```bash
diff ~/wl_bn/<sha8_a>_callees_*.txt ~/wl_bn/<sha8_b>_callees_*.txt
```

## C2 emulator

Lab layout used in the write-up: a Windows VM on a host-only network whose gateway is a Linux
router running dnsmasq and tcpdump. The emulator runs on the router.

1. Point the names at the router in dnsmasq, then restart it:

   ```text
   address=/t.me/<router_lab_ip>
   address=/c2.lab/<router_lab_ip>
   ```

2. Generate the lab CA and the `t.me` certificate, and trust the CA in the VM (the dead-drop request
   validates certificates; the C2 client does not):

   ```bash
   python3 wailsloader/wailsloader_c2_emu.py gencerts
   ```

   ```text
   certutil -addstore -f Root ca.crt      (in the VM; remove it or revert the snapshot afterwards)
   ```

3. Start the emulator and capture traffic:

   ```bash
   sudo python3 wailsloader/wailsloader_c2_emu.py serve --c2-host c2.lab
   sudo tcpdump -i <lab_if> -w wl_emu.pcap
   ```

4. Run the sample in the VM, press START, then close the app. The emulator logs every request and
   its telemetry code to `emu_log.jsonl`.

Useful options: `--check-av` (enforce the AV gate), `--faq-status` (control the `/faq` check),
`--log`. Run `python3 wailsloader/wailsloader_c2_emu.py selftest` to check the wire format offline.

To keep the VM from reaching the internet through the router, drop forwarded traffic from the lab
subnet. Local services on the router (DNS, emulator) keep working:

```bash
sudo iptables -I FORWARD -s <lab_subnet> -j DROP
```

## Detections

- `detections/yara/wailsloader.yar`: build-specific rule, hunting rules (homoglyph method, toolkit,
  config protocol), a signing-certificate rule and a cluster rule on static C2 path addresses (Part 2).
- `detections/sigma/`: PowerShell launched with a duplicated argv[0], and the fixed payload file
  names in `%APPDATA%`.
- `detections/network_hunting.md`: URL path and `Expectd` header indicators for proxy logs or
  decrypted traffic.

The hunting rules are broad by design. Review their matches before acting on them.

## License

MIT. See [LICENSE](LICENSE).
