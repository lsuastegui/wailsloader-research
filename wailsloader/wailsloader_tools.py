#!/usr/bin/env python3
"""
WailsLoader (2FA Code Engine, 65bb68bc...) config helpers, rebuilt from static analysis.

  deriveKey : TrimSpace -> strip "0x" -> hex decode -> SHA-256        (main.deriveKey @ 0x140457820)
  Decrypt   : AES-GCM, nonce prepended to the ciphertext              (main.Decrypt   @ 0x140457980)
  Responses : {"enc": "<Base64>"} -> Base64 -> Decrypt                  (/config; type @ 0x140A79080)
  Dead drop : regex fa2af.*fa2af over the t.me page, then
              strings.Trim(match, "fa2af") (a CHARACTER cutset) and Trim(" ")
  Base URL  : <dead-drop value> + "/" + <static address> + "/" + checksum(AddrFromKey(key))

Usage:
  python3 wailsloader_tools.py key
  python3 wailsloader_tools.py decrypt <file_with_response_body>
  python3 wailsloader_tools.py deaddrop <saved_telegram_page.html>
  python3 wailsloader_tools.py selftest

Assumptions to verify in the binary:
  - GCM nonce size 12 (cipher.NewGCM). If Decrypt uses NewGCMWithNonceSize, pass --nonce N.
  - AddrFromKey treats the 64-hex string as a secp256k1 private key (go-ethereum).
Never fetch the t.me page or the C2 from here; work on saved copies only.
"""
import base64
import hashlib
import json
import re
import sys

KEY_STRING = "866869b20feeb5f73692cf38de51759c6d3051b92c7048dc7fc5ebdcd9a53b83"  # @ 0x1404f7d4e
STATIC_ADDR = "0xa560979152cd0584a1902271b0B0FD11C017a8B0"                      # @ 0x1404eebf6
DEADDROP_URL = "hxxps://t[.]me/+n_A3yiwNZa5kZmRi"                                # @ 0x1404e56a9 (defanged)
MARKER = "fa2af"                                                                 # mask "fa2af*fa2af"


def derive_key(s: str = KEY_STRING) -> bytes:
    s = s.strip()
    if s.startswith("0x"):
        s = s[2:]
    raw = bytes.fromhex(s)
    if not raw:
        raise ValueError("empty encryption key")
    return hashlib.sha256(raw).digest()


def decrypt(blob: bytes, nonce_size: int = 12) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(blob) < nonce_size:
        raise ValueError("ciphertext too short")
    return AESGCM(derive_key()).decrypt(blob[:nonce_size], blob[nonce_size:], None)


def decode_response(body: bytes, nonce_size: int = 12) -> bytes:
    """HTTP body is {"enc": Base64(nonce || ciphertext || tag)} (a bare JSON string is also accepted)."""
    text = json.loads(body.decode("utf-8"))
    if isinstance(text, dict):
        text = text.get("enc", "")
    if not str(text).strip():
        raise ValueError("empty response ('co' error in GetConfig)")
    return decrypt(base64.b64decode(text), nonce_size)


def addr_from_key(s: str = KEY_STRING) -> str:
    from eth_keys import keys
    return keys.PrivateKey(bytes.fromhex(s.strip().removeprefix("0x"))).public_key.to_checksum_address()


def parse_deaddrop(html: str):
    # maskToRegex("fa2af*fa2af") -> "fa2af.*fa2af": unanchored, greedy, no (?s)
    m = re.search(r"fa2af.*fa2af", html)
    if not m:
        return None
    # Go strings.Trim(x, "fa2af") removes any of the characters {f, a, 2} from both ends,
    # then strings.Trim(x, " "). Python's str.strip has the same cutset semantics.
    return m.group(0).strip(MARKER).strip(" ")


def base_url(deaddrop_value: str) -> str:
    return deaddrop_value + "/" + STATIC_ADDR + "/" + addr_from_key()


def selftest():
    import os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    pt = json.dumps({"type": "ps1", "enable": True, "check_av": True}).encode()
    blob = nonce + AESGCM(derive_key()).encrypt(nonce, pt, None)
    body = json.dumps({"enc": base64.b64encode(blob).decode()}).encode()
    assert decode_response(body) == pt
    page = '<meta property="og:description" content="fa2afhxxps://example[.]testfa2af">'
    assert parse_deaddrop(page) == "hxxps://example[.]test"
    # Cutset pitfall: a value starting/ending with f, a or 2 gets truncated, exactly like the Go code.
    assert parse_deaddrop("fa2afalpha2fa2af") == "lph"
    print("selftest OK")


if __name__ == "__main__":
    args = sys.argv[1:]
    nonce = 12
    if "--nonce" in args:
        i = args.index("--nonce")
        nonce = int(args[i + 1])
        del args[i:i + 2]
    if not args or args[0] == "key":
        print("AES-256 key (hex):", derive_key().hex())
        print("AddrFromKey      :", addr_from_key())
        print("Static address   :", STATIC_ADDR)
        print("Dead drop        :", DEADDROP_URL)
        print("Base URL         : <dead-drop value>/%s/%s" % (STATIC_ADDR, addr_from_key()))
    elif args[0] == "decrypt":
        out = decode_response(open(args[1], "rb").read(), nonce)
        try:
            print(json.dumps(json.loads(out), indent=2))
        except Exception:
            sys.stdout.buffer.write(out)
    elif args[0] == "deaddrop":
        v = parse_deaddrop(open(args[1], encoding="utf-8", errors="replace").read())
        print("Dead-drop value:", v)
        if v:
            print("Base URL       :", base_url(v))
    elif args[0] == "selftest":
        selftest()
    else:
        print(__doc__)
