# WailsLoader network hunting

Scope: these only work where the C2 traffic is visible in clear text (TLS-inspecting proxy,
decrypted traffic, or a C2 served over plain HTTP). The loader's C2 client sets
InsecureSkipVerify, which suggests the real C2 used HTTPS; that was not confirmed because the
Telegram invite was already revoked. Without decryption, the only visible step is the TLS
connection to t.me, which is not useful on its own.

## Indicators (family-level, derived from the 2FA Code Engine build and compared with AdPayWorks)

| Indicator | Value | Why it is useful |
|---|---|---|
| URI path | `/0x<40 hex>/0x<40 hex>` followed by an endpoint (`/config`, `/expect`, `/faq`, `/uptime`, ...) | The two Ethereum-style addresses come from AddrFromKey, shared across builds |
| Telemetry header | `Expectd: <3 digits>` sent to `.../expect` | Misspelled header; also present as a string in AdPayWorks (603264cb) |
| User-Agent | `Go-http-client/1.1` | Weak on its own, useful as a filter |
| Response body | JSON with a single `enc` field holding Base64 | Wrapper for every encrypted C2 response |

## Proxy log query (regex on the URL path)

```
(?i)/0x[0-9a-f]{40}/0x[0-9a-f]{40}(/[a-z]+)?/?$
```

Pair it with the User-Agent `Go-http-client/1.1` to cut noise. If the proxy logs request
headers, look for `Expectd` as a header name.
