# mbsmtp

**0.6.0 · SMTP delivery for OpenWrt and embedded Linux**

Use `mbsmtp` for router alerts, cron reports and applications that invoke
`sendmail`. One process submits one message to a relay, reports a sysexits
status and exits. The runtime uses libc and mbedTLS.

## Configure, check, send

Example `/etc/mbsmtprc` for authenticated submission. Use your relay's hostname
and keep the password in a separate file readable only by the sending user.

```ini
account default
host smtp.example.com
security starttls
auth on
user router@example.com
password_file /etc/mbsmtp.password
from router@example.com
```

```sh
mbsmtp -P
mbsmtp --check
mbsmtp --subject="WAN recovered" --body="Link is up" ops@example.com
```

- `-P` / `--pretend` resolves the account, loaded configuration files, security
  mode, port, password source and size limit. It warns about plaintext AUTH
  and disabled certificate verification. It never connects, reads the message
  or runs a password command. A successful preview can still show a policy warning.
- `--check` tests name resolution, TCP, SMTP greeting, EHLO, configured TLS
  and configured AUTH. Each completed stage shows its elapsed milliseconds.
  TLS timing includes certificate verification. Total time ends after negotiation
  and optional authentication, before QUIT. The check uses real credentials
  when authentication is enabled.
  No MAIL, RCPT or DATA is sent. Success confirms the connection and configured
  login only. Relay permissions and final delivery require a real message.
  Use `mbsmtp --check -a work` to test a named account or
  `mbsmtp --check --host=smtp.example.com --security=tls` for a direct TLS check.
- **Upgrading from 0.3.0**: plaintext AUTH now fails with exit 78 by default.
  Select `--security=starttls` or `--security=tls`. Unauthenticated LAN relays
  continue to work. Automatic AUTH requires an advertised PLAIN or LOGIN
  mechanism. Invalid recipient lists and invalid account inheritance now fail
  before connecting.

## Message modes

It offers two message modes:

- **`sendmail` mode**: `msmtp`-compatible sendmail invocation — reads a complete
  RFC 5322 message from **stdin** and supports `msmtp` command-line options and
  sendmail flags. Can be symlinked as `/usr/sbin/sendmail` so existing scripts
  calling `msmtp` or `sendmail` work unchanged.
- **`compose` mode**: direct command-line sending — builds a plain-text message
  from `--subject` / `--body` (or `--body-file`) and `--to` / positional
  recipients. Repeat `--attach=FILE` to add files. Only `--body-file=-` reads
  the message body from stdin.

It supports TLS (implicit SMTPS and STARTTLS) as well as **plaintext SMTP**
(e.g. port 25 internal relays); TLS is optional, not mandatory.

## Features

- Two selectable/auto-detected modes: `sendmail` (stdin message) and `compose`
  (options message), locked to `sendmail` when invoked via a `sendmail` symlink
- Mainstream `msmtp` options (`--host`, `--port`, `--tls`, `--tls-starttls`,
  `--auth`, `--user`, `--passwordeval`, `-C`/`--file`, `-a`/`--account`,
  `-f`/`--from`, `-t`, `--read-envelope-from`, etc.)
- Legacy option aliases (`--server=HOST[:PORT]`, `--starttls`, `--to`, `--subject`,
  `--body`, `--ca-file`) for convenient alert scripts
- Implicit TLS (SMTPS), STARTTLS, or plain SMTP on any port (default port 25
  when TLS is off)
- SMTP AUTH PLAIN and AUTH LOGIN only (`--auth=on` auto-selects)
- Server certificate and hostname verification by default when TLS is used
  (`--tls-trust-file`, `--tls-certcheck`)
- Password via `--passwordeval` command, `--password-file`, config file,
  `--password-stdin` (when stdin is free), `/dev/tty` prompt, or `--password`
- Simple `msmtprc`-style config file (`/etc/mbsmtprc`) with `defaults`, named
  `account`s and single-parent inheritance
- `--pretend` / `-P` dry-run showing resolved mode and settings (password masked)
- Standard `<sysexits.h>` exit codes; no daemon, queue, or retry

## Non-goals and unsupported msmtp features

- Authentication is **PLAIN and LOGIN only** — no CRAM-MD5, EXTERNAL, OAuth2
  (`XOAUTH2`/`OAUTHBEARER`), SCRAM, GSSAPI, NTLM, or DIGEST-MD5.
- Compose supports plain text and file attachments. For HTML, inline images or
  custom multipart structures, supply a complete MIME message in sendmail mode.
- No queue scripts, retries on temporary failures, or daemon/server mode
  (`-bs` and `msmtpd` are unsupported).
- No `--configure` (SRV auto-discovery), `--rmqs`, LMTP, SOCKS5 proxy, Unix
  socket, IDN (SMTPUTF8), or `.netrc`.
- Config file `eval` lines are not executed. Unsupported config commands fail
  explicitly with `EX_CONFIG` (78) rather than being silently ignored.

## Mode selection rules

Choose the message mode explicitly with `--mode=sendmail` or `--mode=compose`:

1. **`sendmail` symlink wins (`argv[0]` basename is exactly `sendmail`)**:
   mode is hard-locked to `sendmail`. Passing `--mode=compose` or compose-only
   options (`--subject`, `--body`, `--body-file`, `--attach`, `--to`) fails with exit 64.
2. **Explicit `--mode`** (when not forced by a `sendmail` symlink) decides:
   - `--mode=sendmail` rejects compose-only options (64).
   - `--mode=compose` rejects `-t` and `--read-envelope-from` (64), because
     those extract values from stdin headers.
3. **Automatic detection** (neither symlink `sendmail` nor `--mode`):
   - If any of `--body`, `--body-file`, `--attach` is present → `compose`.
   - Otherwise → `sendmail` (reads message from stdin).

Because `--subject` and `--to` alone do not trigger `compose`, passing them
without `--body`, `--body-file`, `--attach` or `--mode=compose` gives a clear usage error (64).

In `compose` mode, stdin is **never read for the message** — unless you
explicitly pass `--body-file=-`. Running an interactive compose command will
not block waiting for stdin EOF.

## Usage

### Compose mode (direct command-line sending)

Classic one-liner (legacy aliases work out of the box; `--body` triggers compose):

```sh
mbsmtp \
  --server smtp.example.com:587 --starttls \
  --user sender@example.com --password-file /etc/mbsmtp.password \
  --from sender@example.com --to admin@example.com \
  --subject "Storage alert" \
  --body "eMMC Life Time A reached 75%"
```

Using explicit mode and safer credential/body inputs (UTF-8 subjects are RFC 2047
encoded automatically in compose mode):

```sh
mbsmtp --mode=compose \
  --host=smtp.example.com --security=starttls \
  --user=sender@example.com --password-file=/etc/mbsmtp.password \
  --from=sender@example.com --to=admin@example.com --to=ops@example.com \
  --subject="存储告警" --body="eMMC Life Time A reached 75%"

# Body from a file (also avoids Linux's ~128 KiB single-argv length limit):
mbsmtp --mode=compose --host=smtp.example.com --port=465 --tls --tls-starttls=off \
  --user=sender@example.com --passwordeval='cat /etc/mbsmtp.password' \
  --from=sender@example.com --to=admin@example.com \
  --subject="Long report" --body-file=/tmp/report.txt

# Body from a pipe, password from file/stdin-free sources:
cat report.txt | mbsmtp --mode=compose --host=mail.internal \
  --from=sender@example.com --to=admin@example.com --body-file=-

# Compose body as argument + password from stdin:
mbsmtp --body="Alert" --to=admin@example.com --host=mail.example.com \
  --tls=on --user=sender@example.com --password-stdin <<< 'secret-password'
```

`--to` may be repeated or comma-separated and merges with positional
recipients (deduplicated). `--body` and `--body-file` are mutually exclusive.

### Sendmail mode (`msmtp` compatible, message from stdin)

```sh
printf 'From: sender@example.com\nTo: admin@example.com\nSubject: Storage alert\n\neMMC Life Time A reached 75%%\n' |
  mbsmtp --host=smtp.example.com --port=587 --tls=on --tls-starttls=on \
         --auth=on --user=sender@example.com \
         --passwordeval='cat /etc/mbsmtp.password' \
         -t
```

Non-ASCII `Subject:` headers supplied via stdin should be RFC 2047 encoded by
the caller; headers and pre-encoded bodies are forwarded unchanged.

### Plaintext SMTP on port 25 (not TLS-only)

Whenever `tls` is off (the default), `mbsmtp` talks plain SMTP over TCP — it
neither wraps the connection in TLS nor sends STARTTLS. Port defaults to 25
unless `--port` (or `--server` port / config `port`) overrides it. For example,
sending through a trusted internal relay without authentication:

```sh
# compose mode over plain SMTP on port 25
mbsmtp --body="Fan replaced" --subject="HW notice" \
  --from=root@nas.local --to=ops@example.com \
  --server=192.168.1.10:25 --auth=off

# sendmail mode over plain SMTP on port 25
printf 'To: ops@example.com\nSubject: HW notice\n\nFan replaced\n' |
  mbsmtp --host=192.168.1.10 --port=25 --auth=off -t
```

For an exceptional legacy setup, `--allow-insecure-auth` or
`allow_insecure_auth on` permits plaintext AUTH. Anyone able to observe this
connection can read the password. Prefer TLS with certificate checking.

### Security modes and ports

| CLI | Configuration | Connection | Default port |
| --- | --- | --- | --- |
| `--security=plain` | `security plain` | Plain SMTP | 25 |
| `--security=starttls` | `security starttls` | Upgrade after EHLO | 587 |
| `--security=tls` | `security tls` | TLS before greeting | 465 |

Explicit ports always win. Prefer one syntax per account. The older flags
are still supported with their original defaults. The compiled default is
plaintext, while the OpenWrt sample configuration enables STARTTLS.

| Condition | `tls` | Default port |
| --- | --- | --- |
| No `--tls` / `tls=off` | off (plain SMTP) | **25** |
| `tls=on`, `tls_starttls=off` | implicit TLS | **465** |
| `tls=on`, `tls_starttls=on` | STARTTLS | **25** (msmtp rule), or **587** with legacy `--starttls` |

Explicit `--port` or config `port` always wins.

### Password sources

With `auth` enabled, the active account uses one password source: `password`,
`passwordeval` (shell command via `/bin/sh -c`, child stdin attached to
`/dev/null`, 10s timeout), `password_file`, or `password_stdin`. Later config
lines override earlier sources. If none is set, `mbsmtp` prompts on `/dev/tty`
when available, otherwise exits non-zero (78 `EX_CONFIG`).

`--password-stdin` is **not** usable in `sendmail` mode (stdin carries the
message), nor together with `--body-file=-`. It works with `--check`. Multiple CLI password options
together fail with `EX_USAGE` (64).

## Configuration file

Reads `/etc/mbsmtprc` (optional), then `~/.msmtprc` (optional) or the file from
`-C` / `--file` (must exist if `-C` is given).

Account selection:
1. `-a` / `--account` picks the named account (must exist).
2. Else `-f` / `--from` picks the first account whose `from` equals that address.
3. Otherwise `default` (top-level keys without an `account` block apply to
   `default`).
4. CLI options override account settings. `--host` bypasses config files
   completely (and is mutually exclusive with `-a`).

Each file starts at the default account. An account can inherit from one
previously defined account. Unknown parents, multiple parents and unreadable
configuration files are errors. Only missing optional files are skipped.

Syntax: `#` comments, blank lines, `key argument` (optionally double-quoted) or
`key=value`. Boolean values accept `on`/`off` (bare key = `on`). Supported keys:
`defaults`, `account <name> [:<parent>]`, `host`, `port`, `security`,
`allow_insecure_auth`, `max_size`, `session_timeout` (0–86400 seconds), `timeout` (seconds
1–86400), `domain` (EHLO argument), `tls`, `tls_starttls`, `tls_trust_file` (path
or `system`), `tls_certcheck`, `tls_host_override`, `auth` (`on`/`off`/`plain`/`login`),
`user`, `password`, `passwordeval`, `password_file`, `password_stdin`, `from`
(supports `%F` for the `From:` header address).

Example `/etc/mbsmtprc` (installed by the OpenWrt package with mode `0600`):

```
defaults
    tls on
    tls_trust_file system
    timeout 30

account default
    host smtp.example.com
    port 587
    tls_starttls on
    auth on
    user sender@example.com
    passwordeval cat /etc/mbsmtp.password
    from sender@example.com
```

`SMTPSERVER` environment variable is used as a host fallback when no host is
configured via `--host`, `-a`, or config.

## Message and header handling

- `sendmail` mode: stdin read to EOF (a lone `.` line does not stop reading),
  line endings normalized to CRLF, dot-stuffing applied.
  - `Bcc:` headers removed (addresses used by `-t`).
  - Missing `From:`, `Date:`, `Message-ID:` headers added (`-F` sets full name for
    auto-added `From:`). Existing headers/body encoding are never rewritten.
  - Recipients: `-t` adds `To:`/`Cc:`/`Bcc:` addresses (folding, `Name <addr>`,
    and quoted commas handled) on top of positional recipients.
- `compose` mode: builds `Subject` (RFC 2047 for UTF-8), `To`, `From`,
  and a UTF-8 plain-text body. With attachments the top level is
  `multipart/mixed` and the first part contains the body.
- Envelope sender priority (both modes): CLI `-f`/`--from` > explicit
  `--read-envelope-from` > config `from` (with
  `%F` substitution) > `From:` header (sendmail mode) > `EMAIL` env > `USER@domain`.
- `BODY=8BITMIME` added when server advertises `8BITMIME`. Bodies are not
  re-encoded to Base64/QP. SMTPUTF8 is not supported (envelope addresses ASCII).

### Large reports and attachments

Use `--body-file` to put a report in the message and `--attach` for files the
recipient can save separately. An attachment alone selects compose mode with
an empty text part. The examples assume a configured default account.

```sh
mbsmtp --subject="Daily report" --body="Report and logs attached." \
  --attach=report.csv --attach=/tmp/router.log --session-timeout=120 ops@example.com

# Plain text inside the message
mbsmtp --subject="Daily report" --body-file=report.txt ops@example.com
logread | mbsmtp --subject="Router log" --body-file=- ops@example.com

# Already assembled multipart message, including To and MIME headers
mbsmtp -t < report-with-attachment.eml
```

Repeat `--attach` up to 16 times. Use stable regular files with UTF-8 names.
The client opens all attachments before connecting and sends them in argument
order. Only the basename is transmitted. Long and non-ASCII names use RFC 2231.
Common extensions select a MIME type, with `application/octet-stream` as the
fallback. Binary data is Base64 encoded in 76-character lines while sending.
There is no temporary copy. Reading attachments from stdin or FIFOs is
unsupported. Changing files during delivery may cause the transfer to abort.

Use finite inputs. A live log tail that never closes keeps the SMTP transaction
open. EOF on a pipe ends the message even if the producer failed. If partial
reports are unacceptable, check the producer's exit status before submitting a
completed file. The sendmail input limit includes encoded attachment bytes.

### Delivery and resource limits

- Addresses may be local names or ASCII dot-atom mailboxes with DNS-style
  domains. Quoted display names and nested comments are supported. Groups,
  quoted local parts and domain literals are outside this subset.
- If any RCPT is refused the transaction stops before DATA for all recipients.
  The client has no automatic retry. A disconnect after DATA and before the
  final reply leaves delivery uncertain.
- `--max-size=BYTES` or `max_size` limits input to 1–33554432 bytes (default
  32 MiB). For sendmail this counts the original input. For plain compose it
  counts the source body. For compose with attachments it counts the entire
  generated MIME message, including headers, CRLF, boundaries and Base64,
  excluding SMTP dot-stuffing and the final dot. Allow about 37% extra for
  encoded attachment bytes, plus the text and headers. The relay may impose
  a smaller limit.
  Use a lower value such as `max_size 1048576` for small router alerts.
  Headers are limited to 256 KiB and 1024 fields. Up to 1024 distinct
  recipients are accepted.
- File and stdin bodies stream through an 8 KiB input buffer and an 8 KiB
  output buffer. Only the bounded header section needs to be parsed in full.
  The client does not spool the body to disk. Inline `--body` text still lives
  in process memory.
- Headers and addresses are validated before connecting. Body validation
  continues during DATA. A late NUL byte, size violation or read failure
  closes the connection without the final SMTP dot. The relay may already
  have received a prefix but the client never commits that partial message.
  The client may stop reading stdin early on error.
- A missing Message-ID uses 16 random bytes from `/dev/urandom`.

## Exit codes (`<sysexits.h>`)

Failure always exits non-zero; success (`0`) once the server replies `250` to
DATA (a subsequent `QUIT` failure does not change delivery status).

| Code | Symbol | Meaning |
| --- | --- | --- |
| 0 | `EX_OK` | Delivered |
| 64 | `EX_USAGE` | Bad option, invalid `--mode`, or flag/mode conflict |
| 65 | `EX_DATAERR` | Malformed headers, NUL in text, invalid filename or size limit exceeded |
| 66 | `EX_NOINPUT` | Missing config, password or body file, or unavailable attachment |
| 67 | `EX_NOUSER` | No recipients, or invalid recipient/sender address |
| 69 | `EX_UNAVAILABLE` | SMTP 5xx permanent failure or TLS/certificate failure |
| 74 | `EX_IOERR` | Message read failure, truncated input or attachment size mismatch |
| 75 | `EX_TEMPFAIL` | Network/timeout failure or SMTP 4xx temporary failure |
| 77 | `EX_NOPERM` | SMTP authentication rejected |
| 78 | `EX_CONFIG` | Config error, missing account/host, or missing password |

## `msmtp` compatibility notes

- Accepted-and-ignored sendmail flags in `sendmail` mode follow `msmtp`:
  `-i`, `-m`, `-n`, `-G`, `-Amode`, `-Btype`, `-bm`, `-hN`, `-Ltag`,
  `-O option=value`, `-ox value`, and `-o...` options.
- `-v` / `--verbose` (and `-d`/`--debug`) redact credentials in SMTP logs.
- `--timeout` takes positive integer seconds (1–86400, default 30); `off` is
  unsupported. The timeout covers TCP connect, TLS handshake, each write and
  each complete SMTP reply, including multiline replies.
- `--session-timeout=SECONDS` (config `session_timeout`) adds a single deadline
  from DNS lookup through QUIT, including waits for additional input during
  DATA. Use 1–86400 seconds or 0 to disable it (default). Initial input,
  header parsing and credential lookup happen before this clock starts.
  Expiry returns 75 unless the relay has already acknowledged the message
  or the connection check has completed. A timeout waiting for the final
  DATA reply leaves delivery uncertain. Check before retrying.

## Dependencies

- POSIX libc (musl on OpenWrt)
- mbedTLS 3.x or 4.x (`libmbedtls`, `libmbedx509`, `libmbedcrypto`; OpenWrt
  packages use 3.6)
- CA certificate bundle (`ca-bundle`) when `tls_trust_file` is `system` and TLS
  is enabled

## Build (native)

```sh
make
```

## Regression tests

```sh
make test
make test-asan
make test-ubsan
```

Test builds use a temporary home and system config. Python 3.8+ runs the
loopback SMTP server and OpenSSL generates a disposable certificate. These
tools are only needed on the development machine. GitHub Actions runs all
three targets before building either package format.

The entry point in `src/main.c` coordinates CLI parsing, configuration,
message preparation, credential lookup and SMTP delivery. `src/address.c`
handles mailbox lists, `src/input.c` streams and normalizes input,
`src/message.c` parses and builds headers, `src/mime.c` streams attachments,
`src/smtp.c` owns the SMTP conversation and `src/transport.c` owns TCP/TLS.

## Build OpenWrt packages

`openwrt/Makefile` follows the OpenWrt package guidelines: compilation runs in
`Build/Compile` with OpenWrt's `TARGET_CFLAGS` / `TARGET_CPPFLAGS` /
`TARGET_LDFLAGS`, and stripping is left to OpenWrt's `RSTRIP` (`sstrip` by
default).

Two packages are built:
- **`mbsmtp`**: `/usr/bin/mbsmtp` and `/etc/mbsmtprc` (mode `0600`, `conffiles`),
  `CATEGORY:=Mail`, `DEPENDS:=+libmbedtls +ca-bundle`.
- **`mbsmtp-mta`** (optional, like `msmtp-mta`): depends on `mbsmtp` and uses
  OpenWrt `ALTERNATIVES` (priority 100) to register `/usr/sbin/sendmail` and
  `/usr/lib/sendmail` pointing to `/usr/bin/mbsmtp` via `update-alternatives`.
  These links have basename `sendmail`, so they automatically run in `sendmail`
  mode and reject compose-only options.

`.github/workflows/build.yml` cross-builds both packages with the official SDK
for `mediatek/filogic` (`aarch64_cortex-a53`):

| OpenWrt version | Package format | Package manager | mbedTLS |
| --- | --- | --- | --- |
| `25.12.7` | `.apk` | `apk` | 3.6.8 (`libmbedtls21`) |
| `24.10.8` | `.ipk` | `opkg` | 3.6.6 (`libmbedtls21`) |

Pushing a `v*` tag also publishes the packages and `SHA256SUMS` to a GitHub
Release.

Local build with an SDK that already has `libmbedtls` staged:

```sh
export OPENWRT_SDK=/path/to/openwrt-sdk
./tools/build-package.sh
ls dist/
```

### Install on OpenWrt

```sh
# OpenWrt 25.x (apk):
apk add --allow-untrusted ./mbsmtp-0.6.0-*-openwrt25.12.7.apk
apk add --allow-untrusted ./mbsmtp-mta-0.6.0-*-openwrt25.12.7.apk   # optional sendmail links

# OpenWrt 24.x (opkg):
opkg install ./mbsmtp_0.6.0-*-openwrt24.10.8.ipk
opkg install ./mbsmtp-mta_0.6.0-*-openwrt24.10.8.ipk

# Configure /etc/mbsmtprc; sendmail callers work unchanged:
printf 'From: sender@example.com\nTo: admin@example.com\nSubject: test\n\nhello\n' |
  sendmail -t -i
```

## License

MIT
