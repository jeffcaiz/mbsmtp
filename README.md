# mbsmtp

Tiny SMTP-over-TLS client for embedded Linux and OpenWrt, built on mbedTLS.

`mbsmtp` is a minimal command-line SMTP sender designed for routers and
resource-constrained Linux systems. It links dynamically against the system
mbedTLS and libc, keeping the binary and dependency footprint small.

It offers two message modes:

- **`sendmail` mode**: `msmtp`-compatible sendmail invocation — reads a complete
  RFC 5322 message from **stdin** and supports `msmtp` command-line options and
  sendmail flags. Can be symlinked as `/usr/sbin/sendmail` so existing scripts
  calling `msmtp` or `sendmail` work unchanged.
- **`compose` mode**: direct command-line sending — builds a plain-text message
  from `--subject` / `--body` (or `--body-file`) and `--to` / positional
  recipients without reading the message from stdin.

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
- Does not build attachments or multipart MIME itself (`compose` mode produces
  a single `text/plain` body). Pre-encoded MIME supplied on stdin in `sendmail`
  mode is forwarded unchanged.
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
   options (`--subject`, `--body`, `--body-file`, `--to`) fails with exit 64.
2. **Explicit `--mode`** (when not forced by a `sendmail` symlink) decides:
   - `--mode=sendmail` rejects compose-only options (64).
   - `--mode=compose` rejects `-t` and `--read-envelope-from` (64), because
     those extract values from stdin headers.
3. **Automatic detection** (neither symlink `sendmail` nor `--mode`):
   - If `--body` **or** `--body-file` is present → `compose`.
   - Otherwise → `sendmail` (reads message from stdin).

Because `--subject` and `--to` alone do not trigger `compose`, passing them
without `--body`/`--body-file` or `--mode=compose` gives a clear usage error (64).

In `compose` mode, stdin is **never read for the message** — unless you
explicitly pass `--body-file=-`. Running an interactive compose command will
not block waiting for stdin EOF.

## Usage

### Compose mode (direct command-line sending)

Classic one-liner (legacy aliases work out of the box; `--body` triggers compose):

```sh
mbsmtp \
  --server smtp.example.com:587 --starttls \
  --user sender@example.com --password 'app-password' \
  --from sender@example.com --to admin@example.com \
  --subject "Storage alert" \
  --body "eMMC Life Time A reached 75%"
```

Using explicit mode and safer credential/body inputs (UTF-8 subjects are RFC 2047
encoded automatically in compose mode):

```sh
mbsmtp --mode=compose \
  --host=smtp.example.com --port=587 --tls=on --tls-starttls=on \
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

Security note: over plaintext (`tls=off`), if you enable AUTH PLAIN or LOGIN,
credentials are sent as base64-encoded cleartext on the wire. Use plaintext for
trusted LAN relays (`auth=off`), and TLS/STARTTLS whenever authenticating over
untrusted networks.

### Port and TLS defaults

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
message), nor together with `--body-file=-`. Multiple CLI password options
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

Syntax: `#` comments, blank lines, `key argument` (optionally double-quoted) or
`key=value`. Boolean values accept `on`/`off` (bare key = `on`). Supported keys:
`defaults`, `account <name> [:<parent>]`, `host`, `port`, `timeout` (seconds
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
  `Content-Type: text/plain; charset=utf-8`, and `text/plain` body; uses the same
  CRLF/dot-stuffing, auto `Date`/`Message-ID`, and SMTP state machine.
- Envelope sender priority (both modes): CLI `-f`/`--from` > config `from` (with
  `%F` substitution) > `From:` header (sendmail mode; `--read-envelope-from`
  explicit too) > `EMAIL` env > `USER@domain`.
- `BODY=8BITMIME` added when server advertises `8BITMIME`. Bodies are not
  re-encoded to Base64/QP. SMTPUTF8 is not supported (envelope addresses ASCII).

## Exit codes (`<sysexits.h>`)

Failure always exits non-zero; success (`0`) once the server replies `250` to
DATA (a subsequent `QUIT` failure does not change delivery status).

| Code | Symbol | Meaning |
| --- | --- | --- |
| 0 | `EX_OK` | Delivered |
| 64 | `EX_USAGE` | Bad option, invalid `--mode`, or flag/mode conflict |
| 65 | `EX_DATAERR` | Malformed headers, NUL bytes, or bad body input |
| 66 | `EX_NOINPUT` | Missing `-C` config file, password file, or `--body-file` |
| 67 | `EX_NOUSER` | No recipients, or invalid recipient/sender address |
| 69 | `EX_UNAVAILABLE` | SMTP 5xx permanent failure or TLS/certificate failure |
| 75 | `EX_TEMPFAIL` | Network/timeout failure or SMTP 4xx temporary failure |
| 77 | `EX_NOPERM` | SMTP authentication rejected |
| 78 | `EX_CONFIG` | Config error, missing account/host, or missing password |

## `msmtp` compatibility notes

- Accepted-and-ignored sendmail flags in `sendmail` mode follow `msmtp`:
  `-i`, `-m`, `-n`, `-G`, `-Amode`, `-Btype`, `-bm`, `-hN`, `-Ltag`,
  `-O option=value`, `-ox value`, and `-o...` options.
- `-v` / `--verbose` (and `-d`/`--debug`) redact credentials in SMTP logs.
- `--timeout` takes positive integer seconds (1–86400, default 30); `off` is
  not supported so unattended scripts cannot block forever.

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
  mode and ignore no-stdin options.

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
apk add --allow-untrusted ./mbsmtp-*-openwrt25.12.7.apk
apk add --allow-untrusted ./mbsmtp-mta-*-openwrt25.12.7.apk   # optional sendmail links

# OpenWrt 24.x (opkg):
opkg install ./mbsmtp_*-openwrt24.10.8.ipk
opkg install ./mbsmtp-mta_*-openwrt24.10.8.ipk

# Configure /etc/mbsmtprc; sendmail callers work unchanged:
printf 'From: sender@example.com\nTo: admin@example.com\nSubject: test\n\nhello\n' |
  sendmail -t -i
```

## License

MIT
