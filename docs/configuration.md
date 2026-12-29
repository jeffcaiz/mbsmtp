# Accounts and SMTP settings

[Back to mbsmtp](../README.md)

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

## Security modes and ports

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

TLS verifies the server certificate and hostname by default.
Use `tls_trust_file` to select a custom CA bundle.

For an exceptional legacy setup, `--allow-insecure-auth` or
`allow_insecure_auth on` permits plaintext AUTH. Anyone able to observe this
connection can read the password. Prefer TLS with certificate checking.

## Password sources

With `auth` enabled, the active account uses one password source: `password`,
`passwordeval` (shell command via `/bin/sh -c`, child stdin attached to
`/dev/null`, 10s timeout), `password_file`, or `password_stdin`. Later config
lines override earlier sources. If none is set, `mbsmtp` prompts on `/dev/tty`
when available, otherwise exits non-zero (78 `EX_CONFIG`).

`--password-stdin` is **not** usable in `sendmail` mode (stdin carries the
message), nor together with `--body-file=-`. It works with `--check`. Multiple CLI password options
together fail with `EX_USAGE` (64).

## Diagnostics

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

## Timeouts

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

## Upgrading from 0.3.0

Plaintext AUTH now fails with exit 78 by default. Select `--security=starttls`
or `--security=tls`. Unauthenticated LAN relays continue to work. Automatic
AUTH requires an advertised PLAIN or LOGIN mechanism. Invalid recipient lists
and invalid account inheritance now fail before connecting.
