# Accounts and SMTP settings

[Back to mbsmtp](../README.md)

## Configuration file

For one relay, put the settings directly in `/etc/mbsmtprc`. Replace the
example addresses and store the SMTP password or app password in a separate
file readable only by the sending user.

```ini
host smtp.example.com
security starttls
auth on
user router@example.com
password_file /etc/mbsmtp.password
from router@example.com
```

Run `mbsmtp -P` to preview the settings and `mbsmtp --check` to test the login
without sending mail. For multiple accounts, see [Advanced configuration](#advanced-configuration).

Write one setting per line as `key value` or `key=value`. Values can be
double-quoted. Blank lines and `#` comments are allowed. Boolean settings
accept `on` or `off`. A bare boolean key means `on`.

mbsmtp reads `/etc/mbsmtprc` first, then `~/.msmtprc`. Use `-C FILE` or
`--file=FILE` to replace the user file. Missing standard files are skipped.
An unreadable file or a missing explicitly requested file is an error.
Command-line settings take precedence. Specifying `--host` skips both files.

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
  Use `mbsmtp --check --host=smtp.example.com --security=tls` for a direct TLS check.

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

## Advanced configuration

### Multiple accounts and shared settings

Use `defaults` for settings shared by new accounts. Use `account default`
for the account mbsmtp selects when no other account matches.

```ini
defaults
    security starttls
    auth on
    timeout 15

account default
    host smtp.example.com
    user router@example.com
    password_file /etc/mbsmtp.password
    from router@example.com

account backup
    host smtp.example.org
    user backup@example.org
    password_file /etc/backup.password
    from backup@example.org
```

Both accounts use STARTTLS and a 15-second timeout. Each has its own server
and credentials. Run `mbsmtp -P` to preview the primary relay or
`mbsmtp -P -a backup` to preview the backup. Switching is manual.

Each file begins with `default` selected. Settings before the first
`account` or `defaults` line apply to that account, even if the previous file
ended with `account backup`. Indentation is optional. Reopening an existing
account by name keeps its settings unless you specify a parent.

### Inherit from an account

Write `account child : parent` to copy the parent's current settings, then
override individual values. For example, append this to the file above if
the primary relay allows the same login to send from an alias.

```ini
account alerts : default
    from alerts@example.com
```

`mbsmtp -P -a alerts` now shows the primary host, login and password source
with `alerts@example.com` as the sender. Later changes to `default` leave
`alerts` unchanged. If you change the host, review the inherited credentials
before connecting.

The parent must already be defined in the same file or an earlier file.
For example, a user file can inherit from an account in `/etc/mbsmtprc`.
Unknown parents, self-inheritance and multiple parents are errors.

### Account selection

1. `-a NAME` or `--account=NAME` selects an existing account by name.
2. Without `-a`, `-f ADDRESS` or `--from=ADDRESS` selects the first account
   whose `from` exactly matches the address.
3. Otherwise mbsmtp uses `default`.

`--host` bypasses account selection and cannot be combined with `-a`.
If no host is configured and `-a` was omitted, mbsmtp tries `SMTPSERVER`.

### Configuration keys

- Connection — `host`, `port`, `domain` (EHLO name), `timeout`, `session_timeout`
- TLS — `security`, `tls`, `tls_starttls`, `tls_trust_file`, `tls_certcheck`, `tls_host_override`
- Authentication — `auth` (`on`, `off`, `plain` or `login`), `allow_insecure_auth`, `user`,
  `password`, `passwordeval`, `password_file`, `password_stdin`
- Message — `from` (supports `%F` for the `From:` header address), `max_size`

## Upgrading from 0.3.0

Plaintext AUTH now fails with exit 78 by default. Select `--security=starttls`
or `--security=tls`. Unauthenticated LAN relays continue to work. Automatic
AUTH requires an advertised PLAIN or LOGIN mechanism. Invalid recipient lists
and invalid account inheritance now fail before connecting.
