# CLI and compatibility reference

[Back to mbsmtp](../README.md)

Run `mbsmtp --help` for all options and `mbsmtp --version` for the installed version.

| Task | Options |
| --- | --- |
| Select an account | `-C FILE`, `-a NAME`, `-f ADDRESS` |
| Connect directly | `--host=HOST`, `--port=PORT`, `--server=HOST[:PORT]`, `--domain=DOMAIN` |
| Select transport | `--security=plain\|starttls\|tls`, `--tls`, `--tls-starttls`, `--starttls` |
| Verify the relay | `--tls-trust-file=FILE` (alias `--ca-file`), `--tls-host-override=NAME`, `--tls-certcheck=on` |
| Authenticate | `--auth=on\|off\|plain\|login`, `--user=USER`, `--password-file=FILE`, `--passwordeval=CMD`, `--password-stdin` |
| Compose | `--mode=compose`, `--to=ADDR`, `--subject=TEXT`, `--body=TEXT`, `--body-file=FILE`, `--attach=FILE` |
| Read a message | `--mode=sendmail`, `-t`, `--read-envelope-from`, `-F NAME` |
| Set limits | `--timeout=SECONDS`, `--session-timeout=SECONDS`, `--max-size=BYTES` |
| Diagnose | `-P` / `--pretend`, `--check`, `-v` / `--verbose` |

See [account configuration](configuration.md) and [sending examples](usage.md).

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
