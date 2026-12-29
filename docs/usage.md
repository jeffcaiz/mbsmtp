# Sending mail

[Back to mbsmtp](../README.md)

## Large reports and attachments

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

## Direct submission

Passing `--host` or `--server` bypasses account files. Provide TLS, sender and
credentials explicitly when using an authenticated relay.

This example uses the legacy `--server` and `--starttls` aliases.

```sh
mbsmtp \
  --server smtp.example.com:587 --starttls \
  --user sender@example.com --password-file /etc/mbsmtp.password \
  --from sender@example.com --to admin@example.com \
  --subject "Storage alert" \
  --body "eMMC Life Time A reached 75%"
```

Compose mode encodes UTF-8 subjects automatically.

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
  --security=starttls --user=sender@example.com --password-stdin < /etc/mbsmtp.password
```

`--to` may be repeated or comma-separated and merges with positional
recipients. Duplicate addresses are removed. Choose either `--body` or `--body-file`.

## Sending a complete message

```sh
printf 'From: sender@example.com\nTo: admin@example.com\nSubject: Storage alert\n\neMMC Life Time A reached 75%%\n' |
  mbsmtp --host=smtp.example.com --port=587 --tls=on --tls-starttls=on \
         --auth=on --user=sender@example.com \
         --passwordeval='cat /etc/mbsmtp.password' \
         -t
```

Non-ASCII `Subject:` headers supplied via stdin should be RFC 2047 encoded by
the caller; headers and pre-encoded bodies are forwarded unchanged.

## Internal SMTP relay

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

## Delivery and resource limits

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
