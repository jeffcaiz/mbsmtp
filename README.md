# mbsmtp

**A small SMTP client for OpenWrt and embedded Linux.**

Send router alerts, cron reports and files from a shell script, or pass in a
complete message with `sendmail` syntax. mbsmtp streams bodies and attachments
through fixed-size buffers and uses the system mbedTLS libraries. Each invocation
submits one message to your relay and exits. There is no daemon or local queue.

## Install 0.6.0

Get the matching `aarch64_cortex-a53` package from a successful
[GitHub Actions build](https://github.com/jeffcaiz/mbsmtp/actions/workflows/build.yml).
Extract the artifact and run the command for your OpenWrt version.

```sh
# OpenWrt 25.12.7
apk add --allow-untrusted ./mbsmtp-0.6.0-*-openwrt25.12.7.apk

# OpenWrt 24.10.8
opkg install ./mbsmtp_0.6.0-*-openwrt24.10.8.ipk
```

The optional `mbsmtp-mta` package registers system `sendmail` links.
For other targets, see [Build and test](docs/building.md).

## Configure a relay

Edit `/etc/mbsmtprc`. Replace the example values and store the SMTP password
or app password in `/etc/mbsmtp.password`, readable only by the sending user.
Use `security starttls` for port 587 or `security tls` for implicit TLS on 465.

```ini
account default
host smtp.example.com
security starttls
auth on
user router@example.com
password_file /etc/mbsmtp.password
from router@example.com
```

Preview the settings with `mbsmtp -P`. Then run `mbsmtp --check` to test the
connection, certificate and login without sending mail.

## Send mail

```sh
# Send a short alert
mbsmtp --subject="WAN recovered" --body="Link is up" ops@example.com

# Attach files to a report
mbsmtp --subject="Daily report" --attach=report.csv --attach=router.log ops@example.com

# Read a complete message and use its To, Cc and Bcc recipients
mbsmtp -t < message.eml
```

Exit code `0` means the relay accepted the message. Final inbox delivery
depends on the receiving mail system.

## Documentation

- [Sending mail](docs/usage.md) covers pipes, attachments, headers and size limits.
- [Configuration](docs/configuration.md) covers accounts, TLS, credentials and timeouts.
- [CLI reference](docs/reference.md) lists options, exit codes and `msmtp` compatibility.
- [Build and test](docs/building.md) covers native Linux, OpenWrt SDKs and regression tests.

[MIT License](LICENSE)
