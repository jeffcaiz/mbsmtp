# Building and testing

[Back to mbsmtp](../README.md)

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

Use a disposable SDK with `libmbedtls` staged. The build script replaces
`package/mbsmtp` inside the SDK and updates its package configuration.

```sh
export OPENWRT_SDK=/path/to/openwrt-sdk
./tools/build-package.sh
ls dist/
```

## Install on OpenWrt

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
