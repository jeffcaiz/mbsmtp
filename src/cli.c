#include "mbsmtp.h"

static void print_usage(FILE *out)
{
    fprintf(out,
            "Usage: mbsmtp [options] [--] recipients...           (sendmail mode)\n"
            "       mbsmtp [options] -t [recipients...]             (sendmail mode)\n"
            "       mbsmtp [options] [--body TEXT] [--attach FILE] --to ADDR (compose)\n"
            "Two message modes (--mode=sendmail|compose):\n"
            "  sendmail  Read complete RFC 5322 message from stdin (msmtp style).\n"
            "  compose   Build plain-text message from --subject/--body/--to (never reads\n"
            "            stdin for the message unless --body-file=- is given).\n"
            "Mode selection: basename 'sendmail' forces sendmail mode; otherwise explicit\n"
            "  --mode wins; otherwise --body/--body-file/--attach triggers compose mode.\n\n"
            "Configuration options:\n"
            "  --host=HOST           SMTP server (bypasses config files; no config merged)\n"
            "  --server=HOST[:PORT]  Alias for --host (and optional :PORT)\n"
            "  --port=PORT           Server port (default: 465 implicit TLS, 587 with legacy\n"
            "                        --starttls, else 25; msmtp rule is 465 else 25)\n"
            "  --security=MODE       plain (25), starttls (587), tls (465)\n"
            "  --allow-insecure-auth Permit credentials on plaintext SMTP\n"
            "  --max-size=BYTES      Input limit (default 33554432)\n"
            "  --check               Check connection and configured AUTH without sending\n"
            "  --tls[=on|off]        Enable TLS (default: off = plain SMTP; bare --tls = on)\n"
            "  --tls-starttls[=on|off] Use STARTTLS when --tls=on (default: on)\n"
            "  --starttls            Legacy alias for --tls=on --tls-starttls=on\n"
            "  --tls-trust-file=FILE CA bundle file, or 'system' (default: " DEFAULT_CA_FILE ")\n"
            "  --tls-certcheck[=on|off] Verify certificate and hostname (default: on)\n"
            "  --session-timeout=N   Overall SMTP seconds (0 disables, default 0)\n"
            "  --timeout=SECONDS     Connect and I/O timeout (default: 30)\n"
            "  --domain=DOMAIN       EHLO argument (default: localhost)\n"
            "  --auth[=on|off|plain|login] Enable or choose SMTP AUTH (default: off)\n"
            "  --user=USER           SMTP username\n"
            "  --passwordeval=CMD    Run shell command to obtain password (stdout)\n"
            "  --password=PASS       Password as argument (mbsmtp extension)\n"
            "  --password-file=FILE  Read password from FILE (mbsmtp extension)\n"
            "  --password-stdin      Read password from stdin (check or compose unless\n"
            "                        stdin is used by --body-file=-)\n"
            "  -C, --file=FILE       Load user config from FILE (system /etc/mbsmtprc still read)\n"
            "  -a, --account=NAME    Select account from config (default: account 'default')\n"
            "Sendmail-mode options:\n"
            "  -f, --from=ADDR       Envelope sender (also selects matching config account)\n"
            "  -t, --read-recipients Add recipients from To:, Cc:, Bcc: headers\n"
            "  --read-envelope-from  Read envelope sender from From: header\n"
            "  -F NAME               Full name used when adding missing From: header\n"
            "Compose options (--body, --body-file or --attach selects compose):\n"
            "  --subject=SUBJECT     Subject (UTF-8 RFC 2047 encoded automatically)\n"
            "  --body=TEXT           Plain-text body (UTF-8, dot-stuffed, CRLF-normalized)\n"
            "  --attach=FILE         Attach a regular file (repeatable, up to 16)\n"
            "  --body-file=FILE      Read body from FILE, or '-' for stdin\n"
            "  --to=ADDR             Recipient (repeatable or comma-separated; adds to args)\n"
            "General options:\n"
            "  -P, --pretend         Print resolved settings and mode (password masked), exit\n"
            "  -v, --verbose         Log SMTP dialogue to stderr (credentials redacted)\n"
            "  --version             Print version and exit\n"
            "  --help                Show this help and exit\n"
            "Ignored in sendmail mode: -i, -m, -n, -G, -Amode, -Btype, -hN, -Ltag,\n"
            "                          -Ooption=val, -ox val (and -o... options).\n"
            "Config file: " SYSTEM_CONFIG_FILE " (plus ~/.msmtprc; simple msmtprc-style subset)\n");
}

static int cli_add_override(cli_opts *cli, const char *key, const char *val, bool has_arg)
{
    uint64_t bit = 0;
    int r = apply_setting(&cli->s, key, val, has_arg, &bit);
    if (r == 0) {
        cli->mask |= bit;
        if (bit & PW_MASK)
            cli->password_mask |= (unsigned int)bit;
        return 0;
    }

    failf("invalid or unsupported value for %s", key);
    return -1;
}

static const char *next_arg_value(int argc, char **argv, int *i, const char *attached)
{
    if (attached && *attached)
        return attached;
    if (*i + 1 >= argc)
        return NULL;
    (*i)++;
    return argv[*i];
}

static int add_server_override(cli_opts *cli, const char *val)
{
    const char *pstart = val, *pend = NULL, *port_arg = NULL;
    size_t plen;
    if (val[0] == '[') {
        pend = strchr(val, ']');
        if (!pend)
            goto bad;
        pstart = val + 1;
        if (pend[1] == ':')
            port_arg = pend + 2;
        else if (pend[1] != '\0')
            goto bad;
    } else {
        const char *fc = strchr(val, ':');
        if (fc && fc == strrchr(val, ':')) {
            pend = fc;
            port_arg = fc + 1;
        } else {
            pend = val + strlen(val);
        }
    }
    plen = (size_t)(pend - pstart);
    if (plen == 0 || plen >= 256)
        goto bad;
    char host[256];
    memcpy(host, pstart, plen);
    host[plen] = '\0';
    for (const char *p = host; *p; p++) {
        if (isspace((unsigned char)*p) || (unsigned char)*p < 32)
            goto bad;
    }
    if (cli_add_override(cli, "host", host, true) < 0)
        return -1;
    if (port_arg && cli_add_override(cli, "port", port_arg, true) < 0)
        return -1;
    return 0;
bad:

    failf("invalid --server value '%s' (expected HOST or HOST:PORT)", val);
    return -1;
}

int parse_cli(int argc, char **argv, cli_opts *cli)
{
    bool positional_only = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (positional_only || arg[0] != '-' || arg[1] == '\0') {
            cli->pos_args = xrealloc(cli->pos_args, (cli->pos_count + 1) * sizeof(*cli->pos_args));
            cli->pos_args[cli->pos_count++] = xstrdup(arg);
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            positional_only = true;
            continue;
        }
        if (arg[1] == '-') {
            const char *body = arg + 2;
            const char *eq = strchr(body, '=');
            char namebuf[128];
            size_t nlen = eq ? (size_t)(eq - body) : strlen(body);
            if (nlen >= sizeof(namebuf)) {
                return failf("option name too long");
            }
            memcpy(namebuf, body, nlen);
            namebuf[nlen] = '\0';
            const char *inline_val = eq ? eq + 1 : NULL;
            bool has_inline = eq != NULL;

            if (strcmp(namebuf, "help") == 0) {
                print_usage(stdout);
                return 1; /* special: exit 0 requested */
            }
            if (strcmp(namebuf, "version") == 0) {
                printf("mbsmtp %s\n", PROGRAM_VERSION);
                return 1;
            }
            if (strcmp(namebuf, "check") == 0) {
                if (has_inline)
                    return failf("--check takes no argument");
                cli->check = true;
                continue;
            }
            if (strcmp(namebuf, "allow-insecure-auth") == 0) {
                if (cli_add_override(cli, "allow_insecure_auth", inline_val, has_inline) < 0)
                    return -1;
                continue;
            }
            if (strcmp(namebuf, "pretend") == 0) {
                cli->pretend = true;
                continue;
            }
            if (strcmp(namebuf, "verbose") == 0 || strcmp(namebuf, "debug") == 0) {
                cli->verbose = true;
                continue;
            }
            if (strcmp(namebuf, "read-recipients") == 0) {
                cli->read_recipients = true;
                continue;
            }
            if (strcmp(namebuf, "read-envelope-from") == 0) {
                cli->read_envelope_from = true;
                continue;
            }
            if (strcmp(namebuf, "password-stdin") == 0) {
                if (cli_add_override(cli, "password_stdin", "", false) < 0)
                    return -1;
                continue;
            }
            if (strcmp(namebuf, "starttls") == 0) {
                if (cli_add_override(cli, "tls", "on", true) < 0 ||
                    cli_add_override(cli, "tls_starttls", "on", true) < 0)
                    return -1;
                cli->s.submission_port = true;
                continue;
            }

            if (strcmp(namebuf, "tls") == 0 || strcmp(namebuf, "tls-starttls") == 0 ||
                strcmp(namebuf, "tls-certcheck") == 0 || strcmp(namebuf, "auth") == 0) {
                const char *key = strcmp(namebuf, "tls") == 0             ? "tls"
                                  : strcmp(namebuf, "tls-starttls") == 0  ? "tls_starttls"
                                  : strcmp(namebuf, "tls-certcheck") == 0 ? "tls_certcheck"
                                                                          : "auth";
                if (cli_add_override(cli, key, inline_val ? inline_val : "", has_inline) < 0)
                    return -1;
                continue;
            }

            enum {
                K_SETTING,
                K_FILE,
                K_ACCOUNT,
                K_BODY,
                K_BODY_FILE,
                K_SUBJECT,
                K_ATTACH,
                K_TO,
                K_MODE,
                K_SERVER
            } kind = K_SETTING;
            const char *key = NULL;
            if (strcmp(namebuf, "host") == 0)
                key = "host";
            else if (!strcmp(namebuf, "security"))
                key = "security";
            else if (!strcmp(namebuf, "max-size"))
                key = "max_size";
            else if (strcmp(namebuf, "port") == 0)
                key = "port";
            else if (!strcmp(namebuf, "session-timeout"))
                key = "session_timeout";
            else if (!strcmp(namebuf, "attach"))
                kind = K_ATTACH;
            else if (strcmp(namebuf, "timeout") == 0)
                key = "timeout";
            else if (strcmp(namebuf, "domain") == 0)
                key = "domain";
            else if (strcmp(namebuf, "tls-trust-file") == 0 || strcmp(namebuf, "ca-file") == 0)
                key = "tls_trust_file";
            else if (strcmp(namebuf, "tls-host-override") == 0)
                key = "tls_host_override";
            else if (strcmp(namebuf, "user") == 0)
                key = "user";
            else if (strcmp(namebuf, "passwordeval") == 0)
                key = "passwordeval";
            else if (strcmp(namebuf, "password") == 0)
                key = "password";
            else if (strcmp(namebuf, "password-file") == 0)
                key = "password-file";
            else if (strcmp(namebuf, "from") == 0)
                key = "from";
            else if (strcmp(namebuf, "file") == 0)
                kind = K_FILE;
            else if (strcmp(namebuf, "account") == 0)
                kind = K_ACCOUNT;
            else if (strcmp(namebuf, "body") == 0)
                kind = K_BODY;
            else if (strcmp(namebuf, "body-file") == 0)
                kind = K_BODY_FILE;
            else if (strcmp(namebuf, "subject") == 0)
                kind = K_SUBJECT;
            else if (strcmp(namebuf, "to") == 0)
                kind = K_TO;
            else if (strcmp(namebuf, "mode") == 0)
                kind = K_MODE;
            else if (strcmp(namebuf, "server") == 0)
                kind = K_SERVER;
            else {
                return failf("unsupported option '--%s' (see --help)", namebuf);
            }

            const char *val = inline_val;
            if (!has_inline) {
                val = next_arg_value(argc, argv, &i, NULL);
                if (!val) {
                    return failf("option '--%s' requires an argument", namebuf);
                }
            }
            switch (kind) {
            case K_FILE:
                set_str(&cli->opt_file, val);
                break;
            case K_ACCOUNT:
                set_str(&cli->opt_account, val);
                break;
            case K_BODY:
                set_str(&cli->body, val);
                cli->has_body = true;
                break;
            case K_BODY_FILE:
                set_str(&cli->body_file, val);
                cli->has_body_file = true;
                break;
            case K_SUBJECT:
                set_str(&cli->subject, val);
                break;
            case K_ATTACH:
                if (!*val || !strcmp(val, "-"))
                    return failf("--attach requires a regular file path");
                if (cli->attachment_count == MAX_ATTACHMENTS)
                    return failf("at most %d attachments allowed", MAX_ATTACHMENTS);
                cli->attachments[cli->attachment_count++] = val;
                break;
            case K_TO:
                cli->to_args = xrealloc(cli->to_args, (cli->to_count + 1) * sizeof(*cli->to_args));
                cli->to_args[cli->to_count++] = xstrdup(val);
                break;
            case K_MODE:
                if (strcmp(val, "sendmail") == 0)
                    cli->mode_arg = MODE_SENDMAIL;
                else if (strcmp(val, "compose") == 0)
                    cli->mode_arg = MODE_COMPOSE;
                else {
                    return failf("invalid --mode '%s' (expected sendmail or compose)", val);
                }
                break;
            case K_SERVER:
                if (add_server_override(cli, val) < 0)
                    return -1;
                break;
            default:
                if (cli_add_override(cli, key, val, true) < 0)
                    return -1;
                break;
            }
            continue;
        }

        /* Short options, including sendmail compatibility flags */
        const char *p = arg + 1;
        while (*p) {
            char ch = *p++;
            if (ch == 't') {
                cli->read_recipients = true;
                continue;
            }
            if (ch == 'i' || ch == 'm' || ch == 'n' || ch == 'G')
                continue;
            if (ch == 'P') {
                cli->pretend = true;
                continue;
            }
            if (ch == 'v' || ch == 'd') {
                cli->verbose = true;
                continue;
            }

            if (ch == 'b') {
                if (*p == 'm') {
                    p++; /* -bm: deliver mail, accepted and ignored */
                    continue;
                }

                return failf("sendmail mode option -b%s is not supported", p);
            }
            if (ch == 'h') {
                if (*p) {
                    for (const char *q = p; *q; q++) {
                        if (!isdigit((unsigned char)*q)) {
                            return failf("invalid argument for -h: '%s'", p);
                        }
                    }
                    p += strlen(p);
                }
                continue; /* -h or -hN ignored */
            }
            if (ch == 'o') {
                if (*p == '\0') {
                    next_arg_value(argc, argv, &i, NULL);
                } else if (strcmp(p, "x") == 0) {
                    /* msmtp documents '-ox value' as accepted-and-ignored */
                    if (i + 1 < argc && argv[i + 1][0] != '-')
                        i++;
                }
                break;
            }
            if (ch == 'O') {
                next_arg_value(argc, argv, &i, p);
                break;
            }
            if (ch == 'A' || ch == 'B' || ch == 'L') {
                const char *v = next_arg_value(argc, argv, &i, p);
                if (!v) {
                    return failf("option -%c requires an argument", ch);
                }
                break;
            }
            if (ch == 'f' || ch == 'C' || ch == 'a' || ch == 'F') {
                const char *v = next_arg_value(argc, argv, &i, p);
                if (!v) {
                    return failf("option -%c requires an argument", ch);
                }
                if (ch == 'f') {
                    if (cli_add_override(cli, "from", v, true) < 0)
                        return -1;
                } else if (ch == 'C')
                    set_str(&cli->opt_file, v);
                else if (ch == 'a')
                    set_str(&cli->opt_account, v);
                else
                    set_str(&cli->full_name, v);
                break;
            }

            return failf("unsupported option '-%c' (see --help)", ch);
        }
    }
    if (cli->password_mask & (cli->password_mask - 1)) {
        return failf(
            "use only one of --password, --password-file, --passwordeval, and --password-stdin");
    }
    return 0;
}

int select_mode(const char *path, const cli_opts *cli, int *mode)
{
    const char *slash = strrchr(path, '/');
    bool forced = !strcmp(slash ? slash + 1 : path, "sendmail");
    bool body = cli->has_body || cli->has_body_file || cli->attachment_count;
    bool direct = body || cli->subject || cli->to_count;
    if (forced && (cli->mode_arg == MODE_COMPOSE || cli->check))
        return failf("invoked via sendmail: mode is fixed to sendmail");
    if ((cli->mask & M_HOST) && cli->opt_account)
        return failf("--host and --account cannot be used together");
    if (cli->check && (direct || cli->pretend || cli->pos_count || cli->read_recipients ||
                       cli->read_envelope_from || cli->mode_arg))
        return failf("--check cannot be combined with message options or --pretend");
    *mode = forced          ? MODE_SENDMAIL
            : cli->mode_arg ? cli->mode_arg
            : body          ? MODE_COMPOSE
                            : MODE_SENDMAIL;
    if (*mode == MODE_SENDMAIL && direct)
        return failf("--subject/--body/--body-file/--attach/--to require compose mode");
    if (*mode == MODE_COMPOSE && (cli->read_recipients || cli->read_envelope_from))
        return failf("-t and --read-envelope-from require sendmail mode");
    if (cli->has_body && cli->has_body_file)
        return failf("--body and --body-file cannot be used together");
    if (!cli->check && (cli->mask & M_PASSSTDIN) &&
        (*mode == MODE_SENDMAIL || (cli->body_file && !strcmp(cli->body_file, "-"))))
        return failf("--password-stdin conflicts with message input");
    return 0;
}

void cli_free(cli_opts *cli)
{
    for (size_t i = 0; i < cli->pos_count; i++)
        free(cli->pos_args[i]);
    free(cli->pos_args);
    settings_free(&cli->s);
    free(cli->opt_file);
    free(cli->opt_account);
    free(cli->full_name);
    free(cli->body);
    free(cli->body_file);
    free(cli->subject);
    for (size_t i = 0; i < cli->to_count; i++)
        free(cli->to_args[i]);
    free(cli->to_args);
}
