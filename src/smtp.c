#include "mbsmtp.h"

static int read_smtp_line(connection *c, char *line, size_t cap)
{
    size_t len = 0;
    for (;;) {
        for (size_t i = c->rstart; i < c->rend; i++) {
            unsigned char ch = c->rbuf[i];
            if (ch == '\n') {
                c->rstart = i + 1;
                if (len > 0 && line[len - 1] == '\r')
                    len--;
                line[len] = '\0';
                return 0;
            }
            if (len + 1 >= cap)
                return failf("server response line too long");
            line[len++] = (char)ch;
        }
        c->rstart = c->rend = 0;
        ssize_t n = transport_read(c);
        if (n < 0)
            return -1;
        if (n == 0)
            return failf("server closed connection unexpectedly");
    }
}

typedef struct {
    int code;
    strbuf text;
} smtp_reply;

static void smtp_reply_free(smtp_reply *rep)
{
    sb_free(&rep->text);
    rep->code = 0;
}

static int smtp_read_reply(connection *c, smtp_reply *rep, bool verbose)
{
    c->deadline_ms = now_ms() + c->io_timeout_ms;
    char line[SMTP_MAX_LINE];
    rep->code = 0;
    for (int lines = 0; lines < 200; lines++) {
        if (read_smtp_line(c, line, sizeof(line)) < 0)
            return -1;
        if (verbose)
            fprintf(stderr, "< %s\n", line);
        if (strlen(line) < 3 || !isdigit((unsigned char)line[0]) ||
            !isdigit((unsigned char)line[1]) || !isdigit((unsigned char)line[2]))
            return failf("malformed SMTP response: %s", line);
        int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
        char sep = strlen(line) > 3 ? line[3] : ' ';
        if (sep != '-' && sep != ' ')
            return failf("malformed SMTP response separator: %s", line);
        if (lines == 0) {
            rep->code = code;

        } else if (code != rep->code) {
            return failf("inconsistent multiline SMTP response: %s", line);
        }
        if (rep->text.len > SMTP_MAX_REPLY - SMTP_MAX_LINE)
            return failf("SMTP response too large");
        if (rep->text.len > 0)
            sb_append(&rep->text, "\n");
        sb_append(&rep->text, line);
        if (sep != '-')
            return 0;
    }
    return failf("too many SMTP response lines");
}

static int smtp_cmd(connection *c, smtp_reply *rep, bool verbose, bool sensitive, const char *fmt,
                    ...)
{
    char stackbuf[4096];
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(stackbuf, sizeof(stackbuf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return -1;
    }
    const char *body = stackbuf;
    char *heapbuf = NULL;
    if ((size_t)n >= sizeof(stackbuf)) {
        heapbuf = xmalloc((size_t)n + 1);
        vsnprintf(heapbuf, (size_t)n + 1, fmt, ap2);
        body = heapbuf;
    }
    va_end(ap2);

    strbuf cmd = {0};
    sb_append_n(&cmd, body, (size_t)n);
    free(heapbuf);
    sb_append(&cmd, "\r\n");

    int rc = 0;
    if (verbose) {
        if (sensitive)
            fprintf(stderr, "> (credentials redacted)\n");
        else
            fprintf(stderr, "> %.*s\n", (int)cmd.len - 2, cmd.data);
    }
    if (transport_write(c, (const unsigned char *)cmd.data, cmd.len) < 0)
        rc = -1;
    else if (smtp_read_reply(c, rep, verbose) < 0)
        rc = -1;

    sb_free(&cmd);
    return rc;
}

static bool expect_code(connection *c, const smtp_reply *rep, int c1, int c2)
{
    if (rep->code == c1 || (c2 && rep->code == c2))
        return true;
    c->status = (rep->code >= 400 && rep->code < 500) ? EX_TEMPFAIL : EX_UNAVAILABLE;
    fprintf(stderr, "mbsmtp: SMTP error %d: %s\n", rep->code, rep->text.data ? rep->text.data : "");
    if (rep->code == 535 || rep->code == 534)
        c->status = EX_NOPERM;
    return false;
}

typedef struct {
    bool auth_plain;
    bool auth_login;
    bool eight_bitmime;
} capabilities;

static void parse_capabilities(const smtp_reply *rep, capabilities *caps)
{
    const char *p = rep->text.data ? rep->text.data : "";
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        const char *body = llen >= 4 ? p + 4 : p + llen;
        size_t blen = llen >= 4 ? llen - 4 : 0;
        if (blen >= 4 && strncasecmp(body, "AUTH", 4) == 0 &&
            (blen == 4 || isspace((unsigned char)body[4]))) {
            const char *tok = body + 4;
            while (tok < body + blen) {
                while (tok < body + blen && isspace((unsigned char)*tok))
                    tok++;
                const char *tend = tok;
                while (tend < body + blen && !isspace((unsigned char)*tend))
                    tend++;
                size_t tlen = (size_t)(tend - tok);
                if (tlen == 5 && strncasecmp(tok, "PLAIN", 5) == 0)
                    caps->auth_plain = true;
                if (tlen == 5 && strncasecmp(tok, "LOGIN", 5) == 0)
                    caps->auth_login = true;
                tok = tend;
            }
        } else if (blen == 8 && strncasecmp(body, "8BITMIME", 8) == 0) {
            caps->eight_bitmime = true;
        }
        if (!nl)
            break;
        p = nl + 1;
    }
}

static int ehlo(connection *c, const char *domain, capabilities *caps, bool verbose)
{
    smtp_reply rep = {0};
    if (smtp_cmd(c, &rep, verbose, false, "EHLO %s", domain) < 0) {
        smtp_reply_free(&rep);
        return -1;
    }
    if (!expect_code(c, &rep, 250, 0)) {
        smtp_reply_free(&rep);
        return -1;
    }
    memset(caps, 0, sizeof(*caps));
    parse_capabilities(&rep, caps);
    smtp_reply_free(&rep);
    return 0;
}

static int auth_login(connection *c, const char *user, const char *pass, bool verbose)
{
    char *ub64 = b64_encode((const unsigned char *)user, strlen(user));
    char *pb64 = b64_encode((const unsigned char *)pass, strlen(pass));
    if (!ub64 || !pb64) {
        free(ub64);
        free(pb64);
        failf("base64 encoding failed");
        return -1;
    }
    int rc = -1;
    smtp_reply rep = {0};
    if (smtp_cmd(c, &rep, verbose, false, "AUTH LOGIN") < 0)
        goto done;
    if (!expect_code(c, &rep, 334, 0))
        goto done;
    smtp_reply_free(&rep);
    if (smtp_cmd(c, &rep, verbose, true, "%s", ub64) < 0)
        goto done;
    if (!expect_code(c, &rep, 334, 0))
        goto done;
    smtp_reply_free(&rep);
    if (smtp_cmd(c, &rep, verbose, true, "%s", pb64) < 0)
        goto done;
    if (!expect_code(c, &rep, 235, 0))
        goto done;
    rc = 0;
done:
    smtp_reply_free(&rep);
    free(ub64);
    free(pb64);
    return rc;
}

static int auth_plain(connection *c, const char *user, const char *pass, bool allow_login_fallback,
                      bool verbose)
{
    size_t ulen = strlen(user), plen = strlen(pass);
    size_t raw_len = ulen + plen + 2;
    unsigned char *raw = xmalloc(raw_len);
    raw[0] = '\0';
    memcpy(raw + 1, user, ulen + 1);
    memcpy(raw + ulen + 2, pass, plen);
    char *b64 = b64_encode(raw, raw_len);
    free(raw);
    if (!b64) {
        failf("base64 encoding failed");
        return -1;
    }

    int rc = -1;
    smtp_reply rep = {0};
    if (smtp_cmd(c, &rep, verbose, true, "AUTH PLAIN %s", b64) < 0)
        goto done;
    if (rep.code == 334) {
        smtp_reply_free(&rep);
        if (smtp_cmd(c, &rep, verbose, true, "%s", b64) < 0)
            goto done;
    }
    if (rep.code == 235) {
        rc = 0;
        goto done;
    }
    if (allow_login_fallback && rep.code == 504) {
        smtp_reply_free(&rep);
        rc = auth_login(c, user, pass, verbose);
        goto done;
    }
    expect_code(c, &rep, 235, 0);
done:
    smtp_reply_free(&rep);
    free(b64);
    return rc;
}

static int authenticate(connection *c, int auth_method, const char *user, const char *pass,
                        const capabilities *caps, bool verbose)
{
    if (auth_method == AUTH_PLAIN)
        return auth_plain(c, user, pass, false, verbose);
    if (auth_method == AUTH_LOGIN)
        return auth_login(c, user, pass, verbose);
    /* AUTH_AUTO: choose based on EHLO capabilities */
    if (caps->auth_login && !caps->auth_plain)
        return auth_login(c, user, pass, verbose);
    if (!caps->auth_plain) {
        c->status = EX_UNAVAILABLE;
        return failf("server advertises no supported AUTH mechanism");
    }
    return auth_plain(c, user, pass, caps->auth_login, verbose);
}

/* Stream the normalized body in bounded chunks, including very long lines. */
static int write_data(connection *c, const message_t *m)
{
    unsigned char buf[8192];
    size_t n = strlen(m->headers);
    /* Coalesce headers and small bodies into a single write. Reserve space
     * for CRLF and the DATA terminator even if the body is empty. */
    if (n > sizeof(buf) - 6) {
        if (transport_write(c, (const unsigned char *)m->headers, n) < 0)
            return -1;
        n = 0;
    } else {
        memcpy(buf, m->headers, n);
    }
    bool start = true;
    size_t remaining = m->mixed ? mime_body_limit(m->mixed) : SIZE_MAX;
    for (;;) {
        const char *p = input_chunk(m->input);
        for (; *p; p++) {
            if (n > sizeof(buf) - 6) {
                if (transport_write(c, buf, n) < 0)
                    return -1;
                n = 0;
            }
            /* The multipart budget counts CRLF, excluding SMTP transparency. */
            size_t width = *p == '\n' ? 2 : 1;
            if (width > remaining) {
                c->status = EX_DATAERR;
                return failf("encoded multipart message exceeds max_size");
            }
            remaining -= width;
            if (start && *p == '.')
                buf[n++] = '.';
            if (*p == '\n')
                buf[n++] = '\r';
            buf[n++] = (unsigned char)*p;
            start = *p == '\n';
        }
        int rc = input_next(m->input);
        if (rc) {
            /* No final dot or QUIT after a local failure during DATA. */
            c->status = rc;
            return -1;
        }
        if (!*input_chunk(m->input))
            break;
    }
    if (m->mixed)
        return mime_send(c, m->mixed, buf, sizeof(buf), n);
    if (!start) {
        buf[n++] = '\r';
        buf[n++] = '\n';
    }
    memcpy(buf + n, ".\r\n", 3);
    return transport_write(c, buf, n + 3);
}

static int send_email(connection *c, const message_t *m, const capabilities *caps, bool verbose)
{
    const char *from = m->sender;
    smtp_reply rep = {0};
    int rc = -1;
    bool wrote = caps->eight_bitmime
                     ? smtp_cmd(c, &rep, verbose, false, "MAIL FROM:<%s> BODY=8BITMIME", from) == 0
                     : smtp_cmd(c, &rep, verbose, false, "MAIL FROM:<%s>", from) == 0;
    if (!wrote || !expect_code(c, &rep, 250, 0))
        goto done;
    for (size_t i = 0; i < m->recipients.count; i++) {
        smtp_reply_free(&rep);
        if (smtp_cmd(c, &rep, verbose, false, "RCPT TO:<%s>", m->recipients.items[i]) < 0 ||
            !expect_code(c, &rep, 250, 251))
            goto done;
    }
    smtp_reply_free(&rep);
    if (smtp_cmd(c, &rep, verbose, false, "DATA") < 0 || !expect_code(c, &rep, 354, 0))
        goto done;

    if (write_data(c, m) < 0)
        goto done;

    smtp_reply_free(&rep);
    if (smtp_read_reply(c, &rep, verbose) < 0 || !expect_code(c, &rep, 250, 0))
        goto done;
    rc = 0;
done:
    smtp_reply_free(&rep);
    return rc;
}

/* mbsmtp handles a single transaction per process. The watchdog also covers
 * blocking resolver calls and reads from a stalled body producer. Only
 * async-signal-safe operations may be used here. */
static volatile sig_atomic_t accepted;

static void session_expired(int signo)
{
    (void)signo;
    if (accepted)
        _exit(EX_OK);
    static const char message[] = "mbsmtp: SMTP session timed out\n";
    ssize_t ignored = write(STDERR_FILENO, message, sizeof(message) - 1);
    (void)ignored;
    _exit(EX_TEMPFAIL);
}

static int arm_watchdog(unsigned seconds)
{
    struct sigaction sa = {.sa_handler = session_expired};
    sigemptyset(&sa.sa_mask);
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGALRM);
    if (sigaction(SIGALRM, &sa, NULL) < 0 || sigprocmask(SIG_UNBLOCK, &signals, NULL) < 0)
        return failf("cannot enable session timeout: %s", strerror(errno));
    alarm(seconds);
    return 0;
}

static int start_tls(connection *c, tls_session *ts, const settings_t *s)
{
    check_stage(c, s->tls_starttls ? "STARTTLS" : "Implicit TLS");
    if (enable_tls(c, ts, s) < 0)
        return -1;
    check_stage(c, NULL);
    if (c->check)
        puts(s->tls_certcheck ? "[OK] Certificate and hostname"
                              : "[SKIP] Certificate verification disabled");
    return 0;
}

static int negotiate(connection *c, tls_session *ts, const settings_t *s, const cli_opts *cli,
                     capabilities *caps, const char *pass)
{
    smtp_reply rep = {0};
    bool verbose = cli->verbose;
    if (s->tls_on && !s->tls_starttls && start_tls(c, ts, s) < 0)
        return -1;
    check_stage(c, "SMTP greeting");
    bool ok = smtp_read_reply(c, &rep, verbose) == 0 && expect_code(c, &rep, 220, 0);
    smtp_reply_free(&rep);
    if (!ok)
        return -1;
    check_stage(c, "EHLO");
    if (ehlo(c, s->domain, caps, verbose) < 0)
        return -1;
    if (s->tls_on && s->tls_starttls) {
        check_stage(c, "STARTTLS request");
        ok = smtp_cmd(c, &rep, verbose, false, "STARTTLS") == 0 && expect_code(c, &rep, 220, 0);
        smtp_reply_free(&rep);
        if (!ok)
            return -1;
        if (c->rstart != c->rend)
            return failf("unexpected plaintext data after STARTTLS response");
        if (start_tls(c, ts, s) < 0)
            return -1;
        check_stage(c, "EHLO after TLS");
        if (ehlo(c, s->domain, caps, verbose) < 0)
            return -1;
    }
    if (s->auth) {
        check_stage(c, "Authentication");
        if (authenticate(c, s->auth, s->user, pass, caps, verbose) < 0)
            return -1;
    }
    check_stage(c, NULL);
    if (c->check && !s->auth)
        puts("[SKIP] Authentication disabled");
    return 0;
}

int smtp_run(const settings_t *s, const cli_opts *cli, const message_t *m, const char *pass)
{
    connection conn = {
        .status = EX_TEMPFAIL, .io_timeout_ms = (int)(s->timeout_sec * 1000), .check = cli->check};
    tls_session ts = {0};
    capabilities caps = {0};
    if (cli->check) {
        printf("server %s:%s (%s)\n", s->host, s->port, security_name(s));
        fflush(stdout);
    }
    int64_t started = now_ms();
    if (s->session_timeout && arm_watchdog((unsigned)s->session_timeout) < 0)
        return EX_OSERR;
    conn.fd = tcp_connect(s->host, s->port, &conn);
    int rc = conn.fd < 0 ? -1 : negotiate(&conn, &ts, s, cli, &caps, pass);
    if (!rc && !cli->check)
        rc = send_email(&conn, m, &caps, cli->verbose);
    if (!rc) {
        /* QUIT cannot undo a successful DATA reply, even on timeout. */
        accepted = 1;
        if (cli->check) {
            printf("Connection check successful. No mail sent. Total: %lld ms\n",
                   (long long)(now_ms() - started));
            fflush(stdout);
        }
        smtp_reply rep = {0};
        (void)smtp_cmd(&conn, &rep, cli->verbose, false, "QUIT");
        smtp_reply_free(&rep);
    } else if (conn.check && conn.stage) {
        printf("[FAIL] %s (%lld ms), total %lld ms\n", conn.stage,
               (long long)(now_ms() - conn.stage_start), (long long)(now_ms() - started));
    }
    if (conn.use_tls) {
        if (!rc)
            mbedtls_ssl_close_notify(&ts.ssl);
        tls_free(&ts);
    }
    if (conn.fd >= 0)
        close(conn.fd);
    if (s->session_timeout)
        alarm(0);
    return rc ? conn.status : EX_OK;
}
