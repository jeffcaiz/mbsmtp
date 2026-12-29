#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sysexits.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/base64.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/psa_util.h>
#include <mbedtls/build_info.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#define PROGRAM_VERSION "0.3.0"
#define DEFAULT_CA_FILE "/etc/ssl/certs/ca-certificates.crt"
#define SYSTEM_CONFIG_FILE "/etc/mbsmtprc"
#define SMTP_MAX_LINE 8192
#define SMTP_MAX_REPLY (64 * 1024)
#define MAX_PASSWORD_LEN 65536
#define MAX_MESSAGE_SIZE (32 * 1024 * 1024)
#define MAX_TIMEOUT_SEC 86400

static int g_exit_code = EX_TEMPFAIL;
static int g_last_smtp_code = 0;

static void *xmalloc(size_t size)
{
    void *p = malloc(size ? size : 1);
    if (!p) {
        fprintf(stderr, "mbsmtp: out of memory\n");
        exit(EX_OSERR);
    }
    return p;
}

static void *xrealloc(void *ptr, size_t size)
{
    void *p = realloc(ptr, size ? size : 1);
    if (!p) {
        fprintf(stderr, "mbsmtp: out of memory\n");
        exit(EX_OSERR);
    }
    return p;
}

static char *xstrdup(const char *s)
{
    char *p = strdup(s ? s : "");
    if (!p) {
        fprintf(stderr, "mbsmtp: out of memory\n");
        exit(EX_OSERR);
    }
    return p;
}

static void set_str(char **dst, const char *val)
{
    char *p = val ? xstrdup(val) : NULL;
    free(*dst);
    *dst = p;
}

static int failf(const char *fmt, ...)
{
    va_list ap;
    fprintf(stderr, "mbsmtp: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    return -1;
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} strbuf;

static void sb_reserve(strbuf *sb, size_t extra)
{
    if (sb->len + extra + 1 > sb->cap) {
        size_t ncap = sb->cap ? sb->cap : 256;
        while (ncap < sb->len + extra + 1)
            ncap *= 2;
        sb->data = xrealloc(sb->data, ncap);
        sb->cap = ncap;
    }
}

static void sb_append_n(strbuf *sb, const char *s, size_t n)
{
    sb_reserve(sb, n);
    if (n > 0)
        memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append(strbuf *sb, const char *s)
{
    sb_append_n(sb, s, strlen(s));
}

static void sb_appendf(strbuf *sb, const char *fmt, ...)
{
    char stackbuf[1024];
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(stackbuf, sizeof(stackbuf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return;
    }
    if ((size_t)n < sizeof(stackbuf)) {
        sb_append_n(sb, stackbuf, (size_t)n);
    } else {
        char *heapbuf = xmalloc((size_t)n + 1);
        vsnprintf(heapbuf, (size_t)n + 1, fmt, ap2);
        sb_append_n(sb, heapbuf, (size_t)n);
        free(heapbuf);
    }
    va_end(ap2);
}

static void sb_free(strbuf *sb)
{
    free(sb->data);
    memset(sb, 0, sizeof(*sb));
}

static char *trim_inplace(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return s;
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

typedef struct {
    int fd;
    bool use_tls;
    int io_timeout_ms;
    int64_t deadline_ms;
    mbedtls_ssl_context *ssl;
    unsigned char rbuf[8192];
    size_t rstart;
    size_t rend;
} connection;

static int wait_fd(int fd, short events, int64_t deadline_ms)
{
    for (;;) {
        int64_t rem = deadline_ms - now_ms();
        if (rem <= 0)
            return 0;
        int timeout = rem > INT_MAX ? INT_MAX : (int)rem;
        struct pollfd pfd = { .fd = fd, .events = events, .revents = 0 };
        int r = poll(&pfd, 1, timeout);
        if (r > 0) {
            if (pfd.revents & POLLNVAL)
                return -1;
            if (pfd.revents & (events | POLLHUP | POLLERR))
                return 1;
            return -1;
        }
        if (r == 0)
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

static int tls_bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    connection *c = ctx;
    size_t off = 0;
    while (off < len) {
        int w = wait_fd(c->fd, POLLOUT, c->deadline_ms);
        if (w == 0)
            return MBEDTLS_ERR_SSL_TIMEOUT;
        if (w < 0)
            return MBEDTLS_ERR_NET_SEND_FAILED;
        ssize_t n = send(c->fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return (int)off;
}

static int tls_bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    connection *c = ctx;
    for (;;) {
        int w = wait_fd(c->fd, POLLIN, c->deadline_ms);
        if (w == 0)
            return MBEDTLS_ERR_SSL_TIMEOUT;
        if (w < 0)
            return MBEDTLS_ERR_NET_RECV_FAILED;
        ssize_t n = recv(c->fd, buf, len, 0);
        if (n > 0)
            return (int)n;
        if (n == 0)
            return 0;
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            continue;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
}

static void print_mbed_error(const char *what, int ret)
{
    char errbuf[256];
    mbedtls_strerror(ret, errbuf, sizeof(errbuf));
    fprintf(stderr, "mbsmtp: %s failed: %s (-0x%04x)\n", what, errbuf,
            (unsigned int)(ret < 0 ? -ret : ret));
}

static int transport_write(connection *c, const unsigned char *data, size_t len)
{
    c->deadline_ms = now_ms() + c->io_timeout_ms;
    size_t off = 0;
    while (off < len) {
        int n;
        if (c->use_tls) {
            n = mbedtls_ssl_write(c->ssl, data + off, len - off);
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
            if (n < 0) {
                print_mbed_error("TLS write", n);
                return -1;
            }
        } else {
            int w = wait_fd(c->fd, POLLOUT, c->deadline_ms);
            if (w <= 0)
                return failf("timed out or failed waiting to write");
            ssize_t r = send(c->fd, data + off, len - off, MSG_NOSIGNAL);
            if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                continue;
            if (r <= 0)
                return failf("socket write failed: %s", strerror(errno));
            n = (int)r;
        }
        off += (size_t)n;
    }
    return 0;
}

static ssize_t transport_read(connection *c)
{
    c->rstart = c->rend = 0;
    c->deadline_ms = now_ms() + c->io_timeout_ms;
    for (;;) {
        int n;
        if (c->use_tls) {
            n = mbedtls_ssl_read(c->ssl, c->rbuf, sizeof(c->rbuf));
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
#ifdef MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
            if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
                continue;
#endif
            if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
                return 0;
            if (n < 0) {
                print_mbed_error("TLS read", n);
                return -1;
            }
            c->rend = (size_t)n;
            return n;
        }
        int w = wait_fd(c->fd, POLLIN, c->deadline_ms);
        if (w == 0)
            return failf("timed out waiting for server response");
        if (w < 0)
            return -1;
        ssize_t r = recv(c->fd, c->rbuf, sizeof(c->rbuf), 0);
        if (r > 0) {
            c->rend = (size_t)r;
            return r;
        }
        if (r == 0)
            return 0;
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            continue;
        return failf("socket read failed: %s", strerror(errno));
    }
}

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
            g_last_smtp_code = code;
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

static int smtp_cmd(connection *c, smtp_reply *rep, bool verbose, bool sensitive,
                    const char *fmt, ...)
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

static bool expect_code(const smtp_reply *rep, int c1, int c2)
{
    if (rep->code == c1 || (c2 && rep->code == c2))
        return true;
    g_exit_code = (rep->code >= 400 && rep->code < 500) ? EX_TEMPFAIL : EX_UNAVAILABLE;
    fprintf(stderr, "mbsmtp: SMTP error %d: %s\n", rep->code,
            rep->text.data ? rep->text.data : "");
    return false;
}

static int parse_port(const char *s, char *out, size_t cap)
{
    if (!s || !*s)
        return -1;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p))
            return -1;
    }
    long v = strtol(s, NULL, 10);
    if (v < 1 || v > 65535)
        return -1;
    if (strlen(s) >= cap)
        return -1;
    strcpy(out, s);
    return 0;
}

static int tcp_connect(const char *host, const char *port, int timeout_ms)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0) {
        g_exit_code = EX_TEMPFAIL;
        return failf("cannot resolve '%s': %s", host, gai_strerror(gai));
    }

    int64_t deadline = now_ms() + timeout_ms;
    int fd = -1;
    int saved_errno = ECONNREFUSED;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            saved_errno = errno;
            continue;
        }
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        if (errno != EINPROGRESS && errno != EWOULDBLOCK) {
            saved_errno = errno;
            close(fd);
            fd = -1;
            continue;
        }
        int w = wait_fd(fd, POLLOUT, deadline);
        int err = 0;
        socklen_t elen = sizeof(err);
        if (w == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0)
            break;
        if (w == 1 && err != 0)
            saved_errno = err;
        else if (w == 0)
            saved_errno = ETIMEDOUT;
        else
            saved_errno = errno;
        close(fd);
        fd = -1;
        if (now_ms() >= deadline)
            break;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        g_exit_code = EX_TEMPFAIL;
        return failf("cannot connect to %s:%s: %s", host, port, strerror(saved_errno));
    }
    return fd;
}

typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
} tls_session;

static int tls_init(tls_session *ts, connection *c, const char *ca_file, bool certcheck)
{
    mbedtls_ssl_init(&ts->ssl);
    mbedtls_ssl_config_init(&ts->conf);
    mbedtls_x509_crt_init(&ts->cacert);

    int ret = mbedtls_x509_crt_parse_file(&ts->cacert, ca_file);
    if (ret < 0) {
        print_mbed_error("loading CA certificates", ret);
        failf("cannot load CA bundle '%s'", ca_file);
        g_exit_code = EX_CONFIG;
        return -1;
    }
    ret = mbedtls_ssl_config_defaults(&ts->conf, MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        print_mbed_error("TLS config", ret);
        g_exit_code = EX_UNAVAILABLE;
        return -1;
    }
    mbedtls_ssl_conf_ca_chain(&ts->conf, &ts->cacert, NULL);
    mbedtls_ssl_conf_authmode(&ts->conf, certcheck ? MBEDTLS_SSL_VERIFY_REQUIRED
                                                  : MBEDTLS_SSL_VERIFY_NONE);
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ssl_conf_rng(&ts->conf, mbedtls_psa_get_random, NULL);
#endif
    ret = mbedtls_ssl_setup(&ts->ssl, &ts->conf);
    if (ret != 0) {
        print_mbed_error("TLS setup", ret);
        g_exit_code = EX_UNAVAILABLE;
        return -1;
    }
    mbedtls_ssl_set_bio(&ts->ssl, c, tls_bio_send, tls_bio_recv, NULL);
    return 0;
}

static void tls_free(tls_session *ts)
{
    mbedtls_x509_crt_free(&ts->cacert);
    mbedtls_ssl_config_free(&ts->conf);
    mbedtls_ssl_free(&ts->ssl);
}

static int tls_handshake(connection *c, tls_session *ts, const char *host,
                         bool reset, bool certcheck)
{
    int ret;
    if (reset) {
        ret = mbedtls_ssl_session_reset(&ts->ssl);
        if (ret != 0) {
            print_mbed_error("TLS session reset", ret);
            g_exit_code = EX_UNAVAILABLE;
            return -1;
        }
    }
    ret = mbedtls_ssl_set_hostname(&ts->ssl, host);
    if (ret != 0) {
        print_mbed_error("setting TLS hostname", ret);
        g_exit_code = EX_UNAVAILABLE;
        return -1;
    }
    c->deadline_ms = now_ms() + c->io_timeout_ms;
    while ((ret = mbedtls_ssl_handshake(&ts->ssl)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_ms() >= c->deadline_ms) {
                failf("TLS handshake timed out");
                g_exit_code = EX_TEMPFAIL;
                return -1;
            }
            continue;
        }
        print_mbed_error("TLS handshake", ret);
        g_exit_code = (ret == MBEDTLS_ERR_SSL_TIMEOUT) ? EX_TEMPFAIL : EX_UNAVAILABLE;
        uint32_t vflags = mbedtls_ssl_get_verify_result(&ts->ssl);
        if (vflags != 0) {
            char vbuf[512];
            if (mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), "  verify: ", vflags) >= 0)
                fprintf(stderr, "mbsmtp: certificate verify flags 0x%x: %s", vflags, vbuf);
        }
        return -1;
    }
    if (certcheck) {
        uint32_t flags = mbedtls_ssl_get_verify_result(&ts->ssl);
        if (flags != 0) {
            failf("server certificate verification failed (flags 0x%08x)", flags);
            g_exit_code = EX_UNAVAILABLE;
            return -1;
        }
    }
    return 0;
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
    if (!expect_code(&rep, 250, 0)) {
        smtp_reply_free(&rep);
        return -1;
    }
    memset(caps, 0, sizeof(*caps));
    parse_capabilities(&rep, caps);
    smtp_reply_free(&rep);
    return 0;
}

enum {
    AUTH_OFF = 0,
    AUTH_AUTO = 1,
    AUTH_PLAIN = 2,
    AUTH_LOGIN = 3
};

typedef struct {
    char *host;
    char *port;
    char *domain;
    char *tls_trust_file;
    char *tls_host_override;
    long timeout_sec;
    bool tls_on;
    bool tls_starttls;
    bool tls_certcheck;
    int auth;
    bool auth_explicit;
    char *user;
    char *password;
    char *passwordeval;
    char *password_file;
    bool password_stdin;
    char *from;
} settings_t;

typedef struct {
    char *name;
    settings_t s;
    bool touched;
} account_t;

typedef struct {
    settings_t defaults;
    account_t *items;
    size_t count;
} config_t;

enum {
    M_HOST = 1ULL << 0,
    M_PORT = 1ULL << 1,
    M_DOMAIN = 1ULL << 2,
    M_TRUST = 1ULL << 3,
    M_HOST_OVERRIDE = 1ULL << 4,
    M_TIMEOUT = 1ULL << 5,
    M_TLS = 1ULL << 6,
    M_TLS_STARTTLS = 1ULL << 7,
    M_CERTCHECK = 1ULL << 8,
    M_AUTH = 1ULL << 9,
    M_USER = 1ULL << 10,
    M_PASSWORD = 1ULL << 11,
    M_PASSEVAL = 1ULL << 12,
    M_PASSFILE = 1ULL << 13,
    M_FROM = 1ULL << 14,
    M_PASSSTDIN = 1ULL << 15
};

#define PW_MASK (M_PASSWORD | M_PASSEVAL | M_PASSFILE | M_PASSSTDIN)

enum {
    MODE_AUTO = 0,
    MODE_SENDMAIL = 1,
    MODE_COMPOSE = 2
};

static void settings_init(settings_t *s)
{
    memset(s, 0, sizeof(*s));
    s->timeout_sec = 30;
    s->tls_on = false;
    s->tls_starttls = true;
    s->tls_certcheck = true;
    s->auth = AUTH_OFF;
}

static void settings_free(settings_t *s)
{
    free(s->host);
    free(s->port);
    free(s->domain);
    free(s->tls_trust_file);
    free(s->tls_host_override);
    free(s->user);
    free(s->password);
    free(s->passwordeval);
    free(s->password_file);
    free(s->from);
    memset(s, 0, sizeof(*s));
}

static void settings_copy(settings_t *dst, const settings_t *src)
{
    settings_free(dst);
    dst->timeout_sec = src->timeout_sec;
    dst->tls_on = src->tls_on;
    dst->tls_starttls = src->tls_starttls;
    dst->tls_certcheck = src->tls_certcheck;
    dst->auth = src->auth;
    dst->auth_explicit = src->auth_explicit;
    set_str(&dst->host, src->host);
    set_str(&dst->port, src->port);
    set_str(&dst->domain, src->domain);
    set_str(&dst->tls_trust_file, src->tls_trust_file);
    set_str(&dst->tls_host_override, src->tls_host_override);
    set_str(&dst->user, src->user);
    set_str(&dst->password, src->password);
    set_str(&dst->passwordeval, src->passwordeval);
    set_str(&dst->password_file, src->password_file);
    dst->password_stdin = src->password_stdin;
    set_str(&dst->from, src->from);
}

static void overlay_settings(settings_t *dst, const settings_t *src, uint64_t mask)
{
    if (mask & M_HOST) set_str(&dst->host, src->host);
    if (mask & M_PORT) set_str(&dst->port, src->port);
    if (mask & M_DOMAIN) set_str(&dst->domain, src->domain);
    if (mask & M_TRUST) set_str(&dst->tls_trust_file, src->tls_trust_file);
    if (mask & M_HOST_OVERRIDE) set_str(&dst->tls_host_override, src->tls_host_override);
    if (mask & M_TIMEOUT) dst->timeout_sec = src->timeout_sec;
    if (mask & M_TLS) dst->tls_on = src->tls_on;
    if (mask & M_TLS_STARTTLS) dst->tls_starttls = src->tls_starttls;
    if (mask & M_CERTCHECK) dst->tls_certcheck = src->tls_certcheck;
    if (mask & M_AUTH) {
        dst->auth = src->auth;
        dst->auth_explicit = src->auth_explicit;
    }
    if (mask & M_USER) set_str(&dst->user, src->user);
    if (mask & PW_MASK) {
        set_str(&dst->password, NULL);
        set_str(&dst->passwordeval, NULL);
        set_str(&dst->password_file, NULL);
        dst->password_stdin = false;
        if (mask & M_PASSWORD) set_str(&dst->password, src->password);
        if (mask & M_PASSEVAL) set_str(&dst->passwordeval, src->passwordeval);
        if (mask & M_PASSFILE) set_str(&dst->password_file, src->password_file);
        if (mask & M_PASSSTDIN) dst->password_stdin = src->password_stdin;
    }
    if (mask & M_FROM) set_str(&dst->from, src->from);
}

static void config_free(config_t *cfg)
{
    settings_free(&cfg->defaults);
    for (size_t i = 0; i < cfg->count; i++) {
        free(cfg->items[i].name);
        settings_free(&cfg->items[i].s);
    }
    free(cfg->items);
    memset(cfg, 0, sizeof(*cfg));
}

static void config_init(config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    settings_init(&cfg->defaults);
}

static int find_account(const config_t *cfg, const char *name)
{
    for (size_t i = 0; i < cfg->count; i++) {
        if (strcmp(cfg->items[i].name, name) == 0)
            return (int)i;
    }
    return -1;
}

static int get_or_add_account(config_t *cfg, const char *name, const settings_t *base)
{
    int idx = find_account(cfg, name);
    if (idx >= 0)
        return idx;
    cfg->items = xrealloc(cfg->items, (cfg->count + 1) * sizeof(cfg->items[0]));
    account_t *a = &cfg->items[cfg->count];
    memset(a, 0, sizeof(*a));
    a->name = xstrdup(name);
    settings_copy(&a->s, base);
    cfg->count++;
    return (int)(cfg->count - 1);
}

static int parse_bool_value(const char *val, bool has_arg, bool *out)
{
    if (!has_arg || !val || !*val || strcasecmp(val, "on") == 0 || strcasecmp(val, "true") == 0) {
        *out = true;
        return 0;
    }
    if (strcasecmp(val, "off") == 0 || strcasecmp(val, "false") == 0) {
        *out = false;
        return 0;
    }
    return -1;
}

static int parse_positive_long(const char *val, long minv, long maxv, long *out)
{
    if (!val || !*val)
        return -1;
    for (const char *p = val; *p; p++) {
        if (!isdigit((unsigned char)*p))
            return -1;
    }
    char *end = NULL;
    long v = strtol(val, &end, 10);
    if (!end || *end != '\0' || v < minv || v > maxv)
        return -1;
    *out = v;
    return 0;
}

static int apply_setting(settings_t *s, const char *key, const char *val,
                         bool has_arg, uint64_t *field_bit)
{
    uint64_t bit = 0;
    int rc = 0;
    char portbuf[16];
    long lval = 0;

    if (strcmp(key, "host") == 0) {
        if (!has_arg || !*val) return -1;
        set_str(&s->host, val);
        bit = M_HOST;
    } else if (strcmp(key, "port") == 0) {
        if (parse_port(val, portbuf, sizeof(portbuf)) < 0) return -1;
        set_str(&s->port, portbuf);
        bit = M_PORT;
    } else if (strcmp(key, "domain") == 0) {
        if (!has_arg || !*val) return -1;
        for (const char *p = val; *p; p++) {
            if (isspace((unsigned char)*p) || (unsigned char)*p < 32) return -1;
        }
        set_str(&s->domain, val);
        bit = M_DOMAIN;
    } else if (strcmp(key, "tls_trust_file") == 0) {
        set_str(&s->tls_trust_file, (has_arg && *val) ? val : NULL);
        bit = M_TRUST;
    } else if (strcmp(key, "tls_host_override") == 0) {
        set_str(&s->tls_host_override, (has_arg && *val) ? val : NULL);
        bit = M_HOST_OVERRIDE;
    } else if (strcmp(key, "timeout") == 0) {
        if (has_arg && val && strcmp(val, "off") == 0) {
            failf("timeout 'off' is not supported (use 1-%d seconds)", MAX_TIMEOUT_SEC);
            return -1;
        }
        if (parse_positive_long(val, 1, MAX_TIMEOUT_SEC, &lval) < 0) return -1;
        s->timeout_sec = lval;
        bit = M_TIMEOUT;
    } else if (strcmp(key, "tls") == 0) {
        if (parse_bool_value(val, has_arg, &s->tls_on) < 0) return -1;
        bit = M_TLS;
    } else if (strcmp(key, "tls_starttls") == 0) {
        if (parse_bool_value(val, has_arg, &s->tls_starttls) < 0) return -1;
        bit = M_TLS_STARTTLS;
    } else if (strcmp(key, "tls_certcheck") == 0) {
        if (parse_bool_value(val, has_arg, &s->tls_certcheck) < 0) return -1;
        bit = M_CERTCHECK;
    } else if (strcmp(key, "auth") == 0) {
        if (!has_arg || !val || !*val || strcasecmp(val, "on") == 0)
            s->auth = AUTH_AUTO;
        else if (strcasecmp(val, "off") == 0)
            s->auth = AUTH_OFF;
        else if (strcasecmp(val, "plain") == 0)
            s->auth = AUTH_PLAIN;
        else if (strcasecmp(val, "login") == 0)
            s->auth = AUTH_LOGIN;
        else
            return -1;
        s->auth_explicit = true;
        bit = M_AUTH;
    } else if (strcmp(key, "user") == 0) {
        set_str(&s->user, (has_arg && *val) ? val : NULL);
        bit = M_USER;
    } else if (strcmp(key, "password") == 0) {
        set_str(&s->password, (has_arg && *val) ? val : NULL);
        set_str(&s->passwordeval, NULL);
        set_str(&s->password_file, NULL);
        s->password_stdin = false;
        bit = M_PASSWORD;
    } else if (strcmp(key, "passwordeval") == 0) {
        set_str(&s->passwordeval, (has_arg && *val) ? val : NULL);
        set_str(&s->password, NULL);
        set_str(&s->password_file, NULL);
        s->password_stdin = false;
        bit = M_PASSEVAL;
    } else if (strcmp(key, "password_file") == 0 || strcmp(key, "password-file") == 0) {
        set_str(&s->password_file, (has_arg && *val) ? val : NULL);
        set_str(&s->password, NULL);
        set_str(&s->passwordeval, NULL);
        s->password_stdin = false;
        bit = M_PASSFILE;
    } else if (strcmp(key, "password_stdin") == 0 || strcmp(key, "password-stdin") == 0) {
        bool on = true;
        if (parse_bool_value(val, has_arg, &on) < 0)
            return -1;
        s->password_stdin = on;
        if (on) {
            set_str(&s->password, NULL);
            set_str(&s->passwordeval, NULL);
            set_str(&s->password_file, NULL);
        }
        bit = M_PASSSTDIN;
    } else if (strcmp(key, "from") == 0) {
        set_str(&s->from, (has_arg && *val) ? val : NULL);
        bit = M_FROM;
    } else {
        return 1; /* unknown key */
    }

    if (field_bit)
        *field_bit = bit;
    return rc;
}

static char *strip_config_comments_and_trim(char *line)
{
    bool quote = false;
    for (size_t i = 0; line[i]; i++) {
        if (line[i] == '\\' && line[i + 1]) {
            i++;
            continue;
        }
        if (line[i] == '"')
            quote = !quote;
        else if (line[i] == '#' && !quote) {
            line[i] = '\0';
            break;
        }
    }
    return trim_inplace(line);
}

static char *unquote_arg(const char *arg)
{
    size_t len = strlen(arg);
    if (len >= 2 && arg[0] == '"' && arg[len - 1] == '"') {
        char *out = xmalloc(len);
        size_t j = 0;
        for (size_t i = 1; i < len - 1; i++) {
            if (arg[i] == '\\' && i + 1 < len - 1 &&
                (arg[i + 1] == '"' || arg[i + 1] == '\\'))
                i++;
            out[j++] = arg[i];
        }
        out[j] = '\0';
        return out;
    }
    return xstrdup(arg);
}

static int load_config_file(const char *path, config_t *cfg, bool must_exist, int *cur_idx)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (!must_exist)
            return 0;
        g_exit_code = EX_NOINPUT;
        failf("cannot open config file '%s': %s", path, strerror(errno));
        return -1;
    }

    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    int lineno = 0;
    int rc = 0;

    while ((nread = getline(&line, &cap, fp)) >= 0) {
        lineno++;
        while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r'))
            line[--nread] = '\0';
        char *s = strip_config_comments_and_trim(line);
        if (!*s)
            continue;

        char *key = s;
        char *arg = NULL;
        bool has_arg = false;
        char *eq = strchr(s, '=');
        char *ws = s + strcspn(s, " \t");
        if (eq && eq < ws && eq != s) {
            *eq = '\0';
            arg = eq + 1;
            has_arg = true;
        } else if (*ws) {
            *ws = '\0';
            arg = ws + 1;
            has_arg = true;
        }
        key = trim_inplace(key);
        char *unquoted = NULL;
        if (has_arg && arg) {
            arg = trim_inplace(arg);
            if (!*arg) {
                has_arg = false;
            } else {
                unquoted = unquote_arg(arg);
                arg = unquoted;
            }
        }

        if (strcmp(key, "defaults") == 0) {
            *cur_idx = -1;
            free(unquoted);
            continue;
        }
        if (strcmp(key, "account") == 0) {
            if (!has_arg || !arg || !*arg) {
                free(unquoted);
                g_exit_code = EX_CONFIG;
                failf("%s:%d: account requires a name", path, lineno);
                rc = -1;
                break;
            }
            char *spec = xstrdup(arg);
            char *colon = strchr(spec, ':');
            const settings_t *base = &cfg->defaults;
            if (colon) {
                *colon = '\0';
                char *parent_name = trim_inplace(colon + 1);
                char *comma = strchr(parent_name, ',');
                if (comma)
                    *comma = '\0';
                parent_name = trim_inplace(parent_name);
                int pidx = find_account(cfg, parent_name);
                if (pidx >= 0)
                    base = &cfg->items[pidx].s;
            }
            char *name = trim_inplace(spec);
            if (!*name) {
                free(spec);
                free(unquoted);
                g_exit_code = EX_CONFIG;
                failf("%s:%d: invalid account name", path, lineno);
                rc = -1;
                break;
            }
            settings_t base_copy;
            settings_init(&base_copy);
            settings_copy(&base_copy, base);
            int existing = find_account(cfg, name);
            int idx = get_or_add_account(cfg, name, &base_copy);
            if (existing >= 0 && !cfg->items[idx].touched)
                settings_copy(&cfg->items[idx].s, &base_copy);
            settings_free(&base_copy);
            cfg->items[idx].touched = true;
            *cur_idx = idx;
            free(spec);
            free(unquoted);
            continue;
        }

        settings_t *target = (*cur_idx < 0) ? &cfg->defaults : &cfg->items[*cur_idx].s;
        int r = apply_setting(target, key, arg ? arg : "", has_arg, NULL);
        free(unquoted);
        if (r != 0) {
            g_exit_code = EX_CONFIG;
            if (r == 1)
                failf("%s:%d: unsupported config command '%s'", path, lineno, key);
            else
                failf("%s:%d: invalid or unsupported value for '%s'", path, lineno, key);
            rc = -1;
            break;
        }
        if (*cur_idx >= 0)
            cfg->items[*cur_idx].touched = true;
    }

    free(line);
    fclose(fp);
    return rc;
}

static char *b64_encode(const unsigned char *src, size_t len)
{
    size_t out_cap = 4 * ((len + 2) / 3) + 1;
    unsigned char *out = xmalloc(out_cap);
    size_t olen = 0;
    int ret = mbedtls_base64_encode(out, out_cap, &olen, src, len);
    if (ret != 0) {
        free(out);
        return NULL;
    }
    out[olen] = '\0';
    return (char *)out;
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
    if (!expect_code(&rep, 334, 0))
        goto done;
    smtp_reply_free(&rep);
    if (smtp_cmd(c, &rep, verbose, true, "%s", ub64) < 0)
        goto done;
    if (!expect_code(&rep, 334, 0))
        goto done;
    smtp_reply_free(&rep);
    if (smtp_cmd(c, &rep, verbose, true, "%s", pb64) < 0)
        goto done;
    if (!expect_code(&rep, 235, 0))
        goto done;
    rc = 0;
done:
    if (rc < 0)
        g_exit_code = (g_last_smtp_code >= 400 && g_last_smtp_code < 500) ? EX_TEMPFAIL : EX_NOPERM;
    smtp_reply_free(&rep);
    free(ub64);
    free(pb64);
    return rc;
}

static int auth_plain(connection *c, const char *user, const char *pass,
                      bool allow_login_fallback, bool verbose)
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
    if (expect_code(&rep, 235, 0)) {
        rc = 0;
        goto done;
    }
    if (allow_login_fallback && rep.code == 504) {
        smtp_reply_free(&rep);
        rc = auth_login(c, user, pass, verbose);
        goto done;
    }
done:
    if (rc < 0)
        g_exit_code = (g_last_smtp_code >= 400 && g_last_smtp_code < 500) ? EX_TEMPFAIL : EX_NOPERM;
    smtp_reply_free(&rep);
    free(b64);
    return rc;
}

static int authenticate(connection *c, int auth_method, const char *user,
                        const char *pass, const capabilities *caps, bool verbose)
{
    if (auth_method == AUTH_PLAIN)
        return auth_plain(c, user, pass, false, verbose);
    if (auth_method == AUTH_LOGIN)
        return auth_login(c, user, pass, verbose);
    /* AUTH_AUTO: choose based on EHLO capabilities */
    if (caps->auth_login && !caps->auth_plain)
        return auth_login(c, user, pass, verbose);
    return auth_plain(c, user, pass, caps->auth_login, verbose);
}

static int run_passwordeval(const char *cmd, char **out)
{
    int pipefd[2];
    if (pipe(pipefd) < 0) {
        failf("pipe failed: %s", strerror(errno));
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        failf("fork failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO)
                close(devnull);
        }
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }

    close(pipefd[1]);
    strbuf buf = {0};
    int64_t deadline = now_ms() + 10000;
    int rc = 0;
    char chunk[4096];

    for (;;) {
        if (now_ms() >= deadline) {
            failf("passwordeval command timed out");
            rc = -1;
            break;
        }
        int w = wait_fd(pipefd[0], POLLIN, deadline);
        if (w == 0) {
            failf("passwordeval command timed out");
            rc = -1;
            break;
        }
        if (w < 0) {
            failf("passwordeval read failed");
            rc = -1;
            break;
        }
        ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
        if (n > 0) {
            if (buf.len + (size_t)n > MAX_PASSWORD_LEN) {
                failf("passwordeval password is too long");
                rc = -1;
                break;
            }
            sb_append_n(&buf, chunk, (size_t)n);
            continue;
        }
        if (n == 0)
            break;
        if (errno == EINTR)
            continue;
        failf("passwordeval read failed: %s", strerror(errno));
        rc = -1;
        break;
    }
    close(pipefd[0]);

    if (rc < 0)
        kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            rc = -1;
            break;
        }
    }
    if (rc == 0 && (!WIFEXITED(status) || WEXITSTATUS(status) != 0)) {
        failf("passwordeval command exited unsuccessfully");
        rc = -1;
    }
    if (rc < 0) {
        sb_free(&buf);
        return -1;
    }
    while (buf.len > 0 && (buf.data[buf.len - 1] == '\n' || buf.data[buf.len - 1] == '\r'))
        buf.len--;
    if (buf.data)
        buf.data[buf.len] = '\0';
    else
        buf.data = xstrdup("");
    *out = buf.data;
    return 0;
}

static int read_password_file(const char *path, char **out)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        g_exit_code = EX_NOINPUT;
        failf("cannot open password file '%s': %s", path, strerror(errno));
        return -1;
    }
    strbuf buf = {0};
    char chunk[4096];
    size_t n;
    int rc = 0;
    while ((n = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
        if (buf.len + n > MAX_PASSWORD_LEN) {
            failf("password file '%s' is too long", path);
            rc = -1;
            break;
        }
        sb_append_n(&buf, chunk, n);
    }
    if (ferror(fp)) {
        failf("failed to read password file '%s'", path);
        rc = -1;
    }
    fclose(fp);
    if (rc < 0) {
        sb_free(&buf);
        return -1;
    }
    while (buf.len > 0 && (buf.data[buf.len - 1] == '\n' || buf.data[buf.len - 1] == '\r'))
        buf.len--;
    if (buf.data)
        buf.data[buf.len] = '\0';
    else
        buf.data = xstrdup("");
    *out = buf.data;
    return 0;
}

static int read_password_stdin(char **out)
{
    strbuf buf = {0};
    char chunk[4096];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), stdin)) > 0) {
        if (buf.len + n > MAX_PASSWORD_LEN) {
            sb_free(&buf);
            failf("password from stdin is too long");
            return -1;
        }
        sb_append_n(&buf, chunk, n);
    }
    if (ferror(stdin)) {
        sb_free(&buf);
        failf("failed to read password from stdin");
        return -1;
    }
    while (buf.len > 0 && (buf.data[buf.len - 1] == '\n' || buf.data[buf.len - 1] == '\r'))
        buf.len--;
    if (buf.data)
        buf.data[buf.len] = '\0';
    else
        buf.data = xstrdup("");
    *out = buf.data;
    return 0;
}

static int read_body_file(const char *path, strbuf *out)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        g_exit_code = EX_NOINPUT;
        failf("cannot open body file '%s': %s", path, strerror(errno));
        return -1;
    }
    char chunk[16384];
    size_t n;
    int rc = 0;
    while ((n = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
        if (out->len + n > MAX_MESSAGE_SIZE) {
            failf("body file '%s' exceeds %d bytes limit", path, MAX_MESSAGE_SIZE);
            rc = -1;
            break;
        }
        sb_append_n(out, chunk, n);
    }
    if (ferror(fp)) {
        failf("failed to read body file '%s'", path);
        rc = -1;
    }
    fclose(fp);
    if (rc < 0)
        return -1;
    if (!out->data)
        sb_append_n(out, "", 0);
    return 0;
}

static int prompt_password_tty(char **out)
{
    int fd = open("/dev/tty", O_RDWR | O_NOCTTY);
    if (fd < 0) {
        failf("no password configured and cannot prompt on /dev/tty (use passwordeval or password_file)");
        return -1;
    }
    struct termios oldt, newt;
    bool changed = false;
    if (tcgetattr(fd, &oldt) == 0) {
        newt = oldt;
        newt.c_lflag &= (tcflag_t)~ECHO;
        if (tcsetattr(fd, TCSANOW, &newt) == 0)
            changed = true;
    }
    const char *prompt = "Password: ";
    ssize_t unused = write(fd, prompt, strlen(prompt));
    (void)unused;

    strbuf buf = {0};
    char ch;
    int rc = 0;
    while (read(fd, &ch, 1) == 1) {
        if (ch == '\n' || ch == '\r')
            break;
        if (buf.len >= MAX_PASSWORD_LEN) {
            failf("password input too long");
            rc = -1;
            break;
        }
        sb_append_n(&buf, &ch, 1);
    }
    if (changed)
        tcsetattr(fd, TCSANOW, &oldt);
    const char *nl = "\n";
    unused = write(fd, nl, 1);
    (void)unused;
    close(fd);
    if (rc < 0) {
        sb_free(&buf);
        return -1;
    }
    *out = buf.data ? buf.data : xstrdup("");
    return 0;
}

static char *encode_subject(const char *subject)
{
    bool ascii = true;
    for (const unsigned char *p = (const unsigned char *)subject; *p; p++) {
        if (*p < 32 || *p > 126) {
            ascii = false;
            break;
        }
    }
    if (ascii)
        return xstrdup(subject);

    strbuf out = {0};
    size_t len = strlen(subject), pos = 0;
    bool first = true;
    while (pos < len) {
        size_t end = pos + 36 < len ? pos + 36 : len;
        while (end > pos && end < len && (((unsigned char)subject[end] & 0xC0) == 0x80))
            end--;
        if (end == pos)
            end = pos + 36 < len ? pos + 36 : len;
        char *b64 = b64_encode((const unsigned char *)subject + pos, end - pos);
        if (!b64) {
            sb_free(&out);
            return NULL;
        }
        if (!first)
            sb_append(&out, "\r\n ");
        sb_appendf(&out, "=?UTF-8?B?%s?=", b64);
        free(b64);
        first = false;
        pos = end;
    }
    return out.data;
}

static bool valid_bare_addr(const char *s)
{
    if (!s || !*s || strlen(s) > 254)
        return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 32 || *p >= 127 || *p == '<' || *p == '>' || *p == ',' ||
            *p == '"' || *p == '(' || *p == ')')
            return false;
    }
    return true;
}

static char *extract_addr_segment(const char *seg, size_t len)
{
    size_t start = 0, end = len;
    while (start < end && isspace((unsigned char)seg[start]))
        start++;
    while (end > start && isspace((unsigned char)seg[end - 1]))
        end--;

    const char *lt = memchr(seg + start, '<', end - start);
    if (lt) {
        const char *gt = memchr(lt + 1, '>', (size_t)((seg + end) - (lt + 1)));
        if (!gt)
            return NULL;
        size_t ilen = (size_t)(gt - (lt + 1));
        char *tmp = xmalloc(ilen + 1);
        memcpy(tmp, lt + 1, ilen);
        tmp[ilen] = '\0';
        char *inner = xstrdup(trim_inplace(tmp));
        free(tmp);
        if (!valid_bare_addr(inner)) {
            free(inner);
            return NULL;
        }
        return inner;
    }

    char *tmp = xmalloc(end - start + 1);
    size_t j = 0;
    int cdepth = 0;
    bool esc = false;
    for (size_t i = start; i < end; i++) {
        char c = seg[i];
        if (esc) {
            if (cdepth == 0)
                tmp[j++] = c;
            esc = false;
            continue;
        }
        if (c == '\\') {
            esc = true;
            continue;
        }
        if (c == '(') {
            cdepth++;
            continue;
        }
        if (c == ')' && cdepth > 0) {
            cdepth--;
            continue;
        }
        if (cdepth == 0)
            tmp[j++] = c;
    }
    tmp[j] = '\0';
    char *t = trim_inplace(tmp);
    /* Handle informal "Display Name addr@example.com" without angle brackets */
    if (strchr(t, ' ') || strchr(t, '\t')) {
        char *last = t + strlen(t);
        while (last > t && !isspace((unsigned char)last[-1]))
            last--;
        t = trim_inplace(last);
    }
    char *out = xstrdup(t);
    free(tmp);
    if (!valid_bare_addr(out)) {
        free(out);
        return NULL;
    }
    return out;
}

static int parse_addr_list(const char *s, size_t len, char ***out, size_t *out_n)
{
    char **list = NULL;
    size_t count = 0, start = 0;
    bool quote = false, esc = false;
    int angle = 0, comment = 0;

    for (size_t i = 0; i <= len; i++) {
        char c = (i < len) ? s[i] : ',';
        if (esc) {
            esc = false;
            continue;
        }
        if (c == '\\') {
            esc = true;
            continue;
        }
        if (c == '"' && comment == 0) {
            quote = !quote;
            continue;
        }
        if (!quote) {
            if (c == '(') comment++;
            else if (c == ')' && comment > 0) comment--;
            else if (c == '<') angle++;
            else if (c == '>' && angle > 0) angle--;
        }
        if (c == ',' && !quote && angle == 0 && comment == 0) {
            bool only_ws = true;
            for (size_t k = start; k < i; k++) {
                if (!isspace((unsigned char)s[k])) {
                    only_ws = false;
                    break;
                }
            }
            if (!only_ws) {
                char *addr = extract_addr_segment(s + start, i - start);
                if (!addr) {
                    for (size_t k = 0; k < count; k++)
                        free(list[k]);
                    free(list);
                    return -1;
                }
                list = xrealloc(list, (count + 1) * sizeof(*list));
                list[count++] = addr;
            }
            start = i + 1;
        }
    }
    *out = list;
    *out_n = count;
    return 0;
}

static void add_unique_recipients(char ***list, size_t *count, char **items, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        bool dup = false;
        for (size_t j = 0; j < *count; j++) {
            if (strcmp((*list)[j], items[i]) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) {
            free(items[i]);
            continue;
        }
        *list = xrealloc(*list, (*count + 1) * sizeof(**list));
        (*list)[(*count)++] = items[i];
    }
    free(items);
}

typedef struct {
    char *name;
    strbuf raw;     /* original physical lines, CRLF-terminated */
    char *value;    /* unfolded trimmed value */
    bool is_bcc;
} header_field;

typedef struct {
    header_field *items;
    size_t count;
    char *body;     /* LF-normalized body */
} message_t;

static void message_free(message_t *m)
{
    for (size_t i = 0; i < m->count; i++) {
        free(m->items[i].name);
        sb_free(&m->items[i].raw);
        free(m->items[i].value);
    }
    free(m->items);
    free(m->body);
    memset(m, 0, sizeof(*m));
}

static int read_stdin_message(strbuf *out)
{
    char buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), stdin)) > 0) {
        if (out->len + n > MAX_MESSAGE_SIZE) {
            failf("message input exceeds %d bytes limit", MAX_MESSAGE_SIZE);
            return -1;
        }
        sb_append_n(out, buf, n);
    }
    if (ferror(stdin)) {
        failf("failed to read message from stdin: %s", strerror(errno));
        return -1;
    }
    if (!out->data)
        sb_append_n(out, "", 0);
    return 0;
}

static char *normalize_lf(const char *src, size_t n)
{
    char *out = xmalloc(n + 1);
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == 0) {
            free(out);
            return NULL;
        }
        if (c == '\r') {
            if (i + 1 < n && src[i + 1] == '\n')
                i++;
            out[j++] = '\n';
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
    return out;
}

static int parse_message(const char *data, message_t *m)
{
    size_t len = strlen(data);
    size_t pos = 0, body_start = len;

    while (pos < len) {
        const char *nl = memchr(data + pos, '\n', len - pos);
        size_t line_end = nl ? (size_t)(nl - data) : len;
        size_t llen = line_end - pos;
        const char *line = data + pos;

        if (llen == 0) {
            body_start = nl ? line_end + 1 : line_end;
            break;
        }
        if (line[0] == ' ' || line[0] == '\t') {
            if (m->count == 0) {
                failf("header continuation line without a preceding header");
                g_exit_code = EX_DATAERR;
                return -1;
            }
            header_field *h = &m->items[m->count - 1];
            sb_append_n(&h->raw, line, llen);
            sb_append(&h->raw, "\r\n");
            char *tmp = xmalloc(llen + 1);
            memcpy(tmp, line, llen);
            tmp[llen] = '\0';
            char *t = trim_inplace(tmp);
            if (*t) {
                strbuf nv = {0};
                if (h->value && *h->value)
                    sb_append(&nv, h->value);
                if (nv.len > 0)
                    sb_append(&nv, " ");
                sb_append(&nv, t);
                free(h->value);
                h->value = nv.data ? nv.data : xstrdup("");
            }
            free(tmp);
        } else {
            const char *colon = memchr(line, ':', llen);
            if (!colon || colon == line) {
                failf("malformed header line: %.*s", (int)(llen > 120 ? 120 : llen), line);
                g_exit_code = EX_DATAERR;
                return -1;
            }
            size_t namelen = (size_t)(colon - line);
            for (size_t k = 0; k < namelen; k++) {
                unsigned char ch = (unsigned char)line[k];
                if (ch <= 32 || ch >= 127) {
                    failf("invalid header name characters");
                    g_exit_code = EX_DATAERR;
                    return -1;
                }
            }
            m->items = xrealloc(m->items, (m->count + 1) * sizeof(*m->items));
            header_field *h = &m->items[m->count];
            memset(h, 0, sizeof(*h));
            h->name = xmalloc(namelen + 1);
            memcpy(h->name, line, namelen);
            h->name[namelen] = '\0';
            h->is_bcc = (strcasecmp(h->name, "Bcc") == 0);
            sb_append_n(&h->raw, line, llen);
            sb_append(&h->raw, "\r\n");
            char *tmp = xmalloc(llen - namelen);
            size_t vlen = llen - namelen - 1;
            if (vlen > 0)
                memcpy(tmp, line + namelen + 1, vlen);
            tmp[vlen] = '\0';
            h->value = xstrdup(trim_inplace(tmp));
            free(tmp);
            m->count++;
        }
        pos = nl ? line_end + 1 : len;
    }
    m->body = xstrdup(data + body_start);
    return 0;
}

static int header_index(const message_t *m, const char *name)
{
    for (size_t i = 0; i < m->count; i++) {
        if (strcasecmp(m->items[i].name, name) == 0)
            return (int)i;
    }
    return -1;
}

static char *first_header_address(const message_t *m, const char *name)
{
    int idx = header_index(m, name);
    if (idx < 0)
        return NULL;
    char **list = NULL;
    size_t n = 0;
    if (parse_addr_list(m->items[idx].value, strlen(m->items[idx].value), &list, &n) < 0 || n == 0) {
        for (size_t i = 0; i < n; i++) free(list[i]);
        free(list);
        return NULL;
    }
    char *first = list[0];
    for (size_t i = 1; i < n; i++) free(list[i]);
    free(list);
    return first;
}

static char *substitute_from_pattern(const char *pattern, const char *from_hdr_addr)
{
    if (!strstr(pattern, "%F"))
        return xstrdup(pattern);
    strbuf out = {0};
    for (const char *p = pattern; *p;) {
        if (p[0] == '%' && p[1] == 'F') {
            if (from_hdr_addr)
                sb_append(&out, from_hdr_addr);
            p += 2;
        } else {
            sb_append_n(&out, p, 1);
            p++;
        }
    }
    return out.data ? out.data : xstrdup("");
}

static char *format_display_name(const char *name)
{
    if (!name || !*name)
        return NULL;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p < 32 || *p > 126)
            return encode_subject(name);
    }
    bool safe_plain = true;
    for (const char *p = name; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != ' ' && *p != '-' && *p != '.') {
            safe_plain = false;
            break;
        }
    }
    if (safe_plain)
        return xstrdup(name);
    strbuf out = {0};
    sb_append(&out, "\"");
    for (const char *p = name; *p; p++) {
        if (*p == '"' || *p == '\\')
            sb_append(&out, "\\");
        if (*p != '\r' && *p != '\n')
            sb_append_n(&out, p, 1);
    }
    sb_append(&out, "\"");
    return out.data;
}

static char *build_wire_message(const message_t *m, const char *envelope_from,
                                const char *domain_opt, const char *smtp_host,
                                const char *full_name)
{
    strbuf wire = {0};
    char date[64] = "";
    time_t now = time(NULL);
    struct tm tmv;
    if (localtime_r(&now, &tmv))
        strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S %z", &tmv);

    bool has_from = header_index(m, "From") >= 0;
    bool has_date = header_index(m, "Date") >= 0;
    bool has_msgid = header_index(m, "Message-ID") >= 0;

    if (!has_from) {
        char *disp = format_display_name(full_name);
        if (disp) {
            sb_appendf(&wire, "From: %s <%s>\r\n", disp, envelope_from);
            free(disp);
        } else {
            sb_appendf(&wire, "From: %s\r\n", envelope_from);
        }
    }
    for (size_t i = 0; i < m->count; i++) {
        if (m->items[i].is_bcc)
            continue;
        sb_append(&wire, m->items[i].raw.data);
    }
    if (!has_date)
        sb_appendf(&wire, "Date: %s\r\n", date);
    if (!has_msgid) {
        const char *id_dom = (domain_opt && strcmp(domain_opt, "localhost") != 0) ? domain_opt : NULL;
        char domain_buf[256];
        if (!id_dom) {
            const char *at = strchr(envelope_from, '@');
            if (at && at[1])
                id_dom = at + 1;
        }
        if (!id_dom && smtp_host && *smtp_host)
            id_dom = smtp_host;
        if (!id_dom)
            id_dom = "localhost";
        size_t di = 0;
        for (const char *p = id_dom; *p && di < sizeof(domain_buf) - 1; p++) {
            char c = *p;
            if (!isalnum((unsigned char)c) && c != '.' && c != '-' && c != '_')
                c = '_';
            domain_buf[di++] = c;
        }
        domain_buf[di] = '\0';
        if (di == 0)
            strcpy(domain_buf, "localhost");
        uint64_t h1 = (uint64_t)now * 0x9e3779b97f4a7c15ULL ^ (uint64_t)(uintptr_t)m;
        uint64_t h2 = (uint64_t)now_ms() ^ ((uint64_t)(unsigned long)getpid() << 32);
        sb_appendf(&wire, "Message-ID: <%llx.%llx@%s>\r\n",
                   (unsigned long long)h1, (unsigned long long)h2, domain_buf);
    }
    sb_append(&wire, "\r\n");

    size_t blen = strlen(m->body), pos = 0;
    while (pos < blen) {
        const char *nl = memchr(m->body + pos, '\n', blen - pos);
        size_t llen = nl ? (size_t)(nl - (m->body + pos)) : blen - pos;
        if (llen > 0 && m->body[pos] == '.')
            sb_append(&wire, ".");
        sb_append_n(&wire, m->body + pos, llen);
        sb_append(&wire, "\r\n");
        pos += nl ? (size_t)(nl - (m->body + pos)) + 1 : llen;
    }
    sb_append(&wire, ".\r\n");
    return wire.data;
}

static int send_email(connection *c, const char *from, const char **to,
                      size_t to_count, const char *wire,
                      const capabilities *caps, bool verbose)
{
    smtp_reply rep = {0};
    int rc = -1;
    bool wrote = caps->eight_bitmime
                 ? smtp_cmd(c, &rep, verbose, false, "MAIL FROM:<%s> BODY=8BITMIME", from) == 0
                 : smtp_cmd(c, &rep, verbose, false, "MAIL FROM:<%s>", from) == 0;
    if (!wrote || !expect_code(&rep, 250, 0))
        goto done;
    for (size_t i = 0; i < to_count; i++) {
        smtp_reply_free(&rep);
        if (smtp_cmd(c, &rep, verbose, false, "RCPT TO:<%s>", to[i]) < 0 ||
            !expect_code(&rep, 250, 251))
            goto done;
    }
    smtp_reply_free(&rep);
    if (smtp_cmd(c, &rep, verbose, false, "DATA") < 0 || !expect_code(&rep, 354, 0))
        goto done;

    if (transport_write(c, (const unsigned char *)wire, strlen(wire)) < 0)
        goto done;

    smtp_reply_free(&rep);
    if (smtp_read_reply(c, &rep, verbose) < 0 || !expect_code(&rep, 250, 0))
        goto done;
    rc = 0;
done:
    smtp_reply_free(&rep);
    return rc;
}

static void print_usage(FILE *out)
{
    fprintf(out,
            "Usage: mbsmtp [options] [--] recipients...           (sendmail mode)\n"
            "       mbsmtp [options] -t [recipients...]             (sendmail mode)\n"
            "       mbsmtp [options] --body TEXT [--to ADDR ...]   (compose mode)\n"
            "Two message modes (--mode=sendmail|compose):\n"
            "  sendmail  Read complete RFC 5322 message from stdin (msmtp style).\n"
            "  compose   Build plain-text message from --subject/--body/--to (never reads\n"
            "            stdin for the message unless --body-file=- is given).\n"
            "Mode selection: basename 'sendmail' forces sendmail mode; otherwise explicit\n"
            "  --mode wins; otherwise --body/--body-file triggers compose mode.\n\n"
            "Configuration options:\n"
            "  --host=HOST           SMTP server (bypasses config files; no config merged)\n"
            "  --server=HOST[:PORT]  Alias for --host (and optional :PORT)\n"
            "  --port=PORT           Server port (default: 465 implicit TLS, 587 with legacy\n"
            "                        --starttls, else 25; msmtp rule is 465 else 25)\n"
            "  --tls[=on|off]        Enable TLS (default: off = plain SMTP; bare --tls = on)\n"
            "  --tls-starttls[=on|off] Use STARTTLS when --tls=on (default: on)\n"
            "  --starttls            Legacy alias for --tls=on --tls-starttls=on\n"
            "  --tls-trust-file=FILE CA bundle file, or 'system' (default: " DEFAULT_CA_FILE ")\n"
            "  --tls-certcheck[=on|off] Verify certificate and hostname (default: on)\n"
            "  --timeout=SECONDS     Connect and I/O timeout (default: 30)\n"
            "  --domain=DOMAIN       EHLO argument (default: localhost)\n"
            "  --auth[=on|off|plain|login] Enable or choose SMTP AUTH (default: off)\n"
            "  --user=USER           SMTP username\n"
            "  --passwordeval=CMD    Run shell command to obtain password (stdout)\n"
            "  --password=PASS       Password as argument (mbsmtp extension)\n"
            "  --password-file=FILE  Read password from FILE (mbsmtp extension)\n"
            "  --password-stdin      Read password from stdin (compose mode only, unless\n"
            "                        stdin is used by --body-file=-)\n"
            "  -C, --file=FILE       Load user config from FILE (system /etc/mbsmtprc still read)\n"
            "  -a, --account=NAME    Select account from config (default: account 'default')\n"
            "Sendmail-mode options:\n"
            "  -f, --from=ADDR       Envelope sender (also selects matching config account)\n"
            "  -t, --read-recipients Add recipients from To:, Cc:, Bcc: headers\n"
            "  --read-envelope-from  Read envelope sender from From: header\n"
            "  -F NAME               Full name used when adding missing From: header\n"
            "Compose-mode options (also triggers compose when --body/--body-file used):\n"
            "  --subject=SUBJECT     Subject (UTF-8 RFC 2047 encoded automatically)\n"
            "  --body=TEXT           Plain-text body (UTF-8, dot-stuffed, CRLF-normalized)\n"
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

typedef struct {
    settings_t s;           /* CLI option overrides */
    uint64_t mask;          /* bits in s set on CLI */
    unsigned int password_mask; /* bitmask of password-source options on CLI */
    char *opt_file;
    char *opt_account;
    char *full_name;
    bool read_recipients;
    bool read_envelope_from;
    bool pretend;
    bool verbose;
    char **pos_args;
    size_t pos_count;
    int mode_arg;           /* MODE_AUTO, MODE_SENDMAIL, or MODE_COMPOSE */           /* MODE_AUTO, MODE_SENDMAIL, or MODE_COMPOSE */
    bool legacy_starttls;   /* legacy --starttls flag (sets default port 587) */
    bool has_body;
    char *body;
    bool has_body_file;
    char *body_file;
    char *subject;
    char **to_args;
    size_t to_count;
} cli_opts;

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
    g_exit_code = EX_USAGE;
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
        if (!pend) goto bad;
        pstart = val + 1;
        if (pend[1] == ':') port_arg = pend + 2;
        else if (pend[1] != '\0') goto bad;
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
    g_exit_code = EX_USAGE;
    failf("invalid --server value '%s' (expected HOST or HOST:PORT)", val);
    return -1;
}

static int parse_cli(int argc, char **argv, cli_opts *cli)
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
                g_exit_code = EX_USAGE;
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
            if (strcmp(namebuf, "pretend") == 0) { cli->pretend = true; continue; }
            if (strcmp(namebuf, "verbose") == 0 || strcmp(namebuf, "debug") == 0) { cli->verbose = true; continue; }
            if (strcmp(namebuf, "read-recipients") == 0) { cli->read_recipients = true; continue; }
            if (strcmp(namebuf, "read-envelope-from") == 0) { cli->read_envelope_from = true; continue; }
            if (strcmp(namebuf, "password-stdin") == 0) {
                if (cli_add_override(cli, "password_stdin", "", false) < 0)
                    return -1;
                continue;
            }
            if (strcmp(namebuf, "starttls") == 0) {
                if (cli_add_override(cli, "tls", "on", true) < 0 ||
                    cli_add_override(cli, "tls_starttls", "on", true) < 0)
                    return -1;
                cli->legacy_starttls = true;
                continue;
            }

            if (strcmp(namebuf, "tls") == 0 || strcmp(namebuf, "tls-starttls") == 0 ||
                strcmp(namebuf, "tls-certcheck") == 0 || strcmp(namebuf, "auth") == 0) {
                const char *key = strcmp(namebuf, "tls") == 0 ? "tls" :
                                  strcmp(namebuf, "tls-starttls") == 0 ? "tls_starttls" :
                                  strcmp(namebuf, "tls-certcheck") == 0 ? "tls_certcheck" : "auth";
                if (cli_add_override(cli, key, inline_val ? inline_val : "", has_inline) < 0)
                    return -1;
                continue;
            }

            enum { K_SETTING, K_FILE, K_ACCOUNT, K_BODY, K_BODY_FILE, K_SUBJECT, K_TO, K_MODE, K_SERVER } kind = K_SETTING;
            const char *key = NULL;
            if (strcmp(namebuf, "host") == 0) key = "host";
            else if (strcmp(namebuf, "port") == 0) key = "port";
            else if (strcmp(namebuf, "timeout") == 0) key = "timeout";
            else if (strcmp(namebuf, "domain") == 0) key = "domain";
            else if (strcmp(namebuf, "tls-trust-file") == 0 || strcmp(namebuf, "ca-file") == 0) key = "tls_trust_file";
            else if (strcmp(namebuf, "tls-host-override") == 0) key = "tls_host_override";
            else if (strcmp(namebuf, "user") == 0) key = "user";
            else if (strcmp(namebuf, "passwordeval") == 0) key = "passwordeval";
            else if (strcmp(namebuf, "password") == 0) key = "password";
            else if (strcmp(namebuf, "password-file") == 0) key = "password-file";
            else if (strcmp(namebuf, "from") == 0) key = "from";
            else if (strcmp(namebuf, "file") == 0) kind = K_FILE;
            else if (strcmp(namebuf, "account") == 0) kind = K_ACCOUNT;
            else if (strcmp(namebuf, "body") == 0) kind = K_BODY;
            else if (strcmp(namebuf, "body-file") == 0) kind = K_BODY_FILE;
            else if (strcmp(namebuf, "subject") == 0) kind = K_SUBJECT;
            else if (strcmp(namebuf, "to") == 0) kind = K_TO;
            else if (strcmp(namebuf, "mode") == 0) kind = K_MODE;
            else if (strcmp(namebuf, "server") == 0) kind = K_SERVER;
            else {
                g_exit_code = EX_USAGE;
                return failf("unsupported option '--%s' (see --help)", namebuf);
            }

            const char *val = inline_val;
            if (!has_inline) {
                val = next_arg_value(argc, argv, &i, NULL);
                if (!val) {
                    g_exit_code = EX_USAGE;
                    return failf("option '--%s' requires an argument", namebuf);
                }
            }
            switch (kind) {
            case K_FILE: set_str(&cli->opt_file, val); break;
            case K_ACCOUNT: set_str(&cli->opt_account, val); break;
            case K_BODY: set_str(&cli->body, val); cli->has_body = true; break;
            case K_BODY_FILE: set_str(&cli->body_file, val); cli->has_body_file = true; break;
            case K_SUBJECT: set_str(&cli->subject, val); break;
            case K_TO:
                cli->to_args = xrealloc(cli->to_args, (cli->to_count + 1) * sizeof(*cli->to_args));
                cli->to_args[cli->to_count++] = xstrdup(val);
                break;
            case K_MODE:
                if (strcmp(val, "sendmail") == 0) cli->mode_arg = MODE_SENDMAIL;
                else if (strcmp(val, "compose") == 0) cli->mode_arg = MODE_COMPOSE;
                else {
                    g_exit_code = EX_USAGE;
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
            if (ch == 't') { cli->read_recipients = true; continue; }
            if (ch == 'i' || ch == 'm' || ch == 'n' || ch == 'G') continue;
            if (ch == 'P') { cli->pretend = true; continue; }
            if (ch == 'v' || ch == 'd') { cli->verbose = true; continue; }

            if (ch == 'b') {
                if (*p == 'm') {
                    p++; /* -bm: deliver mail, accepted and ignored */
                    continue;
                }
                g_exit_code = EX_USAGE;
                return failf("sendmail mode option -b%s is not supported", p);
            }
            if (ch == 'h') {
                if (*p) {
                    for (const char *q = p; *q; q++) {
                        if (!isdigit((unsigned char)*q)) {
                            g_exit_code = EX_USAGE;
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
                    g_exit_code = EX_USAGE;
                    return failf("option -%c requires an argument", ch);
                }
                break;
            }
            if (ch == 'f' || ch == 'C' || ch == 'a' || ch == 'F') {
                const char *v = next_arg_value(argc, argv, &i, p);
                if (!v) {
                    g_exit_code = EX_USAGE;
                    return failf("option -%c requires an argument", ch);
                }
                if (ch == 'f') {
                    if (cli_add_override(cli, "from", v, true) < 0)
                        return -1;
                } else if (ch == 'C') set_str(&cli->opt_file, v);
                else if (ch == 'a') set_str(&cli->opt_account, v);
                else set_str(&cli->full_name, v);
                break;
            }
            g_exit_code = EX_USAGE;
            return failf("unsupported option '-%c' (see --help)", ch);
        }
    }
    if (cli->password_mask & (cli->password_mask - 1)) {
        g_exit_code = EX_USAGE;
        return failf("use only one of --password, --password-file, --passwordeval, and --password-stdin");
    }
    return 0;
}

static int ensure_tls_init(connection *conn, tls_session *ts, bool *ts_ready,
                           const settings_t *s, const char *ca_file)
{
    if (*ts_ready)
        return 0;
    static bool psa_done = false;
    if (!psa_done) {
        if (psa_crypto_init() != PSA_SUCCESS) {
            failf("failed to initialize mbedTLS PSA crypto");
            g_exit_code = EX_UNAVAILABLE;
            return -1;
        }
        psa_done = true;
    }
    if (tls_init(ts, conn, ca_file, s->tls_certcheck) < 0)
        return -1;
    conn->ssl = &ts->ssl;
    *ts_ready = true;
    return 0;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);

    cli_opts cli;
    memset(&cli, 0, sizeof(cli));
    settings_init(&cli.s);
    config_t cfg;
    config_init(&cfg);
    /* Pre-create implicit default account (index 0) so top-level keys target it */
    get_or_add_account(&cfg, "default", &cfg.defaults);

    message_t msg;
    memset(&msg, 0, sizeof(msg));
    settings_t eff;
    settings_init(&eff);
    char **rcpts = NULL;
    size_t rcpt_count = 0;
    char *pass = NULL;
    char *envelope_from = NULL;
    char *wire = NULL;
    strbuf raw_in = {0};
    strbuf body_in = {0};
    char *lf_in = NULL;
    int mode = MODE_SENDMAIL;
    int fd = -1;
    connection conn;
    memset(&conn, 0, sizeof(conn));
    tls_session ts;
    memset(&ts, 0, sizeof(ts));
    bool ts_ready = false;
    int rc = EX_USAGE;

    int pr = parse_cli(argc, argv, &cli);
    if (pr != 0) {
        rc = (pr > 0) ? EX_OK : EX_USAGE;
        goto cleanup;
    }

    if ((cli.mask & M_HOST) && cli.opt_account) {
        g_exit_code = EX_USAGE;
        failf("--host and --account cannot be used together");
        goto cleanup;
    }

    {
        const char *bn = strrchr(argv[0] ? argv[0] : "", '/');
        const char *base = bn ? bn + 1 : (argv[0] ? argv[0] : "");
        bool forced_sendmail = strcmp(base, "sendmail") == 0;
        bool has_direct_opts = cli.has_body || cli.has_body_file ||
                               cli.subject != NULL || cli.to_count > 0;
        if (forced_sendmail) {
            if (cli.mode_arg == MODE_COMPOSE) {
                g_exit_code = EX_USAGE;
                failf("invoked via 'sendmail' link: mode is fixed to sendmail");
                goto cleanup;
            }
            mode = MODE_SENDMAIL;
        } else if (cli.mode_arg != MODE_AUTO) {
            mode = cli.mode_arg;
        } else {
            mode = (cli.has_body || cli.has_body_file) ? MODE_COMPOSE : MODE_SENDMAIL;
        }

        if (mode == MODE_SENDMAIL && has_direct_opts) {
            g_exit_code = EX_USAGE;
            failf("--subject/--body/--body-file/--to require compose mode (--mode=compose)%s",
                  forced_sendmail ? " and are invalid when invoked as sendmail" : "");
            goto cleanup;
        }
        if (mode == MODE_COMPOSE && (cli.read_recipients || cli.read_envelope_from)) {
            g_exit_code = EX_USAGE;
            failf("-t and --read-envelope-from are only valid in sendmail mode");
            goto cleanup;
        }
        if (cli.has_body && cli.has_body_file) {
            g_exit_code = EX_USAGE;
            failf("--body and --body-file cannot be used together");
            goto cleanup;
        }
        if ((cli.mask & M_PASSSTDIN) &&
            (mode == MODE_SENDMAIL || (cli.has_body_file && strcmp(cli.body_file, "-") == 0))) {
            g_exit_code = EX_USAGE;
            failf("--password-stdin conflicts with reading message or body from stdin");
            goto cleanup;
        }
    }

    if (cli.mask & M_HOST) {
        settings_free(&eff);
        settings_init(&eff);
        overlay_settings(&eff, &cli.s, cli.mask);
    } else {
        int cur_idx = 0;
        if (load_config_file(SYSTEM_CONFIG_FILE, &cfg, false, &cur_idx) < 0)
            goto config_fail;
        char user_cfg[1024];
        if (cli.opt_file) {
            if (load_config_file(cli.opt_file, &cfg, true, &cur_idx) < 0)
                goto config_fail;
        } else {
            const char *home = getenv("HOME");
            if (home && *home && strlen(home) + sizeof("/.msmtprc") < sizeof(user_cfg)) {
                snprintf(user_cfg, sizeof(user_cfg), "%s/.msmtprc", home);
                if (load_config_file(user_cfg, &cfg, false, &cur_idx) < 0)
                    goto config_fail;
            }
        }

        int def_idx = find_account(&cfg, "default");
        if (def_idx >= 0 && !cfg.items[def_idx].touched)
            settings_copy(&cfg.items[def_idx].s, &cfg.defaults);

        int chosen = def_idx >= 0 ? def_idx : 0;
        if (cli.opt_account) {
            chosen = find_account(&cfg, cli.opt_account);
            if (chosen < 0) {
                g_exit_code = EX_CONFIG;
                failf("account '%s' not found in config", cli.opt_account);
                goto exit_with_gcode;
            }
        } else if ((cli.mask & M_FROM) && cli.s.from) {
            for (size_t i = 0; i < cfg.count; i++) {
                if (cfg.items[i].s.from && strcmp(cfg.items[i].s.from, cli.s.from) == 0) {
                    chosen = (int)i;
                    break;
                }
            }
        }
        settings_copy(&eff, &cfg.items[chosen].s);
        overlay_settings(&eff, &cli.s, cli.mask);
    }

    if (!eff.host || !*eff.host) {
        const char *env_host = getenv("SMTPSERVER");
        if (!cli.opt_account && !(cli.mask & M_HOST) && env_host && *env_host)
            set_str(&eff.host, env_host);
        else {
            g_exit_code = EX_CONFIG;
            failf("no SMTP host configured (use --host or set 'host' in %s)", SYSTEM_CONFIG_FILE);
            goto exit_with_gcode;
        }
    }

    if (eff.host[0] == '[') {
        size_t hl = strlen(eff.host);
        if (hl > 2 && eff.host[hl - 1] == ']') {
            char *bare = xmalloc(hl - 1);
            memcpy(bare, eff.host + 1, hl - 2);
            bare[hl - 2] = '\0';
            free(eff.host);
            eff.host = bare;
        }
    }

    const char *port = eff.port;
    char default_port[16];
    if (!port || !*port) {
        const char *dp = (cli.legacy_starttls && eff.tls_on && eff.tls_starttls) ? "587" :
                         (eff.tls_on && !eff.tls_starttls) ? "465" : "25";
        parse_port(dp, default_port, sizeof(default_port));
        port = default_port;
    }
    const char *domain = eff.domain ? eff.domain : "localhost";
    const char *ca_file = (eff.tls_trust_file && strcmp(eff.tls_trust_file, "system") != 0)
                          ? eff.tls_trust_file : DEFAULT_CA_FILE;

    if (eff.auth == AUTH_OFF && !eff.auth_explicit && eff.user != NULL)
        eff.auth = AUTH_AUTO; /* friendly mbsmtp behavior: --user implies auth unless auth=off */
    if (eff.auth != AUTH_OFF) {
        if (!eff.user || !*eff.user) {
            g_exit_code = EX_CONFIG;
            failf("authentication enabled but no user specified");
            goto exit_with_gcode;
        }
        int pw_count = (eff.password != NULL) + (eff.password_file != NULL) +
                       (eff.passwordeval != NULL) + (eff.password_stdin ? 1 : 0);
        if (pw_count > 1) {
            g_exit_code = EX_CONFIG;
            failf("multiple password sources configured; use only one");
            goto exit_with_gcode;
        }
        if (eff.password_stdin &&
            (mode == MODE_SENDMAIL || (cli.has_body_file && strcmp(cli.body_file, "-") == 0))) {
            g_exit_code = EX_CONFIG;
            failf("password_stdin conflicts with reading message or body from stdin");
            goto exit_with_gcode;
        }
    }

    if (cli.pretend) {
        printf("host %s\nport %s\ntls %s\ntls_starttls %s\n", eff.host, port,
               eff.tls_on ? "on" : "off", eff.tls_starttls ? "on" : "off");
        printf("tls_trust_file %s\ntls_certcheck %s\ntimeout %ld\ndomain %s\n",
               eff.tls_trust_file ? eff.tls_trust_file : "system",
               eff.tls_certcheck ? "on" : "off", eff.timeout_sec, domain);
        const char *auth_name = eff.auth == AUTH_AUTO ? "on" :
                               eff.auth == AUTH_PLAIN ? "plain" :
                               eff.auth == AUTH_LOGIN ? "login" : "off";
        printf("mode %s\n", mode == MODE_COMPOSE ? "compose" : "sendmail");
        printf("auth %s\nuser %s\npassword %s\nfrom %s\n",
               auth_name, eff.user ? eff.user : "(unset)",
               (eff.password || eff.passwordeval || eff.password_file || eff.password_stdin) ? "*" : "(unset)",
               eff.from ? eff.from : "(unset)");
        rc = EX_OK;
        goto cleanup;
    }

    /* Build or read message source before opening any network connection */
    if (mode == MODE_COMPOSE) {
        for (size_t i = 0; i < cli.to_count; i++) {
            char **parsed = NULL;
            size_t pn = 0;
            if (parse_addr_list(cli.to_args[i], strlen(cli.to_args[i]), &parsed, &pn) < 0) {
                failf("invalid recipient address '%s'", cli.to_args[i]);
                rc = EX_NOUSER;
                goto cleanup;
            }
            add_unique_recipients(&rcpts, &rcpt_count, parsed, pn);
        }
        for (size_t i = 0; i < cli.pos_count; i++) {
            char **parsed = NULL;
            size_t pn = 0;
            if (parse_addr_list(cli.pos_args[i], strlen(cli.pos_args[i]), &parsed, &pn) < 0) {
                failf("invalid recipient address '%s'", cli.pos_args[i]);
                rc = EX_NOUSER;
                goto cleanup;
            }
            add_unique_recipients(&rcpts, &rcpt_count, parsed, pn);
        }

        const char *body_src = "";
        size_t body_len = 0;
        if (cli.has_body_file) {
            if (strcmp(cli.body_file, "-") == 0) {
                if (read_stdin_message(&body_in) < 0) {
                    rc = EX_IOERR;
                    goto cleanup;
                }
            } else if (read_body_file(cli.body_file, &body_in) < 0) {
                rc = (g_exit_code == EX_NOINPUT) ? EX_NOINPUT : EX_DATAERR;
                goto cleanup;
            }
            body_src = body_in.data ? body_in.data : "";
            body_len = body_in.len;
        } else if (cli.has_body) {
            body_src = cli.body;
            body_len = strlen(cli.body);
        }

        if (cli.subject) {
            char *enc = encode_subject(cli.subject);
            if (!enc) {
                failf("out of memory encoding subject");
                rc = EX_OSERR;
                goto cleanup;
            }
            sb_appendf(&raw_in, "Subject: %s\r\n", enc);
            free(enc);
        }
        sb_append(&raw_in, "To: ");
        for (size_t i = 0; i < rcpt_count; i++) {
            if (i > 0)
                sb_append(&raw_in, ", ");
            sb_append(&raw_in, rcpts[i]);
        }
        sb_append(&raw_in,
                  "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
                  "Content-Transfer-Encoding: 8bit\r\n\r\n");
        sb_append_n(&raw_in, body_src, body_len);
    } else if (read_stdin_message(&raw_in) < 0) {
        rc = EX_IOERR;
        goto cleanup;
    }

    lf_in = normalize_lf(raw_in.data, raw_in.len);
    if (!lf_in) {
        failf("message contains NUL bytes");
        rc = EX_DATAERR;
        goto cleanup;
    }
    if (parse_message(lf_in, &msg) < 0) {
        rc = EX_DATAERR;
        goto cleanup;
    }

    if (mode == MODE_SENDMAIL) {
        for (size_t i = 0; i < cli.pos_count; i++) {
            char **parsed = NULL;
            size_t pn = 0;
            if (parse_addr_list(cli.pos_args[i], strlen(cli.pos_args[i]), &parsed, &pn) < 0) {
                failf("invalid recipient address '%s'", cli.pos_args[i]);
                rc = EX_NOUSER;
                goto cleanup;
            }
            add_unique_recipients(&rcpts, &rcpt_count, parsed, pn);
        }
        if (cli.read_recipients) {
            const char *names[] = { "To", "Cc", "Bcc" };
            for (size_t k = 0; k < 3; k++) {
                for (int idx = 0; idx < (int)msg.count; idx++) {
                    if (strcasecmp(msg.items[idx].name, names[k]) != 0)
                        continue;
                    char **parsed = NULL;
                    size_t pn = 0;
                    if (parse_addr_list(msg.items[idx].value, strlen(msg.items[idx].value), &parsed, &pn) < 0) {
                        failf("invalid address list in %s header", names[k]);
                        rc = EX_DATAERR;
                        goto cleanup;
                    }
                    add_unique_recipients(&rcpts, &rcpt_count, parsed, pn);
                }
            }
        }
    }
    if (rcpt_count == 0) {
        failf("no recipients given (pass recipients or use -t)");
        rc = EX_NOUSER;
        goto cleanup;
    }

    char *from_hdr = first_header_address(&msg, "From");
    if (cli.mask & M_FROM) {
        set_str(&envelope_from, cli.s.from);
    } else if (cli.read_envelope_from && from_hdr) {
        set_str(&envelope_from, from_hdr);
    } else if (eff.from && *eff.from) {
        envelope_from = substitute_from_pattern(eff.from, from_hdr);
    } else if (from_hdr) {
        set_str(&envelope_from, from_hdr);
    } else if (getenv("EMAIL") && *getenv("EMAIL")) {
        set_str(&envelope_from, getenv("EMAIL"));
    } else {
        const char *u = getenv("USER");
        if (!u || !*u)
            u = getenv("LOGNAME");
        if (!u || !*u)
            u = "root";
        strbuf fb = {0};
        sb_appendf(&fb, "%s@%s", u, domain);
        envelope_from = fb.data;
    }
    free(from_hdr);

    if (envelope_from && *envelope_from && !valid_bare_addr(envelope_from)) {
        failf("invalid envelope sender address '%s'", envelope_from);
        rc = EX_NOUSER;
        goto cleanup;
    }

    if (eff.auth != AUTH_OFF) {
        if (eff.password_file) {
            if (read_password_file(eff.password_file, &pass) < 0)
                goto net_or_config_fail;
        } else if (eff.passwordeval) {
            if (run_passwordeval(eff.passwordeval, &pass) < 0)
                goto net_or_config_fail;
        } else if (eff.password) {
            pass = xstrdup(eff.password);
        } else if (eff.password_stdin) {
            if (read_password_stdin(&pass) < 0)
                goto net_or_config_fail;
        } else if (prompt_password_tty(&pass) < 0) {
            g_exit_code = EX_CONFIG;
            goto exit_with_gcode;
        }
    }

    g_exit_code = EX_TEMPFAIL;
    fd = tcp_connect(eff.host, port, (int)(eff.timeout_sec * 1000));
    if (fd < 0)
        goto net_fail;

    conn.fd = fd;
    conn.use_tls = false;
    conn.io_timeout_ms = (int)(eff.timeout_sec * 1000);
    conn.deadline_ms = 0;
    conn.rstart = conn.rend = 0;

    capabilities caps = {0};
    smtp_reply rep = {0};

    if (eff.tls_on && !eff.tls_starttls) {
        if (ensure_tls_init(&conn, &ts, &ts_ready, &eff, ca_file) < 0)
            goto net_fail;
        if (tls_handshake(&conn, &ts, eff.tls_host_override ? eff.tls_host_override : eff.host,
                          false, eff.tls_certcheck) < 0)
            goto net_fail;
        conn.use_tls = true;
    }

    if (smtp_read_reply(&conn, &rep, cli.verbose) < 0 || !expect_code(&rep, 220, 0)) {
        smtp_reply_free(&rep);
        goto net_fail;
    }
    smtp_reply_free(&rep);

    if (ehlo(&conn, domain, &caps, cli.verbose) < 0)
        goto net_fail;

    if (eff.tls_on && eff.tls_starttls) {
        if (smtp_cmd(&conn, &rep, cli.verbose, false, "STARTTLS") < 0 ||
            !expect_code(&rep, 220, 0)) {
            smtp_reply_free(&rep);
            goto net_fail;
        }
        smtp_reply_free(&rep);
        if (conn.rstart != conn.rend) {
            failf("unexpected plaintext data after STARTTLS response");
            goto net_fail;
        }
        if (ensure_tls_init(&conn, &ts, &ts_ready, &eff, ca_file) < 0)
            goto net_fail;
        if (tls_handshake(&conn, &ts, eff.tls_host_override ? eff.tls_host_override : eff.host,
                          true, eff.tls_certcheck) < 0)
            goto net_fail;
        conn.use_tls = true;
        if (ehlo(&conn, domain, &caps, cli.verbose) < 0)
            goto net_fail;
    }

    if (eff.auth != AUTH_OFF &&
        authenticate(&conn, eff.auth, eff.user, pass, &caps, cli.verbose) < 0)
        goto net_fail;

    wire = build_wire_message(&msg, envelope_from, eff.domain, eff.host, cli.full_name);
    if (!wire || send_email(&conn, envelope_from, (const char **)rcpts, rcpt_count,
                            wire, &caps, cli.verbose) < 0) {
        if (!wire)
            rc = EX_OSERR;
        else
            rc = g_exit_code;
        smtp_reply_free(&rep);
        goto cleanup;
    }
    smtp_reply_free(&rep);

    /* QUIT failure does not change successful delivery status */
    g_exit_code = EX_OK;
    (void)smtp_cmd(&conn, &rep, cli.verbose, false, "QUIT");
    smtp_reply_free(&rep);
    rc = EX_OK;
    goto cleanup;

config_fail:
    rc = (g_exit_code == EX_NOINPUT) ? EX_NOINPUT : EX_CONFIG;
    goto cleanup;
exit_with_gcode:
net_or_config_fail:
    rc = g_exit_code;
    goto cleanup;
net_fail:
    rc = (g_exit_code == EX_OK || g_exit_code == EX_USAGE) ? EX_TEMPFAIL : g_exit_code;
    goto cleanup;

cleanup:
    if (conn.use_tls && ts_ready)
        mbedtls_ssl_close_notify(&ts.ssl);
    if (fd >= 0)
        close(fd);
    if (ts_ready)
        tls_free(&ts);
    sb_free(&raw_in);
    sb_free(&body_in);
    free(lf_in);
    free(wire);
    free(pass);
    free(envelope_from);
    for (size_t i = 0; i < rcpt_count; i++)
        free(rcpts[i]);
    free(rcpts);
    for (size_t i = 0; i < cli.pos_count; i++)
        free(cli.pos_args[i]);
    free(cli.pos_args);
    settings_free(&cli.s);
    free(cli.opt_file);
    free(cli.opt_account);
    free(cli.full_name);
    free(cli.body);
    free(cli.body_file);
    free(cli.subject);
    for (size_t i = 0; i < cli.to_count; i++)
        free(cli.to_args[i]);
    free(cli.to_args);
    message_free(&msg);
    settings_free(&eff);
    config_free(&cfg);
    return rc;
}
