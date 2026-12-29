#include "mbsmtp.h"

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

int transport_write(connection *c, const unsigned char *data, size_t len)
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

ssize_t transport_read(connection *c)
{
    c->rstart = c->rend = 0;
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

void check_stage(connection *c, const char *next)
{
    if (!c->check)
        return;
    int64_t now = now_ms();
    if (c->stage) {
        printf("[OK] %s (%lld ms)\n", c->stage, (long long)(now - c->stage_start));
        fflush(stdout);
    }
    c->stage = next;
    c->stage_start = now;
}

int tcp_connect(const char *host, const char *port, connection *c)
{
    check_stage(c, "DNS resolution");
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0) {
        return failf("cannot resolve '%s': %s", host, gai_strerror(gai));
    }

    check_stage(c, "TCP connection");
    int64_t deadline = now_ms() + c->io_timeout_ms;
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
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            saved_errno = errno;
            close(fd);
            fd = -1;
            continue;
        }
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
        return failf("cannot connect to %s:%s: %s", host, port, strerror(saved_errno));
    }
    return fd;
}

static int tls_init(tls_session *ts, connection *c, const char *ca_file, bool certcheck)
{
    mbedtls_ssl_init(&ts->ssl);
    mbedtls_ssl_config_init(&ts->conf);
    mbedtls_x509_crt_init(&ts->cacert);

    int ret = certcheck ? mbedtls_x509_crt_parse_file(&ts->cacert, ca_file) : 0;
    if (ret < 0) {
        print_mbed_error("loading CA certificates", ret);
        failf("cannot load CA bundle '%s'", ca_file);
        c->status = EX_CONFIG;
        return -1;
    }
    ret = mbedtls_ssl_config_defaults(&ts->conf, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        print_mbed_error("TLS config", ret);
        c->status = EX_UNAVAILABLE;
        return -1;
    }
    mbedtls_ssl_conf_ca_chain(&ts->conf, &ts->cacert, NULL);
    mbedtls_ssl_conf_authmode(&ts->conf,
                              certcheck ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE);
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ssl_conf_rng(&ts->conf, mbedtls_psa_get_random, NULL);
#endif
    ret = mbedtls_ssl_setup(&ts->ssl, &ts->conf);
    if (ret != 0) {
        print_mbed_error("TLS setup", ret);
        c->status = EX_UNAVAILABLE;
        return -1;
    }
    mbedtls_ssl_set_bio(&ts->ssl, c, tls_bio_send, tls_bio_recv, NULL);
    return 0;
}

void tls_free(tls_session *ts)
{
    mbedtls_x509_crt_free(&ts->cacert);
    mbedtls_ssl_config_free(&ts->conf);
    mbedtls_ssl_free(&ts->ssl);
}

static int tls_handshake(connection *c, tls_session *ts, const char *host, bool certcheck)
{
    int ret;
    ret = mbedtls_ssl_set_hostname(&ts->ssl, host);
    if (ret != 0) {
        print_mbed_error("setting TLS hostname", ret);
        c->status = EX_UNAVAILABLE;
        return -1;
    }
    c->deadline_ms = now_ms() + c->io_timeout_ms;
    while ((ret = mbedtls_ssl_handshake(&ts->ssl)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_ms() >= c->deadline_ms) {
                failf("TLS handshake timed out");
                c->status = EX_TEMPFAIL;
                return -1;
            }
            continue;
        }
        print_mbed_error("TLS handshake", ret);
        c->status = (ret == MBEDTLS_ERR_SSL_TIMEOUT) ? EX_TEMPFAIL : EX_UNAVAILABLE;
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
            c->status = EX_UNAVAILABLE;
            return -1;
        }
    }
    return 0;
}

int enable_tls(connection *c, tls_session *ts, const settings_t *s)
{
    const char *ca = s->tls_trust_file && strcmp(s->tls_trust_file, "system") ? s->tls_trust_file
                                                                              : DEFAULT_CA_FILE;
    const char *name = s->tls_host_override ? s->tls_host_override : s->host;
    if (psa_crypto_init() != PSA_SUCCESS) {
        c->status = EX_UNAVAILABLE;
        return failf("failed to initialize mbedTLS PSA crypto");
    }
    if (tls_init(ts, c, ca, s->tls_certcheck) < 0 ||
        tls_handshake(c, ts, name, s->tls_certcheck) < 0) {
        tls_free(ts);
        return -1;
    }
    c->ssl = &ts->ssl;
    c->use_tls = true;
    return 0;
}
