#include "mbsmtp.h"

void *xmalloc(size_t size)
{
    void *p = malloc(size ? size : 1);
    if (!p) {
        fprintf(stderr, "mbsmtp: out of memory\n");
        exit(EX_OSERR);
    }
    return p;
}

void *xrealloc(void *ptr, size_t size)
{
    void *p = realloc(ptr, size ? size : 1);
    if (!p) {
        fprintf(stderr, "mbsmtp: out of memory\n");
        exit(EX_OSERR);
    }
    return p;
}

char *xstrdup(const char *s)
{
    char *p = strdup(s ? s : "");
    if (!p) {
        fprintf(stderr, "mbsmtp: out of memory\n");
        exit(EX_OSERR);
    }
    return p;
}

void set_str(char **dst, const char *val)
{
    char *p = val ? xstrdup(val) : NULL;
    free(*dst);
    *dst = p;
}

int failf(const char *fmt, ...)
{
    va_list ap;
    fprintf(stderr, "mbsmtp: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    return -1;
}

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

void sb_append_n(strbuf *sb, const char *s, size_t n)
{
    sb_reserve(sb, n);
    if (n > 0)
        memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void sb_append(strbuf *sb, const char *s)
{
    sb_append_n(sb, s, strlen(s));
}

void sb_appendf(strbuf *sb, const char *fmt, ...)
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

void sb_free(strbuf *sb)
{
    free(sb->data);
    memset(sb, 0, sizeof(*sb));
}

char *trim_inplace(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return s;
}

int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int wait_fd(int fd, short events, int64_t deadline_ms)
{
    for (;;) {
        int64_t rem = deadline_ms - now_ms();
        if (rem <= 0)
            return 0;
        int timeout = rem > INT_MAX ? INT_MAX : (int)rem;
        struct pollfd pfd = {.fd = fd, .events = events, .revents = 0};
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

char *b64_encode(const unsigned char *src, size_t len)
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

int random_id(char out[33])
{
    unsigned char id[16];
    FILE *rng = fopen("/dev/urandom", "rb");
    if (!rng || fread(id, 1, sizeof(id), rng) != sizeof(id)) {
        if (rng)
            fclose(rng);
        return failf("cannot read random bytes");
    }
    fclose(rng);
    for (size_t i = 0; i < sizeof(id); i++)
        snprintf(out + 2 * i, 3, "%02x", (unsigned)id[i]);
    return 0;
}
