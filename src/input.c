#include "mbsmtp.h"

#include <sys/stat.h>

/* One pass over stdin, a named file or the CLI body. Count original bytes,
 * even when CRLF becomes a single LF or headers span multiple reads. */
struct message_input {
    int fd;
    bool owned;
    const char *text;
    size_t remaining;
    size_t consumed;
    off_t initial_size;
    bool after_cr;
    bool eof;
    char buffer[8192 + 1];
    char *chunk;
};

void input_free(message_input *in)
{
    if (!in)
        return;
    if (in->owned)
        close(in->fd);
    free(in);
}

static int too_large(size_t limit)
{
    failf("input exceeds %zu bytes", limit);
    return EX_DATAERR;
}

/* An empty chunk indicates EOF only on success. A split CRLF may consume
 * a whole read without producing a byte, so keep reading in that case. */
int input_next(message_input *in)
{
    if (in->eof)
        return EX_OK;
    for (;;) {
        size_t cap = sizeof(in->buffer) - 1;
        if (cap > in->remaining)
            cap = in->remaining + 1;
        ssize_t n;
        if (in->text) {
            n = (ssize_t)strnlen(in->text, cap);
            memcpy(in->buffer, in->text, n);
            in->text += n;
        } else {
            do {
                n = read(in->fd, in->buffer, cap);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                failf("message read failed: %s", strerror(errno));
                return EX_IOERR;
            }
        }
        if ((size_t)n > in->remaining)
            return too_large(in->consumed + in->remaining);
        in->remaining -= (size_t)n;
        in->consumed += (size_t)n;
        in->eof = n == 0;
        if (in->eof && in->initial_size > 0) {
            /* sysfs may report a nominal length. Check for actual shrinkage. */
            struct stat st;
            if (fstat(in->fd, &st) < 0 || st.st_size < in->initial_size) {
                failf("input file shrank or became unavailable while reading");
                return EX_IOERR;
            }
        }

        size_t out = 0;
        for (ssize_t i = 0; i < n; i++) {
            char ch = in->buffer[i];
            if (!ch) {
                failf("message contains NUL bytes");
                return EX_DATAERR;
            }
            bool skip = in->after_cr && ch == '\n';
            in->after_cr = ch == '\r';
            if (!skip)
                in->buffer[out++] = in->after_cr ? '\n' : ch;
        }
        in->buffer[out] = '\0';
        in->chunk = in->buffer;
        if (out || !n)
            return EX_OK;
    }
}

const char *input_chunk(const message_input *in)
{
    return in->chunk;
}

int input_open(message_t *m, const char *path, const char *text, size_t limit)
{
    message_input *in = xmalloc(sizeof(*in));
    *in = (message_input){.fd = STDIN_FILENO, .text = text, .remaining = limit};
    m->input = in;
    if (text) {
        if (strlen(text) > limit)
            return too_large(limit);
    } else if (path && strcmp(path, "-")) {
        in->fd = open(path, O_RDONLY | O_CLOEXEC);
        if (in->fd < 0) {
            failf("cannot open %s: %s", path, strerror(errno));
            return EX_NOINPUT;
        }
        in->owned = true;
    }
    struct stat st;
    if (!text && fstat(in->fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        off_t start = lseek(in->fd, 0, SEEK_CUR);
        if (start >= 0 && st.st_size > start && (uintmax_t)(st.st_size - start) > limit)
            return too_large(limit);
        in->initial_size = st.st_size;
    }
    return input_next(in);
}

/* Keep only the bounded RFC 5322 header section. Leave the first body
 * bytes in the current chunk so pipes never need to seek or be replayed. */
int input_headers(message_input *in, strbuf *headers)
{
    bool line_start = true;
    sb_append(headers, "");
    while (*in->chunk) {
        const char *begin = in->chunk;
        while (*in->chunk) {
            bool newline = *in->chunk++ == '\n';
            if (newline && line_start) {
                size_t n = (size_t)(in->chunk - begin - 1);
                if (n > MAX_HEADERS_SIZE - headers->len)
                    return too_large(MAX_HEADERS_SIZE);
                sb_append_n(headers, begin, n);
                return EX_OK;
            }
            line_start = newline;
        }
        size_t n = (size_t)(in->chunk - begin);
        if (n > MAX_HEADERS_SIZE - headers->len)
            return too_large(MAX_HEADERS_SIZE);
        sb_append_n(headers, begin, n);
        int rc = input_next(in);
        if (rc)
            return rc;
    }
    return EX_OK;
}
