#include "mbsmtp.h"
#include <sys/stat.h>

typedef struct {
    FILE *fp;
    size_t bytes;
    strbuf header;
} attachment;

struct multipart {
    char boundary[48];
    char end[56];
    size_t count;
    size_t remaining;
    attachment parts[];
};

void mime_free(multipart *mixed)
{
    if (!mixed)
        return;
    for (size_t i = 0; i < mixed->count; i++) {
        fclose(mixed->parts[i].fp);
        sb_free(&mixed->parts[i].header);
    }
    free(mixed);
}

static const char *media_type(const char *name)
{
    static const struct {
        const char *ext, *type;
    } types[] = {
        {"txt", "text/plain"},       {"log", "text/plain"},        {"csv", "text/csv"},
        {"html", "text/html"},       {"json", "application/json"}, {"pdf", "application/pdf"},
        {"png", "image/png"},        {"jpg", "image/jpeg"},        {"jpeg", "image/jpeg"},
        {"gif", "image/gif"},        {"zip", "application/zip"},   {"gz", "application/gzip"},
        {"tar", "application/x-tar"}};
    const char *dot = strrchr(name, '.');
    if (dot)
        for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
            if (!strcasecmp(dot + 1, types[i].ext))
                return types[i].type;
    return "application/octet-stream";
}

/* RFC 2231 extended parameters. Fold long names only between encoded bytes. */
static void append_filename(strbuf *header, const char *name)
{
    bool simple = strlen(name) <= 60;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++)
        if (*p >= 127 || *p == '"' || *p == '\\')
            simple = false;
    if (simple) {
        sb_appendf(header, ";\r\n filename=\"%s\"", name);
        return;
    }
    size_t len = strlen(name);
    for (size_t i = 0; i < len; i++) {
        if (i % 16 == 0) {
            if (len <= 16)
                sb_append(header, ";\r\n filename*=");
            else
                sb_appendf(header, ";\r\n filename*%zu*=", i / 16);
            if (!i)
                sb_append(header, "UTF-8''");
        }
        sb_appendf(header, "%%%02X", (unsigned)(unsigned char)name[i]);
    }
}

static int reserve_bytes(multipart *mixed, size_t n)
{
    if (n > mixed->remaining) {
        failf("encoded multipart message exceeds max_size");
        return EX_DATAERR;
    }
    mixed->remaining -= n;
    return EX_OK;
}

static int add_part(multipart *mixed, const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p < 32 || *p == 127) {
            failf("control character in attachment filename");
            return EX_DATAERR;
        }
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        failf("cannot open attachment '%s': %s", path, strerror(errno));
        return EX_NOINPUT;
    }
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        failf("attachment must be a regular file: %s", path);
        return EX_NOINPUT;
    }
    if ((uintmax_t)st.st_size > mixed->remaining) {
        close(fd);
        failf("attachment exceeds max_size: %s", path);
        return EX_DATAERR;
    }
    attachment *part = &mixed->parts[mixed->count];
    part->fp = fdopen(fd, "rb");
    if (!part->fp) {
        close(fd);
        failf("cannot read attachment: %s", path);
        return EX_IOERR;
    }
    mixed->count++;
    part->bytes = (size_t)st.st_size;
    sb_appendf(&part->header,
               "\r\n--%s\r\nContent-Type: %s\r\n"
               "Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment",
               mixed->boundary, media_type(name));
    append_filename(&part->header, name);
    sb_append(&part->header, "\r\n\r\n");
    /* 57 input bytes per 76-character line. The next delimiter supplies
     * the final CRLF, even for an empty attachment. */
    size_t encoded = 4 * ((part->bytes + 2) / 3);
    if (encoded)
        encoded += 2 * ((encoded - 1) / 76);
    return reserve_bytes(mixed, part->header.len + encoded);
}

int mime_prepare(message_t *m, const cli_opts *cli, size_t limit, strbuf *headers)
{
    size_t bytes = sizeof(multipart) + cli->attachment_count * sizeof(attachment);
    multipart *mixed = m->mixed = xmalloc(bytes);
    memset(mixed, 0, bytes);
    mixed->remaining = limit;
    char id[33];
    if (random_id(id) < 0)
        return EX_OSERR;
    snprintf(mixed->boundary, sizeof(mixed->boundary), "=_mbsmtp_%s", id);
    snprintf(mixed->end, sizeof(mixed->end), "\r\n--%s--\r\n", mixed->boundary);
    sb_appendf(headers, "Content-Type: multipart/mixed;\n boundary=\"%s\"\n\n", mixed->boundary);
    for (size_t i = 0; i < cli->attachment_count; i++) {
        int rc = add_part(mixed, cli->attachments[i]);
        if (rc)
            return rc;
    }
    return reserve_bytes(mixed, strlen(mixed->end));
}

int mime_finish_headers(message_t *m)
{
    strbuf wire = {0};
    sb_appendf(&wire,
               "%s--%s\r\nContent-Type: text/plain; charset=utf-8\r\n"
               "Content-Transfer-Encoding: 8bit\r\n\r\n",
               m->headers, m->mixed->boundary);
    free(m->headers);
    m->headers = wire.data;
    return reserve_bytes(m->mixed, wire.len);
}

size_t mime_body_limit(const multipart *mixed)
{
    return mixed->remaining;
}

/* Reuse the SMTP output buffer across the body, part boundaries and
 * Base64 lines so a small report can still fit in one TLS write. */
typedef struct {
    connection *conn;
    unsigned char *buf;
    size_t used, cap;
} output;

static int flush(output *out)
{
    int rc = transport_write(out->conn, out->buf, out->used);
    out->used = 0;
    return rc;
}

static int append(output *out, const char *data, size_t len)
{
    if (len > out->cap - out->used && flush(out) < 0)
        return -1;
    if (len > out->cap)
        return transport_write(out->conn, (const unsigned char *)data, len);
    memcpy(out->buf + out->used, data, len);
    out->used += len;
    return 0;
}

static int send_part(output *out, const attachment *part)
{
    if (append(out, part->header.data, part->header.len) < 0)
        return -1;
    unsigned char raw[57];
    size_t left = part->bytes;
    while (left) {
        size_t n = left < sizeof(raw) ? left : sizeof(raw);
        if (fread(raw, 1, n, part->fp) != n)
            goto changed;
        /* 76 encoded bytes plus line ending or library NUL terminator. */
        if (out->cap - out->used < 78 && flush(out) < 0)
            return -1;
        size_t len = 0;
        if (mbedtls_base64_encode(out->buf + out->used, out->cap - out->used, &len, raw, n)) {
            out->conn->status = EX_OSERR;
            return failf("attachment Base64 encoding failed");
        }
        out->used += len;
        left -= n;
        if (left) {
            out->buf[out->used++] = '\r';
            out->buf[out->used++] = '\n';
        }
    }
    if (fgetc(part->fp) != EOF || ferror(part->fp))
        goto changed;
    return 0;
changed:
    out->conn->status = EX_IOERR;
    return failf("attachment changed size or could not be read");
}

int mime_send(connection *c, multipart *mixed, unsigned char *buf, size_t cap, size_t used)
{
    output out = {c, buf, used, cap};
    for (size_t i = 0; i < mixed->count; i++)
        if (send_part(&out, &mixed->parts[i]) < 0)
            return -1;
    if (append(&out, mixed->end, strlen(mixed->end)) < 0 || append(&out, ".\r\n", 3) < 0)
        return -1;
    return flush(&out);
}
