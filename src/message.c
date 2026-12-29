#include "mbsmtp.h"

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

void message_free(message_t *m)
{
    for (size_t i = 0; i < m->count; i++) {
        free(m->items[i].name);
        sb_free(&m->items[i].raw);
        sb_free(&m->items[i].value);
    }
    free(m->items);
    input_free(m->input);
    mime_free(m->mixed);
    free(m->sender);
    free(m->headers);
    for (size_t i = 0; i < m->recipients.count; i++)
        free(m->recipients.items[i]);
    free(m->recipients.items);
    free(m->recipients.slots);
    memset(m, 0, sizeof(*m));
}

static int parse_headers(const char *data, message_t *m)
{
    size_t len = strlen(data);
    size_t pos = 0;

    while (pos < len) {
        const char *nl = memchr(data + pos, '\n', len - pos);
        size_t line_end = nl ? (size_t)(nl - data) : len;
        size_t llen = line_end - pos;
        const char *line = data + pos;

        if (line_end > MAX_HEADERS_SIZE)
            return failf("message headers too large");
        if (llen == 0)
            break;
        if (line[0] == ' ' || line[0] == '\t') {
            if (m->count == 0) {
                failf("header continuation line without a preceding header");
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
                if (h->value.len)
                    sb_append(&h->value, " ");
                sb_append(&h->value, t);
            }
            free(tmp);
        } else {
            if (m->count >= 1024)
                return failf("too many message headers");
            const char *colon = memchr(line, ':', llen);
            if (!colon || colon == line) {
                failf("malformed header line: %.*s", (int)(llen > 120 ? 120 : llen), line);
                return -1;
            }
            size_t namelen = (size_t)(colon - line);
            for (size_t k = 0; k < namelen; k++) {
                unsigned char ch = (unsigned char)line[k];
                if (ch <= 32 || ch >= 127) {
                    failf("invalid header name characters");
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
            sb_append(&h->value, trim_inplace(tmp));
            free(tmp);
            m->count++;
        }
        pos = nl ? line_end + 1 : len;
    }
    return 0;
}

int header_index(const message_t *m, const char *name)
{
    for (size_t i = 0; i < m->count; i++) {
        if (strcasecmp(m->items[i].name, name) == 0)
            return (int)i;
    }
    return -1;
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

static char *build_headers(const message_t *m, const char *envelope_from, const char *domain_opt,
                           const char *smtp_host, const char *full_name)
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
        if (m->items[i].raw.data[0] == '.')
            sb_append(&wire, ".");
        sb_append(&wire, m->items[i].raw.data);
    }
    if (!has_date)
        sb_appendf(&wire, "Date: %s\r\n", date);
    if (!has_msgid) {
        const char *id_dom =
            (domain_opt && strcmp(domain_opt, "localhost") != 0) ? domain_opt : NULL;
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

        char id[33];
        if (random_id(id) < 0) {
            sb_free(&wire);
            return NULL;
        }
        sb_appendf(&wire, "Message-ID: <%s@%s>\r\n", id, domain_buf);
    }
    sb_append(&wire, "\r\n");
    return wire.data;
}

static int compose(const cli_opts *cli, message_t *m, size_t limit)
{
    strbuf headers = {0};
    if (cli->subject) {
        char *enc = encode_subject(cli->subject);
        if (!enc)
            return EX_OSERR;
        sb_appendf(&headers, "Subject: %s\n", enc);
        free(enc);
    }
    sb_append(&headers, "To: ");
    for (size_t i = 0; i < m->recipients.count; i++)
        sb_appendf(&headers, "%s%s", i ? ",\n " : "", m->recipients.items[i]);
    int rc = EX_OK;
    sb_append(&headers, "\nMIME-Version: 1.0\n");
    if (cli->attachment_count)
        rc = mime_prepare(m, cli, limit, &headers);
    else
        sb_append(&headers,
                  "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n");
    if (!rc && parse_headers(headers.data, m) < 0)
        rc = EX_DATAERR;
    sb_free(&headers);
    return rc;
}

static int read_message(const cli_opts *cli, message_t *m, size_t limit)
{
    int rc = input_open(m, NULL, NULL, limit);
    if (rc)
        return rc;
    strbuf headers = {0};
    rc = input_headers(m->input, &headers);
    if (!rc && parse_headers(headers.data, m) < 0)
        rc = EX_DATAERR;
    sb_free(&headers);
    if (rc)
        return rc;
    if (cli->read_recipients) {
        for (size_t i = 0; i < m->count; i++) {
            header_field *h = &m->items[i];
            if ((h->is_bcc || !strcasecmp(h->name, "To") || !strcasecmp(h->name, "Cc")) &&
                add_recipients(m, h->value.data) < 0) {
                failf("invalid address list in %s", h->name);
                return EX_DATAERR;
            }
        }
    }
    return 0;
}

int prepare_message(const cli_opts *cli, const settings_t *s, int mode, message_t *m)
{
    for (size_t i = 0; i < cli->to_count; i++)
        if (add_recipients(m, cli->to_args[i]) < 0)
            goto invalid;
    for (size_t i = 0; i < cli->pos_count; i++)
        if (add_recipients(m, cli->pos_args[i]) < 0)
            goto invalid;
    int rc =
        mode == MODE_COMPOSE ? compose(cli, m, s->max_size) : read_message(cli, m, s->max_size);
    if (rc)
        return rc;
    if (!m->recipients.count) {
        failf("no recipients given (pass recipients or use -t)");
        return EX_NOUSER;
    }
    char *from_hdr = first_header_address(m, "From");
    if (!(cli->mask & M_FROM) && !from_hdr &&
        (cli->read_envelope_from || (s->from && strstr(s->from, "%F")))) {
        failf("missing or invalid From header");
        return EX_DATAERR;
    }
    if (cli->mask & M_FROM) {
        set_str(&m->sender, cli->s.from ? cli->s.from : "");
    } else if (cli->read_envelope_from && from_hdr) {
        set_str(&m->sender, from_hdr);
    } else if (s->from && *s->from) {
        m->sender = substitute_from_pattern(s->from, from_hdr);
    } else if (from_hdr) {
        set_str(&m->sender, from_hdr);
    } else if (getenv("EMAIL") && *getenv("EMAIL")) {
        set_str(&m->sender, getenv("EMAIL"));
    } else {
        const char *u = getenv("USER");
        if (!u || !*u)
            u = getenv("LOGNAME");
        if (!u || !*u)
            u = "root";
        strbuf fb = {0};
        sb_appendf(&fb, "%s@%s", u, s->domain);
        m->sender = fb.data;
    }
    free(from_hdr);

    if (m->sender && *m->sender && !valid_bare_addr(m->sender)) {
        failf("invalid envelope sender");
        return EX_NOUSER;
    }
    m->headers = build_headers(m, m->sender, s->domain, s->host, cli->full_name);
    if (!m->headers)
        return EX_OSERR;
    if (mode != MODE_COMPOSE)
        return EX_OK;
    size_t limit = s->max_size;
    if (m->mixed) {
        rc = mime_finish_headers(m);
        if (rc)
            return rc;
        limit = mime_body_limit(m->mixed);
    }
    if (cli->has_body_file)
        return input_open(m, cli->body_file, NULL, limit);
    return input_open(m, NULL, cli->body ? cli->body : "", limit);
invalid:
    failf("invalid recipient address");
    return EX_NOUSER;
}
