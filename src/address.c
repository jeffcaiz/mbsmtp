#include "mbsmtp.h"

bool valid_bare_addr(const char *s)
{
    if (!s || !*s || strlen(s) > 254)
        return false;
    const char *at = strchr(s, '@');
    const char *end = at ? at : s + strlen(s);
    if (end == s || s[0] == '.' || end[-1] == '.' || strstr(s, ".."))
        return false;
    for (const char *p = s; p < end; p++)
        if (!isalnum((unsigned char)*p) && !strchr(".!#$%&'*+-/=?^_`{|}~", *p))
            return false;
    if (!at)
        return true; /* local mailbox */
    const char *label = at + 1;
    for (const char *p = label;; p++) {
        if (!*p || *p == '.') {
            if (p == label || p - label > 63 || *label == '-' || p[-1] == '-')
                return false;
            if (!*p)
                return true;
            label = p + 1;
        } else if (!isalnum((unsigned char)*p) && *p != '-')
            return false;
    }
}

/* Small lists use a linear scan. Larger lists keep their wire order and
 * use a bounded open-addressed index with a maximum load factor of 1/2. */
static uint16_t *address_slot(address_list *list, const char *addr)
{
    unsigned hash = 5381;
    for (const unsigned char *p = (const unsigned char *)addr; *p; p++)
        hash = hash * 33 + *p;
    size_t capacity = 2 * MAX_RECIPIENTS;
    size_t i = hash % capacity;
    while (list->slots[i] && strcmp(list->items[list->slots[i] - 1], addr))
        i = (i + 1) % capacity;
    return &list->slots[i];
}

static int add_address(address_list *list, const char *addr)
{
    if (!valid_bare_addr(addr))
        return -1;
    if (list->count == 16 && !list->slots) {
        size_t bytes = 2 * MAX_RECIPIENTS * sizeof(*list->slots);
        list->slots = xmalloc(bytes);
        memset(list->slots, 0, bytes);
        for (size_t i = 0; i < list->count; i++)
            *address_slot(list, list->items[i]) = (uint16_t)(i + 1);
    }
    uint16_t *slot = NULL;
    if (list->slots) {
        slot = address_slot(list, addr);
        if (*slot)
            return 0;
    } else {
        for (size_t i = 0; i < list->count; i++)
            if (!strcmp(list->items[i], addr))
                return 0;
    }
    if (list->count >= MAX_RECIPIENTS)
        return failf("too many recipients (limit %d)", MAX_RECIPIENTS);
    if (list->count % 16 == 0)
        list->items = xrealloc(list->items, (list->count + 16) * sizeof(*list->items));
    list->items[list->count++] = xstrdup(addr);
    if (slot)
        *slot = (uint16_t)list->count;
    return 0;
}

/* Parse a conservative mailbox subset. Only unquoted angle brackets select
 * the mailbox. Never accept a partial list on a syntax error. */
static int parse_addr_list(const char *s, address_list *list)
{
    strbuf part = {0};
    bool quoted = false, inside = false, closed = false, escape = false;
    unsigned depth = 0;
    int rc = -1;
    for (const char *p = s;; p++) {
        char ch = *p;
        if (!ch && (escape || quoted || depth || inside))
            break;
        if (escape) {
            escape = false;
            continue;
        }
        if (ch == '\\' && (quoted || depth)) {
            escape = true;
            continue;
        }
        if (depth) {
            if (ch == '(')
                depth++;
            if (ch == ')')
                depth--;
            continue;
        }
        if (quoted) {
            if (ch == '"')
                quoted = false;
            continue;
        }
        if (ch == '(') {
            depth++;
            sb_append(&part, " ");
            continue;
        }
        if (inside && ch == ',')
            break;
        if (!ch || ch == ',') {
            char *addr = part.data ? trim_inplace(part.data) : NULL;
            if (addr && *addr) {
                if (add_address(list, addr) < 0)
                    break;
            } else if (closed)
                break;
            if (!ch) {
                rc = 0;
                break;
            }
            sb_free(&part);
            closed = false;
            continue;
        }
        if (closed) {
            if (!isspace((unsigned char)ch))
                break;
            continue;
        }
        if (ch == '"') {
            if (inside)
                break;
            quoted = true;
            sb_append(&part, "\""); /* quoted display name cannot be a bare address */
        } else if (ch == '<') {
            if (inside || (part.data && strchr(part.data, '@')))
                break;
            sb_free(&part);
            inside = true;
        } else if (ch == '>') {
            if (!inside)
                break;
            inside = false;
            closed = true;
        } else if (ch == ')' || ch == '\\')
            break;
        else
            sb_append_n(&part, p, 1);
    }
    sb_free(&part);
    return rc;
}

int add_recipients(message_t *m, const char *text)
{
    return parse_addr_list(text, &m->recipients);
}

char *first_header_address(const message_t *m, const char *name)
{
    int idx = header_index(m, name);
    if (idx < 0)
        return NULL;
    address_list list = {0};
    char *first = NULL;
    if (parse_addr_list(m->items[idx].value.data, &list) == 0 && list.count)
        first = list.items[0];
    for (size_t i = first ? 1 : 0; i < list.count; i++)
        free(list.items[i]);
    free(list.items);
    free(list.slots);
    return first;
}
