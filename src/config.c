#include "mbsmtp.h"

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

void settings_init(settings_t *s)
{
    memset(s, 0, sizeof(*s));
    s->timeout_sec = 30;
    s->max_size = MAX_MESSAGE_SIZE;
    s->tls_on = false;
    s->tls_starttls = true;
    s->tls_certcheck = true;
    s->auth = AUTH_OFF;
}

void settings_free(settings_t *s)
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
    dst->session_timeout = src->session_timeout;
    dst->allow_insecure_auth = src->allow_insecure_auth;
    dst->submission_port = src->submission_port;
    dst->max_size = src->max_size;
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
    if (mask & M_HOST)
        set_str(&dst->host, src->host);
    if (mask & M_PORT)
        set_str(&dst->port, src->port);
    if (mask & M_DOMAIN)
        set_str(&dst->domain, src->domain);
    if (mask & M_TRUST)
        set_str(&dst->tls_trust_file, src->tls_trust_file);
    if (mask & M_HOST_OVERRIDE)
        set_str(&dst->tls_host_override, src->tls_host_override);
    if (mask & M_SESSION_TIMEOUT)
        dst->session_timeout = src->session_timeout;
    if (mask & M_TIMEOUT)
        dst->timeout_sec = src->timeout_sec;
    if (mask & M_INSECURE)
        dst->allow_insecure_auth = src->allow_insecure_auth;
    if (mask & M_SIZE)
        dst->max_size = src->max_size;
    if (mask & (M_TLS | M_TLS_STARTTLS))
        dst->submission_port = src->submission_port;
    if (mask & M_TLS)
        dst->tls_on = src->tls_on;
    if (mask & M_TLS_STARTTLS)
        dst->tls_starttls = src->tls_starttls;
    if (mask & M_CERTCHECK)
        dst->tls_certcheck = src->tls_certcheck;
    if (mask & M_AUTH) {
        dst->auth = src->auth;
        dst->auth_explicit = src->auth_explicit;
    }
    if (mask & M_USER)
        set_str(&dst->user, src->user);
    if (mask & PW_MASK) {
        set_str(&dst->password, NULL);
        set_str(&dst->passwordeval, NULL);
        set_str(&dst->password_file, NULL);
        dst->password_stdin = false;
        if (mask & M_PASSWORD)
            set_str(&dst->password, src->password);
        if (mask & M_PASSEVAL)
            set_str(&dst->passwordeval, src->passwordeval);
        if (mask & M_PASSFILE)
            set_str(&dst->password_file, src->password_file);
        if (mask & M_PASSSTDIN)
            dst->password_stdin = src->password_stdin;
    }
    if (mask & M_FROM)
        set_str(&dst->from, src->from);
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

int apply_setting(settings_t *s, const char *key, const char *val, bool has_arg,
                  uint64_t *field_bit)
{
    uint64_t bit = 0;
    int rc = 0;
    char portbuf[16];
    long lval = 0;

    if (strcmp(key, "host") == 0) {
        if (!has_arg || !*val)
            return -1;
        set_str(&s->host, val);
        bit = M_HOST;
    } else if (strcmp(key, "port") == 0) {
        if (parse_port(val, portbuf, sizeof(portbuf)) < 0)
            return -1;
        set_str(&s->port, portbuf);
        bit = M_PORT;
    } else if (strcmp(key, "domain") == 0) {
        if (!has_arg || !*val)
            return -1;
        for (const char *p = val; *p; p++) {
            if (isspace((unsigned char)*p) || (unsigned char)*p < 32)
                return -1;
        }
        set_str(&s->domain, val);
        bit = M_DOMAIN;
    } else if (strcmp(key, "tls_trust_file") == 0) {
        set_str(&s->tls_trust_file, (has_arg && *val) ? val : NULL);
        bit = M_TRUST;
    } else if (strcmp(key, "tls_host_override") == 0) {
        set_str(&s->tls_host_override, (has_arg && *val) ? val : NULL);
        bit = M_HOST_OVERRIDE;
    } else if (!strcmp(key, "session_timeout")) {
        if (!has_arg || parse_positive_long(val, 0, MAX_TIMEOUT_SEC, &s->session_timeout) < 0)
            return -1;
        bit = M_SESSION_TIMEOUT;
    } else if (strcmp(key, "timeout") == 0) {
        if (has_arg && val && strcmp(val, "off") == 0) {
            failf("timeout 'off' is not supported (use 1-%d seconds)", MAX_TIMEOUT_SEC);
            return -1;
        }
        if (parse_positive_long(val, 1, MAX_TIMEOUT_SEC, &lval) < 0)
            return -1;
        s->timeout_sec = lval;
        bit = M_TIMEOUT;
    } else if (!strcmp(key, "security")) {
        if (!has_arg || (strcmp(val, "plain") && strcmp(val, "tls") && strcmp(val, "starttls")))
            return -1;
        s->tls_on = strcmp(val, "plain") != 0;
        s->submission_port = s->tls_starttls = !strcmp(val, "starttls");
        bit = M_TLS | M_TLS_STARTTLS;
    } else if (!strcmp(key, "allow_insecure_auth")) {
        if (parse_bool_value(val, has_arg, &s->allow_insecure_auth) < 0)
            return -1;
        bit = M_INSECURE;
    } else if (!strcmp(key, "max_size")) {
        if (!has_arg || parse_positive_long(val, 1, MAX_MESSAGE_SIZE, &s->max_size) < 0)
            return -1;
        bit = M_SIZE;
    } else if (strcmp(key, "tls") == 0) {
        s->submission_port = false;
        if (parse_bool_value(val, has_arg, &s->tls_on) < 0)
            return -1;
        bit = M_TLS;
    } else if (strcmp(key, "tls_starttls") == 0) {
        if (parse_bool_value(val, has_arg, &s->tls_starttls) < 0)
            return -1;
        s->submission_port = false;
        bit = M_TLS_STARTTLS;
    } else if (strcmp(key, "tls_certcheck") == 0) {
        if (parse_bool_value(val, has_arg, &s->tls_certcheck) < 0)
            return -1;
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
            if (arg[i] == '\\' && i + 1 < len - 1 && (arg[i + 1] == '"' || arg[i + 1] == '\\'))
                i++;
            out[j++] = arg[i];
        }
        out[j] = '\0';
        return out;
    }
    return xstrdup(arg);
}

static int load_config_file(const char *path, config_t *cfg, bool must_exist, bool pretend)
{
    int cur_idx = 0;
    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (!must_exist && errno == ENOENT)
            return 0;
        int code = errno == ENOENT ? EX_NOINPUT : EX_CONFIG;
        failf("cannot open config file '%s': %s", path, strerror(errno));
        return code;
    }
    if (pretend)
        printf("config %s\n", path);

    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    int lineno = 0;
    int rc = 0;

    while ((nread = getline(&line, &cap, fp)) >= 0) {
        lineno++;
        if (memchr(line, 0, nread)) {
            rc = failf("%s:%d: NUL byte", path, lineno);
            break;
        }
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
            cur_idx = -1;
            free(unquoted);
            continue;
        }
        if (strcmp(key, "account") == 0) {
            if (!has_arg || !arg || !*arg) {
                free(unquoted);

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
                int pidx = find_account(cfg, parent_name);
                if (comma || pidx < 0 || !cfg->items[pidx].touched ||
                    !strcmp(trim_inplace(spec), parent_name)) {
                    rc = failf("%s:%d: expected one existing parent account, got '%s'", path,
                               lineno, parent_name);
                    free(spec);
                    free(unquoted);
                    break;
                }
                base = &cfg->items[pidx].s;
            }
            char *name = trim_inplace(spec);
            if (!*name) {
                free(spec);
                free(unquoted);

                failf("%s:%d: invalid account name", path, lineno);
                rc = -1;
                break;
            }
            settings_t base_copy;
            settings_init(&base_copy);
            settings_copy(&base_copy, base);
            int existing = find_account(cfg, name);
            int idx = get_or_add_account(cfg, name, &base_copy);
            if (existing >= 0 && (colon || !cfg->items[idx].touched))
                settings_copy(&cfg->items[idx].s, &base_copy);
            settings_free(&base_copy);
            cfg->items[idx].touched = true;
            cur_idx = idx;
            free(spec);
            free(unquoted);
            continue;
        }

        /* A file starting with bare options extends the implicit default,
         * including defaults supplied by a preceding system file. */
        if (cur_idx == 0 && !cfg->items[0].touched)
            settings_copy(&cfg->items[0].s, &cfg->defaults);
        settings_t *target = (cur_idx < 0) ? &cfg->defaults : &cfg->items[cur_idx].s;
        int r = apply_setting(target, key, arg ? arg : "", has_arg, NULL);
        free(unquoted);
        if (r != 0) {
            if (r == 1)
                failf("%s:%d: unsupported config command '%s'", path, lineno, key);
            else
                failf("%s:%d: invalid or unsupported value for '%s'", path, lineno, key);
            rc = -1;
            break;
        }
        if (cur_idx >= 0)
            cfg->items[cur_idx].touched = true;
    }

    if (!rc && (ferror(fp) || !feof(fp)))
        rc = failf("cannot read config %s: %s", path, strerror(errno));
    free(line);
    fclose(fp);
    return rc ? EX_CONFIG : EX_OK;
}

static int choose_account(config_t *cfg, const cli_opts *cli, settings_t *s)
{
    if (cli->mask & M_HOST) {
        if (cli->pretend)
            puts("account (direct)\nconfig (bypassed)");
        return 0;
    }
    int rc = load_config_file(SYSTEM_CONFIG_FILE, cfg, false, cli->pretend);
    if (rc)
        return rc;
    const char *home = getenv("HOME");
    if (cli->opt_file)
        rc = load_config_file(cli->opt_file, cfg, true, cli->pretend);
    else if (home && *home) {
        strbuf path = {0};
        sb_appendf(&path, "%s/.msmtprc", home);
        rc = load_config_file(path.data, cfg, false, cli->pretend);
        sb_free(&path);
    }
    if (rc)
        return rc;
    if (!cfg->items[0].touched)
        settings_copy(&cfg->items[0].s, &cfg->defaults);
    int idx = 0;
    if (cli->opt_account) {
        idx = find_account(cfg, cli->opt_account);
        if (idx < 0) {
            failf("unknown account '%s'", cli->opt_account);
            return EX_CONFIG;
        }
    } else if (cli->s.from) {
        for (size_t i = 0; i < cfg->count; i++) {
            const char *from = cfg->items[i].s.from;
            if (from && !strcmp(from, cli->s.from)) {
                idx = i;
                break;
            }
        }
    }
    if (cli->pretend || cli->check)
        printf("account %s\n", cfg->items[idx].name);
    settings_copy(s, &cfg->items[idx].s);
    return 0;
}

const char *security_name(const settings_t *s)
{
    return !s->tls_on ? "plain" : s->tls_starttls ? "starttls" : "tls";
}

int resolve_settings(const cli_opts *cli, int mode, settings_t *s)
{
    config_t cfg;
    config_init(&cfg);
    get_or_add_account(&cfg, "default", &cfg.defaults);
    int rc = choose_account(&cfg, cli, s);
    config_free(&cfg);
    if (rc)
        return rc;
    overlay_settings(s, &cli->s, cli->mask);
    if (!s->host && !cli->opt_account && getenv("SMTPSERVER")) {
        set_str(&s->host, getenv("SMTPSERVER"));
        if (cli->pretend)
            puts("host_source SMTPSERVER");
    }
    if (!s->host || !*s->host) {
        failf("no SMTP host configured (use --host or set host in " SYSTEM_CONFIG_FILE ")");
        return EX_CONFIG;
    }
    size_t n = strlen(s->host);
    if (n > 2 && s->host[0] == '[' && s->host[n - 1] == ']') {
        memmove(s->host, s->host + 1, n - 2);
        s->host[n - 2] = 0;
    }
    if (!s->port)
        set_str(&s->port, !s->tls_on           ? "25"
                          : !s->tls_starttls   ? "465"
                          : s->submission_port ? "587"
                                               : "25");
    if (!s->domain)
        set_str(&s->domain, "localhost");
    if (!s->auth_explicit && s->user)
        s->auth = AUTH_AUTO;
    if (s->auth != AUTH_OFF) {
        if (!s->user || !*s->user) {
            failf("authentication enabled but no user specified");
            return EX_CONFIG;
        }
        if (!cli->check && s->password_stdin &&
            (mode == MODE_SENDMAIL || (cli->body_file && !strcmp(cli->body_file, "-")))) {
            failf("password_stdin conflicts with message input");
            return EX_CONFIG;
        }
        if (!s->tls_on && !s->allow_insecure_auth && !cli->pretend) {
            failf("refusing plaintext authentication: use --security=starttls or --security=tls "
                  "(override: --allow-insecure-auth)");
            return EX_CONFIG;
        }
    }
    return 0;
}

void show_settings(const settings_t *s, int mode)
{
    const char *src = s->password         ? "password"
                      : s->password_file  ? "file"
                      : s->passwordeval   ? "passwordeval"
                      : s->password_stdin ? "stdin"
                      : s->auth           ? "tty"
                                          : "none";
    printf("security %s\npassword_source %s\nmax_size %ld\n", security_name(s), src, s->max_size);
    if (!s->tls_on && s->auth)
        puts(s->allow_insecure_auth ? "warning plaintext authentication enabled"
                                    : "warning plaintext authentication blocked");
    if (s->tls_on && !s->tls_certcheck)
        puts("warning certificate verification disabled");
    printf("host %s\nport %s\ntls %s\ntls_starttls %s\n", s->host, s->port,
           s->tls_on ? "on" : "off", s->tls_starttls ? "on" : "off");
    printf("session_timeout %ld\n", s->session_timeout);
    printf("tls_trust_file %s\ntls_certcheck %s\ntimeout %ld\ndomain %s\n",
           s->tls_trust_file ? s->tls_trust_file : "system", s->tls_certcheck ? "on" : "off",
           s->timeout_sec, s->domain);
    const char *auth_name = s->auth == AUTH_AUTO    ? "on"
                            : s->auth == AUTH_PLAIN ? "plain"
                            : s->auth == AUTH_LOGIN ? "login"
                                                    : "off";
    printf("mode %s\n", mode == MODE_COMPOSE ? "compose" : "sendmail");
    printf("auth %s\nuser %s\npassword %s\nfrom %s\n", auth_name, s->user ? s->user : "(unset)",
           (s->password || s->passwordeval || s->password_file || s->password_stdin) ? "*"
                                                                                     : "(unset)",
           s->from ? s->from : "(unset)");
}
