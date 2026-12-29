#pragma once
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

#define PROGRAM_VERSION "0.6.0"
#define DEFAULT_CA_FILE "/etc/ssl/certs/ca-certificates.crt"
#ifndef SYSTEM_CONFIG_FILE
#define SYSTEM_CONFIG_FILE "/etc/mbsmtprc"
#endif
#define MAX_ATTACHMENTS 16
#define MAX_RECIPIENTS 1024
#define MAX_HEADERS_SIZE (256 * 1024)
#define SMTP_MAX_LINE 8192
#define SMTP_MAX_REPLY (64 * 1024)
#define MAX_PASSWORD_LEN 65536
#define MAX_MESSAGE_SIZE (32 * 1024 * 1024)
#define MAX_TIMEOUT_SEC 86400

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} strbuf;

typedef struct {
    int status;
    int fd;
    bool check;
    const char *stage;
    int64_t stage_start;
    bool use_tls;
    int io_timeout_ms;
    int64_t deadline_ms;
    mbedtls_ssl_context *ssl;
    unsigned char rbuf[8192];
    size_t rstart;
    size_t rend;
} connection;

typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
} tls_session;

enum { AUTH_OFF = 0, AUTH_AUTO = 1, AUTH_PLAIN = 2, AUTH_LOGIN = 3 };

typedef struct {
    char *host;
    char *port;
    char *domain;
    char *tls_trust_file;
    char *tls_host_override;
    long timeout_sec;
    long session_timeout;
    bool allow_insecure_auth;
    bool submission_port;
    long max_size;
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
    M_PASSSTDIN = 1ULL << 15,
    M_INSECURE = 1ULL << 16,
    M_SIZE = 1ULL << 17,
    M_SESSION_TIMEOUT = 1ULL << 18
};

#define PW_MASK (M_PASSWORD | M_PASSEVAL | M_PASSFILE | M_PASSSTDIN)

enum { MODE_AUTO = 0, MODE_SENDMAIL = 1, MODE_COMPOSE = 2 };

typedef struct {
    char *name;
    strbuf raw;   /* original physical lines, CRLF-terminated */
    strbuf value; /* unfolded trimmed value */
    bool is_bcc;
} header_field;

typedef struct {
    char **items;
    size_t count;
    uint16_t *slots; /* optional hash index, 1-based offsets into items */
} address_list;

typedef struct multipart multipart;
typedef struct message_input message_input;

typedef struct {
    header_field *items;
    size_t count;
    message_input *input;
    multipart *mixed;
    address_list recipients;
    char *sender;
    char *headers;
} message_t;

typedef struct {
    settings_t s;               /* CLI option overrides */
    uint64_t mask;              /* bits in s set on CLI */
    unsigned int password_mask; /* bitmask of password-source options on CLI */
    char *opt_file;
    char *opt_account;
    char *full_name;
    bool read_recipients;
    bool read_envelope_from;
    bool check;
    bool pretend;
    bool verbose;
    char **pos_args;
    size_t pos_count;
    int mode_arg; /* MODE_AUTO, MODE_SENDMAIL, or MODE_COMPOSE */

    const char *attachments[MAX_ATTACHMENTS]; /* borrowed from argv */
    size_t attachment_count;
    bool has_body;
    char *body;
    bool has_body_file;
    char *body_file;
    char *subject;
    char **to_args;
    size_t to_count;
} cli_opts;

/* common.c */
void *xmalloc(size_t size);
void *xrealloc(void *ptr, size_t size);
char *xstrdup(const char *s);
void set_str(char **dst, const char *val);
int failf(const char *fmt, ...);
void sb_append_n(strbuf *sb, const char *s, size_t n);
void sb_append(strbuf *sb, const char *s);
void sb_appendf(strbuf *sb, const char *fmt, ...);
void sb_free(strbuf *sb);
char *trim_inplace(char *s);
int64_t now_ms(void);
int random_id(char out[33]);
int wait_fd(int fd, short events, int64_t deadline_ms);
char *b64_encode(const unsigned char *src, size_t len);

/* transport.c */
int transport_write(connection *c, const unsigned char *data, size_t len);
ssize_t transport_read(connection *c);
void check_stage(connection *c, const char *stage);
int tcp_connect(const char *host, const char *port, connection *c);
void tls_free(tls_session *ts);
int enable_tls(connection *c, tls_session *ts, const settings_t *s);
/* cli.c */
int parse_cli(int argc, char **argv, cli_opts *cli);
int select_mode(const char *path, const cli_opts *cli, int *mode);
void cli_free(cli_opts *cli);

/* config.c */
void settings_init(settings_t *s);
void settings_free(settings_t *s);
int apply_setting(settings_t *s, const char *key, const char *val, bool has_arg,
                  uint64_t *field_bit);
const char *security_name(const settings_t *s);
int resolve_settings(const cli_opts *cli, int mode, settings_t *s);
void show_settings(const settings_t *s, int mode);

/* password.c */
int get_password(const settings_t *s, char **pass);

/* address.c */
bool valid_bare_addr(const char *s);
int add_recipients(message_t *m, const char *text);
char *first_header_address(const message_t *m, const char *name);

/* input.c */
int input_open(message_t *m, const char *path, const char *text, size_t limit);
int input_headers(message_input *in, strbuf *headers);
const char *input_chunk(const message_input *in);
int input_next(message_input *in);
void input_free(message_input *in);

/* mime.c */
int mime_prepare(message_t *m, const cli_opts *cli, size_t limit, strbuf *headers);
int mime_finish_headers(message_t *m);
size_t mime_body_limit(const multipart *mixed);
int mime_send(connection *c, multipart *mixed, unsigned char *buf, size_t cap, size_t used);
void mime_free(multipart *mixed);

/* message.c */
void message_free(message_t *m);
int header_index(const message_t *m, const char *name);
int prepare_message(const cli_opts *cli, const settings_t *s, int mode, message_t *m);

/* smtp.c */
int smtp_run(const settings_t *s, const cli_opts *cli, const message_t *m, const char *pass);
