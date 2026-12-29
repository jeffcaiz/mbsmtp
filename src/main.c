#include "mbsmtp.h"

static int run(const cli_opts *cli, const char *path, settings_t *s)
{
    int mode;
    if (select_mode(path, cli, &mode) < 0)
        return EX_USAGE;
    int rc = resolve_settings(cli, mode, s);
    if (rc)
        return rc;
    if (cli->pretend) {
        show_settings(s, mode);
        return 0;
    }
    message_t msg = {0};
    char *pass = NULL;
    if (!cli->check)
        rc = prepare_message(cli, s, mode, &msg);
    if (!rc)
        rc = get_password(s, &pass);
    if (!rc)
        rc = smtp_run(s, cli, &msg, pass);
    free(pass);
    message_free(&msg);
    return rc;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    cli_opts cli = {0};
    settings_init(&cli.s);
    settings_t settings;
    settings_init(&settings);
    int parsed = parse_cli(argc, argv, &cli);
    int rc = parsed > 0   ? EX_OK
             : parsed < 0 ? EX_USAGE
                          : run(&cli, argv[0] ? argv[0] : "", &settings);
    settings_free(&settings);
    cli_free(&cli);
    return rc;
}
