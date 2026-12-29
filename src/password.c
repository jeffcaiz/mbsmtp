#include "mbsmtp.h"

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
        if (setpgid(0, 0) < 0)
            _exit(127);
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

    (void)setpgid(pid, pid);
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

    int status = 0;
    while (rc == 0) {
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid)
            break;
        if (result < 0 && errno != EINTR) {
            rc = failf("passwordeval wait failed");
            break;
        }
        if (now_ms() >= deadline) {
            rc = failf("passwordeval command timed out");
            break;
        }
        poll(NULL, 0, 10);
    }
    if (rc < 0) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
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
        failf("cannot open password file '%s': %s", path, strerror(errno));
        return -EX_NOINPUT;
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

static int prompt_password_tty(char **out)
{
    int fd = open("/dev/tty", O_RDWR | O_NOCTTY);
    if (fd < 0) {
        failf("no password configured and cannot prompt on /dev/tty (use passwordeval or "
              "password_file)");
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

int get_password(const settings_t *s, char **pass)
{
    int rc = 0;
    if (!s->auth)
        return 0;
    if (s->password_file)
        rc = read_password_file(s->password_file, pass);
    else if (s->passwordeval)
        rc = run_passwordeval(s->passwordeval, pass);
    else if (s->password)
        *pass = xstrdup(s->password);
    else if (s->password_stdin)
        rc = read_password_stdin(pass);
    else
        rc = prompt_password_tty(pass);
    return rc == -EX_NOINPUT ? EX_NOINPUT : rc ? EX_CONFIG : EX_OK;
}
