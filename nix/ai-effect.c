/* ai-effect forwards one shell command to a supervisor. The client (any
 * invocation other than `supervise`) never executes the command itself.
 * `ai-effect supervise` is the process that execs, and it execs only the
 * prefix program it was started with:
 *
 *   ai-effect supervise --socket SOCK --project DIR [--shell PATH] -- PROGRAM ARG...
 *
 * PROGRAM is an absolute path. ARG... is the prefix, copied for every
 * command. Two tokens are rewritten per command: `@cwd` becomes that
 * command's working directory, and `@tty ARG` keeps ARG only when standard
 * input is a terminal. The command is appended after the prefix. A shell
 * invocation with -c (including -lc) appends `SHELL -c SCRIPT`. Arguments
 * before -c are not forwarded, and -l is dropped. With no command, it
 * appends SHELL. `--shell` names that interpreter and defaults to /bin/sh.
 * It is an argument of the prefix program, not a host shell.
 *
 * Grok puts the command on fd 5 and a snapshot on fd 3. Those are not
 * stdin. The client reads both to EOF. When either is open, the supervisor
 * restores them on the same numbers in the remote shell, clears the
 * positional parameters (Grok's own invocation is `shell -c SCRIPT --`, so
 * "$@" is empty), and then sources the original script. A command that
 * opens neither is appended unchanged.
 *
 * AI_EFFECT_SOCKET, when it is an absolute path, selects the supervisor socket.
 * Otherwise the socket is /run/user/<uid>/ai-effect.sock. A relative value is
 * ignored. Each project uses its own socket. A working directory outside
 * --project is refused (exit 126) and is not executed on the host.
 *
 * Before it binds, supervise checks that it can exec PROGRAM. EACCES (what
 * Landlock returns when execute is forbidden) refuses without unlinking an
 * existing socket. ENOENT is not a refusal: a missing binary fails later, at
 * exec, as 127.
 *
 * `ai-effect launch` is how a harness is started. It enters a new user,
 * mount, and pid namespace, pivots onto a fresh root, and execs PROGRAM.
 * The host root is unmounted. Only --project (or --mount placed at
 * --project), explicit --bind / --ro-bind paths, /dev/null, /dev/zero,
 * /dev/urandom, /dev/tty, a private /dev/pts with /dev/ptmx, and a new
 * /proc are visible. That devpts is a new instance, not the host's
 * terminals. --root DIR replaces that view with DIR as `/` (a container
 * filesystem, not the host), then covers /dev and /proc with the jail's
 * own mounts. The program file itself is bound when nothing else covers
 * it, so a sibling of that file stays hidden. Capabilities are dropped
 * before exec. This is not Landlock.
 *
 *   ai-effect launch --project DIR [--root DIR] [--mount SRC]
 *       [--bind SRC DST]... [--ro-bind SRC DST]... -- PROGRAM ARG...
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAGIC 0x54504C31u
#define MAX_MSG (2u * 1024u * 1024u)
#define MAX_ARGS 256
/* ssh plus podman exec, with room for a few -e arguments. */
#define MAX_PREFIX 64
/* Longest prefix plus the longest command the protocol accepts. */
#define MAX_ARGV (MAX_PREFIX + MAX_ARGS)
/* Each chunk is one argv element, under MAX_ARG_STRLEN, and a multiple of 3
 * so every chunk but the last is valid base64 on its own. */
#define FD_CHUNK 49152

static int write_full(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int read_full(int fd, void *buf, size_t n) {
    char *p = buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

static void put_u32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static uint32_t get_u32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int under_project(const char *cwd, const char *project) {
    size_t n = strlen(project);
    if (n == 0 || strncmp(cwd, project, n) != 0) {
        return 0;
    }
    return cwd[n] == '\0' || cwd[n] == '/';
}

static int is_c_flag(const char *a) {
    if (a[0] != '-' || a[1] == '\0' || a[1] == '-') {
        return 0;
    }
    for (const char *p = a + 1; *p != '\0'; p++) {
        if (*p == 'c') {
            return 1;
        }
    }
    return 0;
}

/* Shell-style argv from the harness. A -c script is run by --shell.
 * Anything else, apart from leading flags, is appended as-is.
 * No -c and no command means an interactive --shell.
 */
static int split_shell(int argc, char **argv, const char **script, char ***cmd, int *cmd_argc) {
    int i;
    *script = NULL;
    *cmd = NULL;
    *cmd_argc = 0;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        }
        if (strcmp(argv[i], "-c") == 0 || is_c_flag(argv[i])) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ai-effect: -c needs a command\n");
                return -1;
            }
            *script = argv[i + 1];
            return 0;
        }
    }
    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        i++;
    }
    if (i < argc) {
        *cmd = argv + i;
        *cmd_argc = argc - i;
    }
    return 0;
}

struct Effect {
    char *socket_path;
    char *project;
    char *shell;
    char **prefix;
    int prefix_argc;
};

static volatile sig_atomic_t stop_supervisor;

static void on_stop(int sig) {
    (void)sig;
    stop_supervisor = 1;
}

static int exec_allowed(const char *program) {
    pid_t pid = fork();
    int status = 0;
    if (pid < 0) {
        return 0;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execl(program, program, "--version", (char *)NULL);
        _exit(errno == EACCES ? 42 : 43);
    }
    if (waitpid(pid, &status, 0) < 0) {
        return 0;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) != 42;
}

static int bind_socket(const char *path) {
    struct sockaddr_un addr;
    int fd;
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof addr.sun_path) {
        fprintf(stderr, "ai-effect: socket path is too long\n");
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("ai-effect: socket");
        return -1;
    }
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, n + 1);
    unlink(path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("ai-effect: bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        perror("ai-effect: listen");
        close(fd);
        return -1;
    }
    if (chmod(path, 0600) < 0) {
        perror("ai-effect: chmod");
    }
    return fd;
}

static int recv_fds(int fd, int out[3]) {
    struct msghdr msg;
    struct iovec iov;
    char buf[1];
    char control[CMSG_SPACE(sizeof(int) * 3)];
    struct cmsghdr *cmsg;
    ssize_t n;
    memset(&msg, 0, sizeof msg);
    iov.iov_base = buf;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    do {
        n = recvmsg(fd, &msg, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -1;
    }
    cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
        return -1;
    }
    if (cmsg->cmsg_len < CMSG_LEN(sizeof(int) * 3)) {
        return -1;
    }
    memcpy(out, CMSG_DATA(cmsg), sizeof(int) * 3);
    return 0;
}

static int send_fds(int fd, const int fds[3]) {
    struct msghdr msg;
    struct iovec iov;
    char buf[1] = {0};
    char control[CMSG_SPACE(sizeof(int) * 3)];
    struct cmsghdr *cmsg;
    ssize_t n;
    memset(&msg, 0, sizeof msg);
    memset(control, 0, sizeof control);
    iov.iov_base = buf;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * 3);
    memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * 3);
    do {
        n = sendmsg(fd, &msg, 0);
    } while (n < 0 && errno == EINTR);
    return n < 0 ? -1 : 0;
}

struct PipeBytes {
    const unsigned char *data;
    uint32_t len;
    int present;
};

/* Read fd 3 and fd 5 until the writer closes them. Grok's shell script
 * blocks until that EOF, so both have to be drained together. */
static int drain_shell_fds(struct PipeBytes *fd3, struct PipeBytes *fd5) {
    int numbers[2] = {3, 5};
    struct PipeBytes *blobs[2] = {fd3, fd5};
    int active[2] = {0, 0};
    int nactive = 0;
    int i;
    for (i = 0; i < 2; i++) {
        int flags;
        blobs[i]->data = NULL;
        blobs[i]->len = 0;
        blobs[i]->present = 0;
        struct stat st;
        /* Grok's command and snapshot are pipes. An inherited fd that is
         * not a pipe must not be drained. */
        if (fcntl(numbers[i], F_GETFD) < 0 || fstat(numbers[i], &st) < 0 || !S_ISFIFO(st.st_mode)) {
            continue;
        }
        flags = fcntl(numbers[i], F_GETFL);
        if (flags >= 0) {
            (void)fcntl(numbers[i], F_SETFL, flags | O_NONBLOCK);
        }
        blobs[i]->present = 1;
        active[i] = 1;
        nactive++;
    }
    while (nactive > 0) {
        struct pollfd pfds[2];
        int map[2];
        int np = 0;
        int pr;
        int k;
        for (i = 0; i < 2; i++) {
            if (!active[i]) {
                continue;
            }
            pfds[np].fd = numbers[i];
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            map[np] = i;
            np++;
        }
        pr = poll(pfds, (nfds_t)np, 60000);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (pr == 0) {
            return -1;
        }
        for (k = 0; k < np; k++) {
            unsigned char buf[4096];
            ssize_t r;
            unsigned char *next;
            unsigned char *cur;
            int slot;
            if ((pfds[k].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            slot = map[k];
            r = read(numbers[slot], buf, sizeof buf);
            if (r < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                return -1;
            }
            if (r == 0) {
                active[slot] = 0;
                nactive--;
                continue;
            }
            if ((size_t)blobs[slot]->len + (size_t)r > MAX_MSG) {
                return -1;
            }
            cur = (unsigned char *)blobs[slot]->data;
            next = realloc(cur, (size_t)blobs[slot]->len + (size_t)r);
            if (next == NULL) {
                return -1;
            }
            blobs[slot]->data = next;
            memcpy(next + blobs[slot]->len, buf, (size_t)r);
            blobs[slot]->len += (uint32_t)r;
        }
    }
    return 0;
}

static void free_pipe(struct PipeBytes *blob) {
    free((void *)blob->data);
    blob->data = NULL;
    blob->len = 0;
}

static char *b64_encode(const unsigned char *data, uint32_t len) {
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint32_t out_len = 4u * ((len + 2u) / 3u);
    char *out = malloc((size_t)out_len + 1u);
    uint32_t i = 0;
    uint32_t o = 0;
    if (out == NULL) {
        return NULL;
    }
    while (i + 3u <= len) {
        unsigned int n = ((unsigned int)data[i] << 16) | ((unsigned int)data[i + 1] << 8) | (unsigned int)data[i + 2];
        out[o++] = tab[(n >> 18) & 63u];
        out[o++] = tab[(n >> 12) & 63u];
        out[o++] = tab[(n >> 6) & 63u];
        out[o++] = tab[n & 63u];
        i += 3u;
    }
    if (i < len) {
        unsigned int n = (unsigned int)data[i] << 16;
        out[o++] = tab[(n >> 18) & 63u];
        if (i + 1u < len) {
            n |= (unsigned int)data[i + 1] << 8;
            out[o++] = tab[(n >> 12) & 63u];
            out[o++] = tab[(n >> 6) & 63u];
            out[o++] = '=';
        } else {
            out[o++] = tab[(n >> 12) & 63u];
            out[o++] = '=';
            out[o++] = '=';
        }
    }
    out[o] = '\0';
    return out;
}

static int push_arg(const char **argv, int *n, int cap, const char *arg) {
    if (*n >= cap) {
        return -1;
    }
    argv[(*n)++] = arg;
    return 0;
}

/* Tag plus base64 chunks. An empty present stream is the tag alone, so the
 * remote side still opens an empty fd. */
static int push_blob(const char **argv, int *n, int cap, char **owned, int *nowned, const char *tag, const struct PipeBytes *blob) {
    uint32_t off = 0;
    if (!blob->present) {
        return 0;
    }
    if (push_arg(argv, n, cap, tag) < 0) {
        return -1;
    }
    while (off < blob->len) {
        uint32_t take = blob->len - off;
        char *enc;
        if (take > FD_CHUNK) {
            take = FD_CHUNK;
        }
        if (off + take < blob->len) {
            take -= take % 3u;
        }
        enc = b64_encode(blob->data + off, take);
        if (enc == NULL || *nowned >= MAX_ARGS || push_arg(argv, n, cap, enc) < 0) {
            free(enc);
            return -1;
        }
        owned[(*nowned)++] = enc;
        off += take;
    }
    return 0;
}

static const char shell_bootstrap[] =
    "__d=$(mktemp -d \"${TMPDIR:-/tmp}/ai-effect.XXXXXX\") || exit 126\n"
    "trap 'rm -rf \"$__d\"' EXIT\n"
    "__out=\n"
    "for __a in \"$@\"; do\n"
    "  case \"$__a\" in\n"
    "    __AE_FD3__) : > \"$__d/3\"; __out=$__d/3; continue ;;\n"
    "    __AE_FD5__) : > \"$__d/5\"; __out=$__d/5; continue ;;\n"
    "    __AE_SCRIPT__) : > \"$__d/s\"; __out=$__d/s; continue ;;\n"
    "  esac\n"
    "  if [ -n \"$__out\" ]; then\n"
    "    printf '%s' \"$__a\" | base64 -d >> \"$__out\" || exit 126\n"
    "  fi\n"
    "done\n"
    "[ -f \"$__d/3\" ] && { exec 3< \"$__d/3\" || exit 126; }\n"
    "[ -f \"$__d/5\" ] && { exec 5< \"$__d/5\" || exit 126; }\n"
    "[ -f \"$__d/s\" ] || exit 126\n"
    /* Grok does `set -- \"$cmd\" \"$@\"`. `shell -c SCRIPT --` leaves
     * \"$@\" empty, so the chunks must not still be positional parameters. */
    "unset __a __out\n"
    "set --\n"
    ". \"$__d/s\"\n";

/* Copy the prefix into out. Returns the length, or -1 if it does not fit. */
static int expand_prefix(const struct Effect *effect, const char *cwd, int tty, const char **out, int cap) {
    int n = 0;
    for (int i = 0; i < effect->prefix_argc; i++) {
        const char *arg = effect->prefix[i];
        if (strcmp(arg, "@cwd") == 0) {
            if (n >= cap) {
                return -1;
            }
            out[n++] = cwd;
            continue;
        }
        if (strcmp(arg, "@tty") == 0) {
            if (i + 1 >= effect->prefix_argc) {
                return -1;
            }
            i++;
            if (tty) {
                if (n >= cap) {
                    return -1;
                }
                out[n++] = effect->prefix[i];
            }
            continue;
        }
        if (n >= cap) {
            return -1;
        }
        out[n++] = arg;
    }
    return n;
}

static uint32_t run_prefix(const struct Effect *effect, const char *cwd, const char *script, char **cmd, int cmd_argc, const struct PipeBytes *fd3, const struct PipeBytes *fd5, const int io[3]) {
    const char *argv[MAX_ARGV + 1];
    char *owned[MAX_ARGS];
    int nowned = 0;
    int n;
    int tty;
    pid_t pid;
    int status = 0;
    int failed = 0;
    struct PipeBytes script_blob;
    if (!under_project(cwd, effect->project)) {
        dprintf(io[2], "ai-effect: %s is outside %s\n", cwd, effect->project);
        return 126;
    }
    tty = isatty(io[0]);
    n = expand_prefix(effect, cwd, tty, argv, MAX_ARGV);
    if (n < 0) {
        dprintf(io[2], "ai-effect: too many arguments\n");
        return 126;
    }
    if (script != NULL) {
        int restore = (fd3 != NULL && fd3->present) || (fd5 != NULL && fd5->present);
        if (restore) {
            /* $0 is not part of "$@", so the first real token is a dummy. */
            script_blob.data = (const unsigned char *)script;
            script_blob.len = (uint32_t)strlen(script);
            script_blob.present = 1;
            if (push_arg(argv, &n, MAX_ARGV, effect->shell) < 0 || push_arg(argv, &n, MAX_ARGV, "-c") < 0 || push_arg(argv, &n, MAX_ARGV, shell_bootstrap) < 0 || push_arg(argv, &n, MAX_ARGV, "__AE__") < 0 || push_blob(argv, &n, MAX_ARGV, owned, &nowned, "__AE_FD3__", fd3) < 0 || push_blob(argv, &n, MAX_ARGV, owned, &nowned, "__AE_FD5__", fd5) < 0 || push_blob(argv, &n, MAX_ARGV, owned, &nowned, "__AE_SCRIPT__", &script_blob) < 0) {
                failed = 1;
            }
        } else if (push_arg(argv, &n, MAX_ARGV, effect->shell) < 0 || push_arg(argv, &n, MAX_ARGV, "-c") < 0 || push_arg(argv, &n, MAX_ARGV, script) < 0) {
            failed = 1;
        }
        if (failed) {
            int i;
            dprintf(io[2], "ai-effect: too many arguments\n");
            for (i = 0; i < nowned; i++) {
                free(owned[i]);
            }
            return 126;
        }
    } else if (cmd_argc == 0) {
        if (n > MAX_ARGV - 1) {
            dprintf(io[2], "ai-effect: too many arguments\n");
            return 126;
        }
        argv[n++] = effect->shell;
    } else {
        if (cmd_argc < 0 || n > MAX_ARGV - cmd_argc) {
            dprintf(io[2], "ai-effect: too many arguments\n");
            return 126;
        }
        for (int i = 0; i < cmd_argc; i++) {
            argv[n++] = cmd[i];
        }
    }
    argv[n] = NULL;
    pid = fork();
    if (pid < 0) {
        int i;
        for (i = 0; i < nowned; i++) {
            free(owned[i]);
        }
        return 126;
    }
    if (pid == 0) {
        if (dup2(io[0], STDIN_FILENO) < 0 || dup2(io[1], STDOUT_FILENO) < 0 || dup2(io[2], STDERR_FILENO) < 0) {
            _exit(126);
        }
        execv(effect->prefix[0], (char *const *)argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) {
        int i;
        for (i = 0; i < nowned; i++) {
            free(owned[i]);
        }
        return 126;
    }
    {
        int i;
        for (i = 0; i < nowned; i++) {
            free(owned[i]);
        }
    }
    if (WIFEXITED(status)) {
        return (uint32_t)WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128u + (uint32_t)WTERMSIG(status);
    }
    return 126;
}

static void handle_client(const struct Effect *effect, int conn) {
    unsigned char head[8];
    unsigned char *body = NULL;
    uint32_t magic;
    uint32_t body_len;
    uint32_t cwd_len;
    uint32_t argc;
    const unsigned char *p;
    const unsigned char *end;
    char *cwd = NULL;
    char **args = NULL;
    const char *script = NULL;
    char **cmd = NULL;
    int cmd_argc = 0;
    int io[3] = {-1, -1, -1};
    uint32_t code = 126;
    unsigned char code_buf[4];
    if (read_full(conn, head, sizeof head) < 0) {
        goto done;
    }
    magic = get_u32(head);
    body_len = get_u32(head + 4);
    if (magic != MAGIC || body_len > MAX_MSG || body_len < 8) {
        goto done;
    }
    body = malloc(body_len);
    if (body == NULL || read_full(conn, body, body_len) < 0) {
        goto done;
    }
    if (recv_fds(conn, io) < 0) {
        goto done;
    }
    p = body;
    end = body + body_len;
    cwd_len = get_u32(p);
    p += 4;
    if (cwd_len == 0 || cwd_len > 4096 || p + cwd_len > end) {
        goto done;
    }
    cwd = malloc((size_t)cwd_len + 1);
    if (cwd == NULL) {
        goto done;
    }
    memcpy(cwd, p, cwd_len);
    cwd[cwd_len] = '\0';
    p += cwd_len;
    if (p + 4 > end) {
        goto done;
    }
    argc = get_u32(p);
    p += 4;
    if (argc > MAX_ARGS) {
        goto done;
    }
    args = calloc((size_t)argc + 1, sizeof(char *));
    if (args == NULL && argc > 0) {
        goto done;
    }
    for (uint32_t i = 0; i < argc; i++) {
        uint32_t n;
        if (p + 4 > end) {
            goto done;
        }
        n = get_u32(p);
        p += 4;
        if ((size_t)n > MAX_MSG || p + n > end) {
            goto done;
        }
        args[i] = malloc((size_t)n + 1);
        if (args[i] == NULL) {
            goto done;
        }
        memcpy(args[i], p, n);
        args[i][n] = '\0';
        p += n;
    }
    if (split_shell((int)argc, args, &script, &cmd, &cmd_argc) < 0) {
        goto done;
    }
    {
        struct PipeBytes fd3 = {0};
        struct PipeBytes fd5 = {0};
        uint32_t flags;
        if (p + 4 > end) {
            goto done;
        }
        flags = get_u32(p);
        p += 4;
        if ((flags & 1u) != 0) {
            uint32_t n;
            if (p + 4 > end) {
                goto done;
            }
            n = get_u32(p);
            p += 4;
            if ((size_t)n > MAX_MSG || p + n > end) {
                goto done;
            }
            fd3.present = 1;
            fd3.data = p;
            fd3.len = n;
            p += n;
        }
        if ((flags & 2u) != 0) {
            uint32_t n;
            if (p + 4 > end) {
                goto done;
            }
            n = get_u32(p);
            p += 4;
            if ((size_t)n > MAX_MSG || p + n > end) {
                goto done;
            }
            fd5.present = 1;
            fd5.data = p;
            fd5.len = n;
            p += n;
        }
        if (p != end) {
            goto done;
        }
        code = run_prefix(effect, cwd, script, cmd, cmd_argc, &fd3, &fd5, io);
    }
done:
    put_u32(code_buf, code);
    if (conn >= 0) {
        (void)write_full(conn, code_buf, sizeof code_buf);
        close(conn);
    }
    for (int i = 0; i < 3; i++) {
        if (io[i] >= 0) {
            close(io[i]);
        }
    }
    if (args != NULL) {
        for (uint32_t i = 0; argc <= MAX_ARGS && i < argc; i++) {
            free(args[i]);
        }
        free(args);
    }
    free(cwd);
    free(body);
}

static int prefix_ok(const struct Effect *effect) {
    if (effect->prefix_argc > MAX_PREFIX) {
        fprintf(stderr, "ai-effect: prefix is too long\n");
        return 0;
    }
    if (effect->prefix[0][0] != '/') {
        fprintf(stderr, "ai-effect: the prefix program must be absolute\n");
        return 0;
    }
    for (int i = 0; i < effect->prefix_argc; i++) {
        if (strcmp(effect->prefix[i], "@tty") == 0 && i + 1 >= effect->prefix_argc) {
            fprintf(stderr, "ai-effect: @tty needs an argument\n");
            return 0;
        }
    }
    return 1;
}

static int supervise(int argc, char **argv) {
    struct Effect effect = {0};
    int listen_fd;
    struct sigaction sa;
    effect.shell = "/bin/sh";
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            effect.prefix = argv + i + 1;
            effect.prefix_argc = argc - (i + 1);
            break;
        }
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc && strcmp(argv[i + 1], "--") != 0) {
            effect.socket_path = argv[++i];
        } else if (strcmp(argv[i], "--project") == 0 && i + 1 < argc && strcmp(argv[i + 1], "--") != 0) {
            effect.project = argv[++i];
        } else if (strcmp(argv[i], "--shell") == 0 && i + 1 < argc && strcmp(argv[i + 1], "--") != 0) {
            effect.shell = argv[++i];
        } else {
            fprintf(stderr, "ai-effect: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (effect.socket_path == NULL || effect.project == NULL || effect.prefix == NULL) {
        fprintf(stderr, "ai-effect: supervise needs --socket --project -- PREFIX\n");
        return 2;
    }
    if (effect.prefix_argc < 1) {
        fprintf(stderr, "ai-effect: supervise needs a prefix program after --\n");
        return 2;
    }
    if (effect.project[0] != '/') {
        fprintf(stderr, "ai-effect: --project must be absolute\n");
        return 2;
    }
    if (effect.shell[0] == '\0') {
        fprintf(stderr, "ai-effect: --shell needs a program\n");
        return 2;
    }
    if (!prefix_ok(&effect)) {
        return 2;
    }
    /* EACCES means this process cannot execute the prefix program. Refuse
     * before unlink, so the probe cannot delete a live socket. ENOENT is
     * not a refusal: exec_allowed treats only exit 42 (EACCES) as forbidden.
     */
    if (!exec_allowed(effect.prefix[0])) {
        fprintf(stderr, "ai-effect: refused to run on the host\n");
        return 126;
    }
    listen_fd = bind_socket(effect.socket_path);
    if (listen_fd < 0) {
        return 1;
    }
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    while (!stop_supervisor) {
        int conn = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
        pid_t pid;
        while (waitpid(-1, NULL, WNOHANG) > 0) {
        }
        if (conn < 0) {
            if (errno == EINTR || stop_supervisor) {
                continue;
            }
            perror("ai-effect: accept");
            break;
        }
        pid = fork();
        if (pid < 0) {
            close(conn);
            continue;
        }
        if (pid == 0) {
            close(listen_fd);
            handle_client(&effect, conn);
            _exit(0);
        }
        close(conn);
    }
    unlink(effect.socket_path);
    close(listen_fd);
    return 0;
}

static int client(int argc, char **argv) {
    char sock_path[108];
    char cwd[4096];
    struct sockaddr_un addr;
    unsigned char *msg = NULL;
    size_t len = 8;
    int fd = -1;
    int io[3] = {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO};
    unsigned char code_buf[4];
    const char *chosen = getenv("AI_EFFECT_SOCKET");
    if (chosen != NULL && chosen[0] == '/') {
        if (strlen(chosen) >= sizeof sock_path) {
            fprintf(stderr, "ai-effect: socket path is too long\n");
            return 126;
        }
        memcpy(sock_path, chosen, strlen(chosen) + 1);
    } else if (snprintf(sock_path, sizeof sock_path, "/run/user/%u/ai-effect.sock", (unsigned)getuid()) >= (int)sizeof sock_path) {
        fprintf(stderr, "ai-effect: socket path is too long\n");
        return 126;
    }
    struct PipeBytes fd3 = {0};
    struct PipeBytes fd5 = {0};
    uint32_t flags = 0;
    if (getcwd(cwd, sizeof cwd) == NULL) {
        perror("ai-effect: getcwd");
        return 126;
    }
    if (drain_shell_fds(&fd3, &fd5) < 0) {
        fprintf(stderr, "ai-effect: could not read the shell command\n");
        free_pipe(&fd3);
        free_pipe(&fd5);
        return 126;
    }
    len += 4 + strlen(cwd);
    len += 4;
    for (int i = 0; i < argc; i++) {
        size_t n = strlen(argv[i]);
        if (n > MAX_MSG || len > MAX_MSG - 4 - n) {
            fprintf(stderr, "ai-effect: command is too long\n");
            free_pipe(&fd3);
            free_pipe(&fd5);
            return 126;
        }
        len += 4 + n;
    }
    len += 4;
    if (fd3.present) {
        flags |= 1u;
        if ((size_t)fd3.len > MAX_MSG || len + 4 + (size_t)fd3.len > MAX_MSG) {
            fprintf(stderr, "ai-effect: command is too long\n");
            free_pipe(&fd3);
            free_pipe(&fd5);
            return 126;
        }
        len += 4 + fd3.len;
    }
    if (fd5.present) {
        flags |= 2u;
        if ((size_t)fd5.len > MAX_MSG || len + 4 + (size_t)fd5.len > MAX_MSG) {
            fprintf(stderr, "ai-effect: command is too long\n");
            free_pipe(&fd3);
            free_pipe(&fd5);
            return 126;
        }
        len += 4 + fd5.len;
    }
    msg = malloc(len);
    if (msg == NULL) {
        free_pipe(&fd3);
        free_pipe(&fd5);
        return 126;
    }
    put_u32(msg, MAGIC);
    put_u32(msg + 4, (uint32_t)(len - 8));
    {
        unsigned char *p = msg + 8;
        size_t cwd_len = strlen(cwd);
        put_u32(p, (uint32_t)cwd_len);
        p += 4;
        memcpy(p, cwd, cwd_len);
        p += cwd_len;
        put_u32(p, (uint32_t)argc);
        p += 4;
        for (int i = 0; i < argc; i++) {
            size_t n = strlen(argv[i]);
            put_u32(p, (uint32_t)n);
            p += 4;
            memcpy(p, argv[i], n);
            p += n;
        }
        put_u32(p, flags);
        p += 4;
        if (fd3.present) {
            put_u32(p, fd3.len);
            p += 4;
            if (fd3.len > 0) {
                memcpy(p, fd3.data, fd3.len);
                p += fd3.len;
            }
        }
        if (fd5.present) {
            put_u32(p, fd5.len);
            p += 4;
            if (fd5.len > 0) {
                memcpy(p, fd5.data, fd5.len);
            }
        }
    }
    free_pipe(&fd3);
    free_pipe(&fd5);
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
    for (int attempt = 0; attempt < 50; attempt++) {
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            break;
        }
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
            break;
        }
        close(fd);
        fd = -1;
        usleep(50 * 1000);
    }
    if (fd < 0) {
        fprintf(stderr, "ai-effect: refused to run on the host\n");
        free(msg);
        return 126;
    }
    if (write_full(fd, msg, len) < 0 || send_fds(fd, io) < 0 || read_full(fd, code_buf, 4) < 0) {
        fprintf(stderr, "ai-effect: refused to run on the host\n");
        close(fd);
        free(msg);
        return 126;
    }
    close(fd);
    free(msg);
    return (int)get_u32(code_buf);
}

#define MAX_BINDS 512

struct Bind {
    char src[4096];
    char dst[4096];
    int ro;
    int is_dir;
};

static struct Bind binds[MAX_BINDS];
static int nbinds;
static char place_root[4096];
static int have_place_root;
static volatile pid_t harness_pid;

static void forward_signal(int sig) {
    pid_t pid = harness_pid;
    if (pid > 0) {
        (void)kill(pid, sig);
    }
}

static int path_ok(const char *p) {
    const char *s;
    if (p == NULL || p[0] != '/' || strcmp(p, "/") == 0) {
        return 0;
    }
    if (strlen(p) >= 4096) {
        return 0;
    }
    s = p;
    while (*s != '\0') {
        const char *slash;
        size_t len;
        if (*s == '/') {
            s++;
        }
        slash = strchr(s, '/');
        len = slash == NULL ? strlen(s) : (size_t)(slash - s);
        if (len == 0 || (len == 1 && s[0] == '.') || (len == 2 && s[0] == '.' && s[1] == '.')) {
            return 0;
        }
        if (slash == NULL) {
            break;
        }
        s = slash;
    }
    return 1;
}

static int forbidden_dst(const char *p) {
    return strcmp(p, "/") == 0 || strcmp(p, "/proc") == 0 || strncmp(p, "/proc/", 6) == 0 || strcmp(p, "/sys") == 0 || strncmp(p, "/sys/", 5) == 0 || strcmp(p, "/dev") == 0 || strncmp(p, "/dev/", 5) == 0 || strcmp(p, "/tmp") == 0 || strcmp(p, "/put_old") == 0 || strncmp(p, "/put_old/", 9) == 0;
}

static int forbidden_src(const char *p) {
    return strcmp(p, "/") == 0 || strcmp(p, "/proc") == 0 || strncmp(p, "/proc/", 6) == 0 || strcmp(p, "/sys") == 0 || strncmp(p, "/sys/", 5) == 0 || strcmp(p, "/dev") == 0 || strncmp(p, "/dev/", 5) == 0 || strcmp(p, "/nix/store") == 0;
}

static int add_bind(const char *src, const char *dst, int ro) {
    char resolved[4096];
    struct stat st;
    if (nbinds >= MAX_BINDS) {
        fprintf(stderr, "ai-effect: too many binds\n");
        return -1;
    }
    if (!path_ok(src) || !path_ok(dst) || forbidden_dst(dst)) {
        fprintf(stderr, "ai-effect: refused bind %s -> %s\n", src, dst);
        return -1;
    }
    if (realpath(src, resolved) == NULL) {
        fprintf(stderr, "ai-effect: %s: %s\n", src, strerror(errno));
        return -1;
    }
    if (forbidden_src(resolved) || !path_ok(resolved)) {
        fprintf(stderr, "ai-effect: refused bind %s\n", src);
        return -1;
    }
    if (stat(resolved, &st) < 0) {
        fprintf(stderr, "ai-effect: %s: %s\n", src, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode) && !S_ISSOCK(st.st_mode)) {
        fprintf(stderr, "ai-effect: %s is not a file or directory\n", src);
        return -1;
    }
    if (strlen(resolved) >= sizeof binds[0].src || strlen(dst) >= sizeof binds[0].dst) {
        fprintf(stderr, "ai-effect: bind path is too long\n");
        return -1;
    }
    memset(&binds[nbinds], 0, sizeof binds[nbinds]);
    memcpy(binds[nbinds].src, resolved, strlen(resolved) + 1);
    memcpy(binds[nbinds].dst, dst, strlen(dst) + 1);
    binds[nbinds].ro = ro;
    binds[nbinds].is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
    nbinds++;
    return 0;
}

static int dst_covers(const char *path) {
    int i;
    for (i = 0; i < nbinds; i++) {
        size_t m = strlen(binds[i].dst);
        if (strcmp(path, binds[i].dst) == 0) {
            return 1;
        }
        if (binds[i].is_dir && m > 0 && strncmp(path, binds[i].dst, m) == 0 && path[m] == '/') {
            return 1;
        }
    }
    return 0;
}

static int join_root(char *out, size_t cap, const char *root, const char *abs) {
    size_t rl = strlen(root);
    size_t al = strlen(abs);
    if (al == 0 || abs[0] != '/' || rl + al >= cap) {
        return -1;
    }
    memcpy(out, root, rl);
    memcpy(out + rl, abs, al + 1);
    return 0;
}

static int ensure_dir(const char *path) {
    struct stat st;
    if (mkdir(path, 0755) == 0) {
        return 0;
    }
    if (errno != EEXIST) {
        return -1;
    }
    if (stat(path, &st) < 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }
    return 0;
}

/* Create every component except the last. `path` is mutable and restored. */
static int mkdir_parents(char *path) {
    char *slash = strchr(path + 1, '/');
    while (slash != NULL) {
        *slash = '\0';
        if (ensure_dir(path) < 0) {
            *slash = '/';
            return -1;
        }
        *slash = '/';
        slash = strchr(slash + 1, '/');
    }
    return 0;
}

static int hides_project(const char *dir, const char *project) {
    size_t n = strlen(dir);
    if (dir[0] == '\0' || strcmp(dir, "/") == 0 || strcmp(dir, project) == 0) {
        return 1;
    }
    return strncmp(project, dir, n) == 0 && project[n] == '/';
}

static int abs_parent(const char *abs, char *out, size_t cap) {
    const char *slash = strrchr(abs, '/');
    size_t n;
    if (slash == NULL || slash == abs) {
        return -1;
    }
    n = (size_t)(slash - abs);
    if (n >= cap) {
        return -1;
    }
    memcpy(out, abs, n);
    out[n] = '\0';
    return 0;
}

/* The place's /nix/store is not writable. Host binaries still have to appear
 * at their store paths. An overlay keeps the place's store visible and puts
 * new mountpoints in a tmpfs, so nothing is created in the place. */
static int overlay_seq;

static int overlay_existing(const char *root, const char *abs) {
    char target[8192];
    char base[8192];
    char upper[8192];
    char work[8192];
    char lower[8192];
    char opts[16384];
    int wr;
    if (join_root(target, sizeof target, root, abs) < 0) {
        return -1;
    }
    wr = snprintf(base, sizeof base, "%s/dev/.ai-effect/%d", root, overlay_seq);
    if (wr < 0 || wr >= (int)sizeof base || mkdir_parents(base) < 0 || ensure_dir(base) < 0) {
        return -1;
    }
    overlay_seq++;
    wr = snprintf(upper, sizeof upper, "%s/upper", base);
    if (wr < 0 || wr >= (int)sizeof upper || snprintf(work, sizeof work, "%s/work", base) < 0 || snprintf(lower, sizeof lower, "%s/lower", base) < 0) {
        return -1;
    }
    if (ensure_dir(upper) < 0 || ensure_dir(work) < 0 || ensure_dir(lower) < 0) {
        return -1;
    }
    if (mount(target, lower, NULL, MS_BIND, NULL) < 0) {
        perror("ai-effect: overlay lower");
        return -1;
    }
    wr = snprintf(opts, sizeof opts, "userxattr,lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work);
    if (wr < 0 || wr >= (int)sizeof opts) {
        return -1;
    }
    if (mount("overlay", target, "overlay", 0, opts) < 0) {
        perror("ai-effect: overlay");
        return -1;
    }
    return 0;
}

static int overlay_if_present(const char *root, const char *abs) {
    char path[8192];
    struct stat st;
    if (join_root(path, sizeof path, root, abs) < 0) {
        return 0;
    }
    if (lstat(path, &st) < 0 || !S_ISDIR(st.st_mode)) {
        return 0;
    }
    return overlay_existing(root, abs);
}

static int revive_dir(const char *root, const char *abs, const char *jail_path, const char *project) {
    char parent[4096];
    int err = errno;
    if ((err != EACCES && err != EROFS) || abs_parent(abs, parent, sizeof parent) < 0 || hides_project(parent, project)) {
        errno = err;
        return -1;
    }
    if (overlay_existing(root, parent) < 0 || ensure_dir(jail_path) < 0) {
        errno = err;
        return -1;
    }
    return 0;
}

static int create_mountpoint(const char *root, const struct Bind *b, const char *project) {
    char built[4096];
    char dest[8192];
    const char *rest = b->dst;
    size_t blen = 0;
    if (rest[0] != '/') {
        return -1;
    }
    rest++;
    built[0] = '\0';
    while (*rest != '\0') {
        const char *slash = strchr(rest, '/');
        size_t clen = slash == NULL ? strlen(rest) : (size_t)(slash - rest);
        int last = slash == NULL;
        if (clen == 0 || blen + 1 + clen >= sizeof built) {
            return -1;
        }
        built[blen++] = '/';
        memcpy(built + blen, rest, clen);
        blen += clen;
        built[blen] = '\0';
        if (join_root(dest, sizeof dest, root, built) < 0) {
            return -1;
        }
        if (!last || b->is_dir) {
            if (ensure_dir(dest) < 0 && revive_dir(root, built, dest, project) < 0) {
                fprintf(stderr, "ai-effect: mkdir %s: %s\n", b->dst, strerror(errno));
                return -1;
            }
        } else {
            struct stat st;
            int fd;
            if (lstat(dest, &st) == 0) {
                /* Mount over the existing node. Do not open it for write. */
            } else if ((fd = open(dest, O_CREAT | O_WRONLY | O_CLOEXEC, 0644)) >= 0) {
                close(fd);
            } else {
                char parent[4096];
                int err = errno;
                if ((err == EACCES || err == EROFS) && abs_parent(built, parent, sizeof parent) == 0 && !hides_project(parent, project) && overlay_existing(root, parent) == 0 && (fd = open(dest, O_CREAT | O_WRONLY | O_CLOEXEC, 0644)) >= 0) {
                    close(fd);
                } else {
                    fprintf(stderr, "ai-effect: bind target %s: %s\n", b->dst, strerror(err));
                    return -1;
                }
            }
        }
        if (slash == NULL) {
            break;
        }
        rest = slash + 1;
    }
    return 0;
}

static int bind_one(const char *root, const struct Bind *b, const char *project) {
    char dest[8192];
    unsigned long flags;
    if (create_mountpoint(root, b, project) < 0) {
        return -1;
    }
    if (join_root(dest, sizeof dest, root, b->dst) < 0) {
        return -1;
    }
    if (mount(b->src, dest, NULL, MS_BIND, NULL) < 0) {
        fprintf(stderr, "ai-effect: bind %s: %s\n", b->dst, strerror(errno));
        return -1;
    }
    flags = MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV;
    if (b->ro) {
        flags |= MS_RDONLY;
    }
    if (mount(NULL, dest, NULL, flags, NULL) < 0) {
        fprintf(stderr, "ai-effect: remount %s: %s\n", b->dst, strerror(errno));
        return -1;
    }
    return 0;
}

static int bind_dev_node(const char *root, const char *name, const char *src) {
    char dest[8192];
    char abs[64];
    int fd;
    struct stat st;
    if (stat(src, &st) < 0) {
        return name[0] == 't' ? 0 : -1;
    }
    if (snprintf(abs, sizeof abs, "/dev/%s", name) >= (int)sizeof abs) {
        return -1;
    }
    if (join_root(dest, sizeof dest, root, abs) < 0) {
        return -1;
    }
    fd = open(dest, O_CREAT | O_WRONLY | O_CLOEXEC, 0666);
    if (fd < 0) {
        return -1;
    }
    close(fd);
    if (mount(src, dest, NULL, MS_BIND, NULL) < 0) {
        fprintf(stderr, "ai-effect: %s: %s\n", abs, strerror(errno));
        return -1;
    }
    return 0;
}

/* Nix calls posix_openpt, which opens /dev/ptmx, before every builder,
 * including `nix develop -c`. This is a new devpts instance. The host's
 * /dev/pts is not mounted here. gid 5 is not mapped in this user
 * namespace, so the options omit it. Some kernels create the node mode 0. */
static int mount_devpts(const char *root) {
    char pts[8192];
    char node[8192];
    char linkpath[8192];
    if (join_root(pts, sizeof pts, root, "/dev/pts") < 0 || ensure_dir(pts) < 0) {
        perror("ai-effect: /dev/pts");
        return -1;
    }
    if (mount("devpts", pts, "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620") < 0) {
        perror("ai-effect: devpts");
        return -1;
    }
    if (join_root(node, sizeof node, root, "/dev/pts/ptmx") < 0 || chmod(node, 0666) < 0) {
        perror("ai-effect: ptmx mode");
        return -1;
    }
    if (join_root(linkpath, sizeof linkpath, root, "/dev/ptmx") < 0 || symlink("pts/ptmx", linkpath) < 0) {
        perror("ai-effect: ptmx");
        return -1;
    }
    return 0;
}

static int drop_caps(void) {
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof hdr);
    memset(data, 0, sizeof data);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        perror("ai-effect: no_new_privs");
        return -1;
    }
    if (syscall(SYS_capset, &hdr, data) < 0) {
        perror("ai-effect: capset");
        return -1;
    }
    return 0;
}

static void close_high_fds(void) {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3, ~0U, 0) == 0) {
        return;
    }
#endif
    {
        int fd;
        for (fd = 3; fd < 256; fd++) {
            close(fd);
        }
    }
}

/* Bind the place over the new root. Later mounts cover /dev and /proc.
 * /tmp is left as the place has it, so a project under /tmp stays visible. */
static int bind_place_root(const char *jail) {
    unsigned long flags = MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV;
    struct statfs fs;
    if (mount(place_root, jail, NULL, MS_BIND, NULL) < 0) {
        perror("ai-effect: root");
        return -1;
    }
    /* A read-only place stays read-only. Clearing that flag is EPERM when
     * a parent namespace locked it, and the place would not become writable. */
    if (statfs(jail, &fs) == 0 && (fs.f_flags & ST_RDONLY) != 0) {
        flags |= MS_RDONLY;
    }
    if (mount(NULL, jail, NULL, flags, NULL) < 0) {
        perror("ai-effect: root remount");
        return -1;
    }
    return 0;
}

static int build_root(const char *root, const char *project) {
    char path[8192];
    int i;
    if (mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755") < 0) {
        perror("ai-effect: tmpfs");
        return -1;
    }
    if (have_place_root) {
        if (bind_place_root(root) < 0) {
            return -1;
        }
        /* A private /tmp is where the token directory is created. Skip it
         * when the project itself lives under /tmp. */
        if (strncmp(project, "/tmp/", 5) != 0 && join_root(path, sizeof path, root, "/tmp") == 0 && ensure_dir(path) == 0) {
            if (mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777") < 0 || chmod(path, 01777) < 0) {
                perror("ai-effect: /tmp");
                return -1;
            }
        }
    } else if (join_root(path, sizeof path, root, "/tmp") < 0 || ensure_dir(path) < 0 || chmod(path, 01777) < 0) {
        perror("ai-effect: /tmp");
        return -1;
    }
    if (join_root(path, sizeof path, root, "/dev") < 0 || ensure_dir(path) < 0) {
        perror("ai-effect: /dev");
        return -1;
    }
    if (mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=755") < 0) {
        perror("ai-effect: devtmpfs");
        return -1;
    }
    if (bind_dev_node(root, "null", "/dev/null") < 0 || bind_dev_node(root, "zero", "/dev/zero") < 0 || bind_dev_node(root, "urandom", "/dev/urandom") < 0 || bind_dev_node(root, "tty", "/dev/tty") < 0) {
        perror("ai-effect: device node");
        return -1;
    }
    if (mount_devpts(root) < 0) {
        return -1;
    }
    /* New mountpoints must not be created in the place. /nix/store and /run
     * stay readable from the place and gain host paths only in the overlay. */
    if (have_place_root && (overlay_if_present(root, "/nix/store") < 0 || overlay_if_present(root, "/run") < 0)) {
        return -1;
    }
    for (i = 0; i < nbinds; i++) {
        if (bind_one(root, &binds[i], project) < 0) {
            return -1;
        }
    }
    if (join_root(path, sizeof path, root, "/proc") < 0 || ensure_dir(path) < 0) {
        perror("ai-effect: /proc");
        return -1;
    }
    if (mount("proc", path, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, "subset=pid") < 0 && mount("proc", path, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) {
        perror("ai-effect: proc");
        return -1;
    }
    if (chdir(root) < 0) {
        perror("ai-effect: chdir");
        return -1;
    }
    /* The place root may refuse a new directory (the container's / is not
     * writable). /dev is a tmpfs this process mounted, so put_old is created
     * there and never in the place. */
    if (mkdir("dev/put_old", 0755) < 0 && errno != EEXIST) {
        perror("ai-effect: put_old");
        return -1;
    }
    if (syscall(SYS_pivot_root, ".", "dev/put_old") < 0) {
        perror("ai-effect: pivot_root");
        return -1;
    }
    if (umount2("dev/put_old", MNT_DETACH) < 0) {
        perror("ai-effect: umount old root");
        return -1;
    }
    if (rmdir("dev/put_old") < 0) {
        perror("ai-effect: rmdir put_old");
        return -1;
    }
    if (chdir("/") < 0 || chdir(project) < 0) {
        fprintf(stderr, "ai-effect: %s: %s\n", project, strerror(errno));
        return -1;
    }
    return 0;
}

static int status_code(int status) {
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}

static int child_b(int sock, const char *project, char **argv) {
    char tmpl[] = "/tmp/ai-effect-XXXXXX";
    char *base;
    char msg[4200];
    int wr;
    pid_t pid;
    int status = 0;
    struct sigaction sa;
    if (unshare(CLONE_NEWNS) < 0) {
        perror("ai-effect: unshare mount");
        return 1;
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) {
        perror("ai-effect: private mounts");
        return 1;
    }
    base = mkdtemp(tmpl);
    if (base == NULL) {
        perror("ai-effect: mkdtemp");
        (void)write_full(sock, "E\n", 2);
        return 1;
    }
    wr = snprintf(msg, sizeof msg, "P%s\n", base);
    if (wr < 0 || wr >= (int)sizeof msg || write_full(sock, msg, (size_t)wr) < 0) {
        return 1;
    }
    close(sock);
    if (build_root(base, project) < 0) {
        return 1;
    }
    pid = fork();
    if (pid < 0) {
        perror("ai-effect: fork");
        return 1;
    }
    if (pid == 0) {
        if (drop_caps() < 0) {
            _exit(127);
        }
        close_high_fds();
        execv(argv[0], argv);
        perror("ai-effect: exec");
        _exit(127);
    }
    harness_pid = pid;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = forward_signal;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    for (;;) {
        pid_t got = waitpid(-1, &status, 0);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 1;
        }
        if (got == pid) {
            return status_code(status);
        }
    }
}

static int child_a(int sock, const char *project, char **argv) {
    char ready = 0;
    pid_t pid;
    int status = 0;
    if (unshare(CLONE_NEWUSER) < 0) {
        perror("ai-effect: unshare user");
        return 1;
    }
    if (write_full(sock, "U", 1) < 0) {
        return 1;
    }
    if (read_full(sock, &ready, 1) < 0 || ready != 'M') {
        return 1;
    }
    if (unshare(CLONE_NEWPID) < 0) {
        perror("ai-effect: unshare pid");
        return 1;
    }
    pid = fork();
    if (pid < 0) {
        perror("ai-effect: fork");
        return 1;
    }
    if (pid == 0) {
        _exit(child_b(sock, project, argv));
    }
    close(sock);
    if (waitpid(pid, &status, 0) < 0) {
        return 1;
    }
    return status_code(status);
}

static int read_byte_timeout(int fd, char *out, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    for (;;) {
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (pr == 0) {
            return -1;
        }
        {
            ssize_t n = read(fd, out, 1);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return -1;
            }
            return n == 1 ? 0 : -1;
        }
    }
}

static int read_line_timeout(int fd, char *buf, size_t cap) {
    size_t n = 0;
    if (cap == 0) {
        return -1;
    }
    while (n + 1 < cap) {
        char c = 0;
        if (read_byte_timeout(fd, &c, n == 0 ? 10000 : 1000) < 0) {
            return -1;
        }
        buf[n++] = c;
        if (c == '\n') {
            break;
        }
    }
    buf[n] = '\0';
    return (int)n;
}

static int write_text_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    size_t n;
    int rc;
    if (fd < 0) {
        return -1;
    }
    n = strlen(text);
    rc = write_full(fd, text, n);
    close(fd);
    return rc;
}

static int map_ids(pid_t pid) {
    char path[64];
    char text[64];
    int wr;
    wr = snprintf(path, sizeof path, "/proc/%d/setgroups", (int)pid);
    if (wr < 0 || wr >= (int)sizeof path || write_text_file(path, "deny\n") < 0) {
        return -1;
    }
    wr = snprintf(path, sizeof path, "/proc/%d/uid_map", (int)pid);
    if (wr < 0 || wr >= (int)sizeof path) {
        return -1;
    }
    wr = snprintf(text, sizeof text, "0 %u 1\n", (unsigned)getuid());
    if (wr < 0 || wr >= (int)sizeof text || write_text_file(path, text) < 0) {
        return -1;
    }
    wr = snprintf(path, sizeof path, "/proc/%d/gid_map", (int)pid);
    if (wr < 0 || wr >= (int)sizeof path) {
        return -1;
    }
    wr = snprintf(text, sizeof text, "0 %u 1\n", (unsigned)getgid());
    if (wr < 0 || wr >= (int)sizeof text || write_text_file(path, text) < 0) {
        return -1;
    }
    return 0;
}

static int place_has_dir(const char *root, const char *abs) {
    char path[8192];
    struct stat st;
    if (join_root(path, sizeof path, root, abs) < 0) {
        return -1;
    }
    if (stat(path, &st) < 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }
    return 0;
}

static int accept_root(const char *src, const char *proj) {
    char resolved[4096];
    struct stat st;
    if (!path_ok(src)) {
        fprintf(stderr, "ai-effect: refused root %s\n", src);
        return -1;
    }
    if (realpath(src, resolved) == NULL) {
        fprintf(stderr, "ai-effect: %s: %s\n", src, strerror(errno));
        return -1;
    }
    if (forbidden_src(resolved) || !path_ok(resolved) || strlen(resolved) >= sizeof place_root) {
        fprintf(stderr, "ai-effect: refused root %s\n", src);
        return -1;
    }
    if (stat(resolved, &st) < 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "ai-effect: root is not a directory\n");
        return -1;
    }
    if (proj != NULL && place_has_dir(resolved, proj) < 0) {
        fprintf(stderr, "ai-effect: %s is not inside the root\n", proj);
        return -1;
    }
    memcpy(place_root, resolved, strlen(resolved) + 1);
    have_place_root = 1;
    return 0;
}

static int parse_launch(int argc, char **argv, const char **project, const char **mount, char ***prog) {
    const char *proj = NULL;
    const char *mnt = NULL;
    const char *root_arg = NULL;
    int i;
    nbinds = 0;
    have_place_root = 0;
    place_root[0] = '\0';
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ai-effect: launch needs a program after --\n");
                return 2;
            }
            *prog = argv + i + 1;
            break;
        }
        if ((strcmp(argv[i], "--bind") == 0 || strcmp(argv[i], "--ro-bind") == 0) && i + 2 < argc) {
            int ro = strcmp(argv[i], "--ro-bind") == 0;
            if (add_bind(argv[i + 1], argv[i + 2], ro) < 0) {
                return 2;
            }
            i += 2;
            continue;
        }
        if (strcmp(argv[i], "--project") == 0 && i + 1 < argc && strcmp(argv[i + 1], "--") != 0) {
            proj = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--mount") == 0 && i + 1 < argc && strcmp(argv[i + 1], "--") != 0) {
            mnt = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc && strcmp(argv[i + 1], "--") != 0) {
            root_arg = argv[++i];
            continue;
        }
        fprintf(stderr, "ai-effect: unknown argument %s\n", argv[i]);
        return 2;
    }
    if (proj == NULL || *prog == NULL) {
        fprintf(stderr, "ai-effect: launch needs --project and -- PROGRAM\n");
        return 2;
    }
    if (!path_ok(proj) || (mnt != NULL && !path_ok(mnt))) {
        fprintf(stderr, "ai-effect: --project must be an absolute directory\n");
        return 2;
    }
    if ((*prog)[0] == NULL || (*prog)[0][0] != '/') {
        fprintf(stderr, "ai-effect: the program must be absolute\n");
        return 2;
    }
    if (root_arg != NULL && accept_root(root_arg, proj) < 0) {
        return 2;
    }
    /* --root already contains the project. --mount still overlays it. */
    if (root_arg == NULL || mnt != NULL) {
        if (add_bind(mnt != NULL ? mnt : proj, proj, 0) < 0) {
            return 2;
        }
    }
    if (!dst_covers((*prog)[0]) && add_bind((*prog)[0], (*prog)[0], 1) < 0) {
        return 2;
    }
    *project = proj;
    *mount = mnt != NULL ? mnt : proj;
    return 0;
}

static int launch(int argc, char **argv) {
    const char *project = NULL;
    const char *mount = NULL;
    char **prog = NULL;
    int sv[2];
    int parsed;
    int status = 0;
    pid_t pid;
    char ready = 0;
    char line[4200];
    (void)mount;
    parsed = parse_launch(argc, argv, &project, &mount, &prog);
    if (parsed != 0) {
        return parsed;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {
        perror("ai-effect: socketpair");
        return 1;
    }
    pid = fork();
    if (pid < 0) {
        perror("ai-effect: fork");
        close(sv[0]);
        close(sv[1]);
        return 1;
    }
    if (pid == 0) {
        close(sv[0]);
        _exit(child_a(sv[1], project, prog));
    }
    close(sv[1]);
    if (read_byte_timeout(sv[0], &ready, 10000) < 0 || ready != 'U') {
        fprintf(stderr, "ai-effect: user namespace setup failed\n");
        close(sv[0]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return 1;
    }
    if (map_ids(pid) < 0) {
        perror("ai-effect: uid map");
        (void)write_full(sv[0], "E", 1);
        close(sv[0]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return 1;
    }
    if (write_full(sv[0], "M", 1) < 0 || read_line_timeout(sv[0], line, sizeof line) < 0) {
        fprintf(stderr, "ai-effect: jail setup failed\n");
        close(sv[0]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return 1;
    }
    close(sv[0]);
    if (waitpid(pid, &status, 0) < 0) {
        return 1;
    }
    if (line[0] == 'P') {
        char *path = line + 1;
        size_t n = strlen(path);
        if (n > 0 && path[n - 1] == '\n') {
            path[n - 1] = '\0';
        }
        /* The namespace is gone. This only removes the empty directory on the host. */
        (void)rmdir(path);
    }
    return status_code(status);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 2 && strcmp(argv[1], "supervise") == 0) {
        return supervise(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "launch") == 0) {
        return launch(argc, argv);
    }
    return client(argc, argv);
}
