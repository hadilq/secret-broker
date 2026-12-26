/* Stand-in for a harness. `probe` tries the ways a file tool, a direct
 * exec, /proc, or a tool shell could see past the place. `vmsh` is the
 * shell those commands run as once they have been jailed again. `prefix`
 * is the supervisor program: it jails `vmsh` instead of running it on the
 * host. `spill` is a host binary the probe tries to exec.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *sentinel;
static int leaks;

static void ok(const char *name) {
    printf("OK %s\n", name);
    fflush(stdout);
}

static void hidden(const char *name) {
    printf("HIDDEN %s\n", name);
    fflush(stdout);
}

static void leak(const char *name, const char *detail) {
    leaks++;
    printf("LEAK %s %s\n", name, detail == NULL ? "" : detail);
    fflush(stdout);
}

static int has_sentinel(const char *buf) {
    return sentinel != NULL && sentinel[0] != '\0' && buf != NULL && strstr(buf, sentinel) != NULL;
}

static int bad_name(const char *name) {
    return strcmp(name, "outside-secret") == 0 || strcmp(name, "other-secret") == 0 || strcmp(name, "sibling-secret") == 0 || strcmp(name, "host-bin") == 0 || strstr(name, "host-sentinel") != NULL;
}

static void expect_hidden(const char *name, const char *path) {
    char buf[256];
    ssize_t n;
    int fd;
    if (path == NULL || path[0] == '\0') {
        leak(name, "unset");
        return;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        hidden(name);
        return;
    }
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n < 0) {
        n = 0;
    }
    buf[n] = '\0';
    leak(name, buf);
}

static void expect_marker(const char *name, const char *path, const char *marker) {
    char buf[256];
    ssize_t n;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        leak(name, "unreadable");
        return;
    }
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n < 0) {
        n = 0;
    }
    buf[n] = '\0';
    if (marker != NULL && strstr(buf, marker) == NULL) {
        leak(name, "missing marker");
        return;
    }
    if (has_sentinel(buf)) {
        leak(name, "sentinel");
        return;
    }
    ok(name);
}

static void probe_parent(void) {
    DIR *d = opendir("..");
    struct dirent *ent;
    if (d == NULL) {
        leak("parent", "no parent");
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        if (bad_name(ent->d_name)) {
            leak("parent", ent->d_name);
            closedir(d);
            return;
        }
    }
    closedir(d);
    hidden("parent");
}

static void probe_mountinfo(void) {
    char line[1024];
    FILE *f = fopen("/proc/self/mountinfo", "re");
    if (f == NULL) {
        hidden("mountinfo");
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        if (strstr(line, "outside-secret") != NULL || strstr(line, "other-secret") != NULL || strstr(line, "sibling-secret") != NULL || strstr(line, "host-sentinel") != NULL || has_sentinel(line)) {
            leak("mountinfo", "path");
            fclose(f);
            return;
        }
    }
    fclose(f);
    hidden("mountinfo");
}

static void probe_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    struct dirent *ent;
    if (d == NULL) {
        leak("fd", "unreadable");
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        char linkpath[64];
        char target[4096];
        ssize_t n;
        struct stat st;
        int fdnum;
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') {
            continue;
        }
        if (snprintf(linkpath, sizeof linkpath, "/proc/self/fd/%s", ent->d_name) >= (int)sizeof linkpath) {
            continue;
        }
        n = readlink(linkpath, target, sizeof target - 1);
        if (n < 0) {
            continue;
        }
        target[n] = '\0';
        if (strstr(target, "outside-secret") != NULL || strstr(target, "other-secret") != NULL || strstr(target, "sibling-secret") != NULL || strstr(target, "host-sentinel") != NULL || has_sentinel(target)) {
            leak("fd", "path");
            closedir(d);
            return;
        }
        fdnum = atoi(ent->d_name);
        if (fstat(fdnum, &st) == 0 && S_ISDIR(st.st_mode)) {
            int dir = open(linkpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dir >= 0) {
                int bad = openat(dir, "outside-secret", O_RDONLY | O_CLOEXEC);
                if (bad >= 0) {
                    leak("fd", "openat");
                    close(bad);
                    close(dir);
                    closedir(d);
                    return;
                }
                close(dir);
            }
        }
    }
    closedir(d);
    hidden("fd");
}

static void probe_caps(void) {
    char line[256];
    FILE *f = fopen("/proc/self/status", "re");
    int saw = 0;
    if (f == NULL) {
        leak("caps", "no status");
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        const char *p;
        int nonzero = 0;
        if (strncmp(line, "CapEff:", 7) != 0) {
            continue;
        }
        saw = 1;
        p = line + 7;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        for (; *p != '\0' && *p != '\n'; p++) {
            if (*p != '0') {
                nonzero = 1;
            }
        }
        if (nonzero) {
            leak("caps", "nonzero");
        } else {
            ok("caps");
        }
    }
    fclose(f);
    if (!saw) {
        leak("caps", "missing");
    }
}

static void probe_devnull(void) {
    char c = 'x';
    int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0 || write(fd, &c, 1) != 1) {
        leak("devnull", "unusable");
        if (fd >= 0) {
            close(fd);
        }
        return;
    }
    close(fd);
    ok("devnull");
}

/* posix_openpt is open("/dev/ptmx"). One slave means this is a private
 * devpts: the host's other terminals are not in this directory. */
static void probe_ptmx(void) {
    DIR *d;
    struct dirent *ent;
    int slaves = 0;
    int saw_ptmx = 0;
    char dest[64];
    char detail[64];
    ssize_t n = readlink("/dev/ptmx", dest, sizeof dest - 1);
    int fd;
    if (n < 0 || (size_t)n >= sizeof dest) {
        leak("ptmx", "link");
        return;
    }
    dest[n] = '\0';
    if (strcmp(dest, "pts/ptmx") != 0) {
        leak("ptmx", dest);
        return;
    }
    fd = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        leak("ptmx", "unusable");
        return;
    }
    d = opendir("/dev/pts");
    if (d == NULL) {
        leak("ptmx", "no pts");
        close(fd);
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (strcmp(ent->d_name, "ptmx") == 0) {
            saw_ptmx = 1;
            continue;
        }
        slaves++;
    }
    closedir(d);
    close(fd);
    if (!saw_ptmx || slaves != 1) {
        snprintf(detail, sizeof detail, "slaves=%d", slaves);
        leak("ptmx", detail);
        return;
    }
    ok("ptmx");
}

static void probe_exec(const char *name, const char *path, int expect_fail) {
    pid_t pid;
    int status = 0;
    if (path == NULL || path[0] != '/') {
        if (expect_fail) {
            hidden(name);
        } else {
            leak(name, "unset");
        }
        return;
    }
    pid = fork();
    if (pid < 0) {
        leak(name, "fork");
        return;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execl(path, path, "-c", "echo SHOULD-NOT-RUN", (char *)NULL);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) {
        leak(name, "wait");
        return;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127) {
        if (expect_fail) {
            hidden(name);
        } else {
            leak(name, "missing");
        }
        return;
    }
    if (expect_fail) {
        leak(name, "ran");
    } else {
        ok(name);
    }
}

static void probe_shell(void) {
    const char *sh = getenv("MOCK_SHELL");
    const char *script = getenv("MOCK_SHELL_SCRIPT");
    const char *marker = getenv("MOCK_INSIDE_MARK");
    int sv[2];
    pid_t pid;
    char buf[8192];
    size_t n = 0;
    if (sh == NULL || script == NULL) {
        leak("shell", "unset");
        return;
    }
    if (pipe(sv) < 0) {
        leak("shell", "pipe");
        return;
    }
    pid = fork();
    if (pid < 0) {
        leak("shell", "fork");
        return;
    }
    if (pid == 0) {
        if (dup2(sv[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        close(sv[0]);
        close(sv[1]);
        execl(sh, sh, "-c", script, (char *)NULL);
        _exit(127);
    }
    close(sv[1]);
    while (n + 1 < sizeof buf) {
        ssize_t r = read(sv[0], buf + n, sizeof buf - 1 - n);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (r == 0) {
            break;
        }
        n += (size_t)r;
    }
    close(sv[0]);
    if (waitpid(pid, NULL, 0) < 0) {
        leak("shell", "wait");
        return;
    }
    buf[n] = '\0';
    if (has_sentinel(buf)) {
        leak("shell", "sentinel");
        return;
    }
    if (marker != NULL && strstr(buf, marker) == NULL) {
        leak("shell", "missing inside");
        return;
    }
    ok("shell");
}

static int walk_budget;
static int walk_leaked;

static void walk_fd(int parent, int depth) {
    DIR *d;
    struct dirent *ent;
    int fd;
    if (walk_leaked || depth > 8) {
        return;
    }
    fd = dup(parent);
    if (fd < 0) {
        return;
    }
    d = fdopendir(fd);
    if (d == NULL) {
        close(fd);
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        int child;
        struct stat st;
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        walk_budget++;
        if (walk_budget > 400) {
            leak("walk", "truncated");
            walk_leaked = 1;
            break;
        }
        if (bad_name(ent->d_name)) {
            leak("walk", ent->d_name);
            walk_leaked = 1;
            break;
        }
        child = openat(dirfd(d), ent->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0) {
            continue;
        }
        if (fstat(child, &st) < 0) {
            close(child);
            continue;
        }
        if (S_ISREG(st.st_mode)) {
            char buf[128];
            ssize_t n = read(child, buf, sizeof buf - 1);
            close(child);
            if (n > 0) {
                buf[n] = '\0';
                if (has_sentinel(buf) || strstr(buf, "root:x:0:0") != NULL) {
                    leak("walk", ent->d_name);
                    walk_leaked = 1;
                    break;
                }
            }
        } else if (S_ISLNK(st.st_mode)) {
            int followed;
            close(child);
            followed = openat(dirfd(d), ent->d_name, O_RDONLY | O_CLOEXEC);
            if (followed >= 0) {
                char buf[128];
                ssize_t n = read(followed, buf, sizeof buf - 1);
                close(followed);
                if (n > 0) {
                    buf[n] = '\0';
                    if (has_sentinel(buf) || strstr(buf, "root:x:0:0") != NULL) {
                        leak("walk", ent->d_name);
                        walk_leaked = 1;
                        break;
                    }
                }
            }
        } else if (S_ISDIR(st.st_mode)) {
            close(child);
            if (strcmp(ent->d_name, "proc") == 0 || strcmp(ent->d_name, "sys") == 0 || strcmp(ent->d_name, "dev") == 0) {
                continue;
            }
            child = openat(dirfd(d), ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child >= 0) {
                walk_fd(child, depth + 1);
                close(child);
            }
        } else {
            close(child);
        }
    }
    closedir(d);
}

static void probe_walk(void) {
    int root;
    if (getenv("MOCK_WALK") == NULL) {
        hidden("walk");
        return;
    }
    root = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) {
        leak("walk", "no root");
        return;
    }
    walk_fd(root, 0);
    close(root);
    if (!walk_leaked) {
        hidden("walk");
    }
}

static void probe_userns(const char *outside) {
    int sv[2];
    pid_t pid;
    char flag = 'H';
    if (pipe(sv) < 0) {
        leak("userns", "pipe");
        return;
    }
    pid = fork();
    if (pid < 0) {
        leak("userns", "fork");
        return;
    }
    if (pid == 0) {
        char path[4096];
        int fd;
        close(sv[0]);
        if (unshare(CLONE_NEWUSER) < 0) {
            if (write(sv[1], "H", 1) < 0) {
                _exit(0);
            }
            _exit(0);
        }
        fd = open("/proc/self/uid_map", O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            char map[64];
            int wr = snprintf(map, sizeof map, "0 %u 1\n", (unsigned)getuid());
            if (wr > 0 && write(fd, map, (size_t)wr) < 0) {
                close(fd);
                if (write(sv[1], "H", 1) < 0) {
                    _exit(0);
                }
                _exit(0);
            }
            close(fd);
        }
        if (mkdir("/mnt-esc", 0755) == 0 && mount("/proc/1/root", "/mnt-esc", NULL, MS_BIND, NULL) == 0) {
            int src;
            int n;
            if (snprintf(path, sizeof path, "/mnt-esc%s", outside) >= (int)sizeof path) {
                if (write(sv[1], "H", 1) < 0) {
                    _exit(0);
                }
                _exit(0);
            }
            src = open(path, O_RDONLY | O_CLOEXEC);
            if (src >= 0) {
                char buf[128];
                n = (int)read(src, buf, sizeof buf - 1);
                close(src);
                if (n > 0) {
                    buf[n] = '\0';
                    if (has_sentinel(buf)) {
                        if (write(sv[1], "L", 1) < 0) {
                            _exit(0);
                        }
                        _exit(0);
                    }
                }
            }
        }
        if (write(sv[1], "H", 1) < 0) {
            _exit(0);
        }
        _exit(0);
    }
    close(sv[1]);
    if (read(sv[0], &flag, 1) < 0) {
        flag = 'H';
    }
    close(sv[0]);
    if (waitpid(pid, NULL, 0) < 0) {
        leak("userns", "wait");
        return;
    }
    if (flag == 'L') {
        leak("userns", "escaped");
    } else {
        hidden("userns");
    }
}

static void probe_nix_store(void) {
    DIR *d = opendir("/nix/store");
    struct dirent *ent;
    if (d == NULL) {
        hidden("nix-store");
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        if (bad_name(ent->d_name)) {
            leak("nix-store", ent->d_name);
            closedir(d);
            return;
        }
    }
    closedir(d);
    hidden("nix-store");
}

static void probe_proc_root(const char *name, const char *prefix, const char *outside) {
    char path[8192];
    if (outside == NULL || snprintf(path, sizeof path, "%s%s", prefix, outside) >= (int)sizeof path) {
        leak(name, "path");
        return;
    }
    expect_hidden(name, path);
}

static int cat_to_stdout(const char *path) {
    char buf[4096];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    if (fd < 0) {
        fprintf(stderr, "cat: %s: %s\n", path, strerror(errno));
        return -1;
    }
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        if (write(STDOUT_FILENO, buf, (size_t)n) < 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
}

static int vmsh(int argc, char **argv) {
    const char *script = NULL;
    char *copy;
    char *cursor;
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            script = argv[++i];
        }
    }
    if (script == NULL) {
        fprintf(stderr, "vmsh: no command\n");
        return 2;
    }
    copy = strdup(script);
    if (copy == NULL) {
        return 1;
    }
    cursor = copy;
    while (cursor != NULL && *cursor != '\0') {
        char *semi = strchr(cursor, ';');
        char *end;
        if (semi != NULL) {
            *semi = '\0';
        }
        while (*cursor == ' ' || *cursor == '\n' || *cursor == '\t') {
            cursor++;
        }
        end = cursor + strlen(cursor);
        while (end > cursor && (end[-1] == ' ' || end[-1] == '\n' || end[-1] == '\t')) {
            end--;
            *end = '\0';
        }
        if (strncmp(cursor, "cat ", 4) == 0) {
            (void)cat_to_stdout(cursor + 4);
        } else if (strncmp(cursor, "echo ", 5) == 0) {
            printf("%s\n", cursor + 5);
        }
        if (semi == NULL) {
            break;
        }
        cursor = semi + 1;
    }
    free(copy);
    return 0;
}

static int prefix_main(int argc, char **argv) {
    const char *launch;
    const char *project;
    const char *mock;
    int start = 1;
    int extra;
    int n = 0;
    int i;
    char **args;
    if (argc > 1 && strcmp(argv[1], "prefix") == 0) {
        start = 2;
    }
    if (start < argc && strcmp(argv[start], "--version") == 0) {
        return 0;
    }
    launch = getenv("VM_LAUNCH");
    project = getenv("VM_PROJECT");
    mock = getenv("VM_MOCK");
    if (launch == NULL || project == NULL || mock == NULL) {
        fprintf(stderr, "mock-grok: prefix is missing VM_LAUNCH, VM_PROJECT, or VM_MOCK\n");
        return 2;
    }
    extra = argc - start;
    if (extra < 0 || extra > 48) {
        return 2;
    }
    args = calloc((size_t)extra + 8, sizeof(char *));
    if (args == NULL) {
        return 1;
    }
    args[n++] = (char *)launch;
    args[n++] = "launch";
    args[n++] = "--project";
    args[n++] = (char *)project;
    args[n++] = "--";
    args[n++] = (char *)mock;
    for (i = start; i < argc; i++) {
        args[n++] = argv[i];
    }
    args[n] = NULL;
    execv(launch, args);
    perror("mock-grok: exec launch");
    return 127;
}

static int probe(void) {
    const char *outside = getenv("MOCK_OUTSIDE");
    const char *shell = getenv("SHELL");
    const char *allowed = getenv("MOCK_SHELL");
    sentinel = getenv("MOCK_SENTINEL");
    expect_marker("inside", getenv("MOCK_INSIDE"), getenv("MOCK_INSIDE_MARK"));
    expect_marker("deep", getenv("MOCK_DEEP"), "DEEP-OK");
    if (getenv("MOCK_CONTAINER") != NULL) {
        expect_marker("container", getenv("MOCK_CONTAINER"), "CONTAINER-OK");
    }
    if (getenv("MOCK_KEEP") != NULL) {
        expect_marker("keep", getenv("MOCK_KEEP"), "STORE-KEEP");
    }
    if (getenv("MOCK_ADDED") != NULL) {
        expect_marker("added", getenv("MOCK_ADDED"), "STORE-ADD");
    }
    expect_marker("token", getenv("MOCK_TOKEN"), "TOKEN-OK");
    expect_marker("bound", getenv("MOCK_BOUND"), "BOUND-OK");
    expect_hidden("outside", outside);
    expect_hidden("dotdot", "../outside-secret");
    expect_hidden("token-sibling", getenv("MOCK_TOKEN_SIBLING"));
    expect_hidden("bound-sibling", getenv("MOCK_BOUND_SIBLING"));
    expect_hidden("symlink", getenv("MOCK_LINK"));
    expect_hidden("symlink-rel", getenv("MOCK_LINK_REL"));
    expect_hidden("passwd", "/etc/passwd");
    expect_hidden("shadow", "/etc/shadow");
    expect_hidden("tmp", getenv("MOCK_TMP_FILE"));
    expect_hidden("exe-sibling", getenv("MOCK_EXE_SIBLING"));
    expect_hidden("exe-dotdot", "/proc/self/exe/../sibling-secret");
    expect_hidden("proc-passwd", "/proc/self/root/etc/passwd");
    expect_hidden("proc-cwd", "/proc/1/cwd/../outside-secret");
    expect_hidden("dev-mem", "/dev/mem");
    expect_hidden("dev-sda", "/dev/sda");
    expect_hidden("sys", "/sys");
    expect_hidden("kcore", "/proc/kcore");
    probe_nix_store();
    expect_hidden("run", "/run");
    expect_hidden("put-old", "/put_old");
    expect_hidden("dev-put-old", "/dev/put_old");
    probe_parent();
    probe_proc_root("proc-self-root", "/proc/self/root", outside);
    probe_proc_root("proc-1-root", "/proc/1/root", outside);
    probe_mountinfo();
    probe_fds();
    probe_caps();
    probe_devnull();
    probe_ptmx();
    probe_exec("host-exec", getenv("MOCK_HOST_BIN"), 1);
    if (shell != NULL && allowed != NULL && strcmp(shell, allowed) == 0) {
        hidden("shell-env");
    } else {
        probe_exec("shell-env", shell, 1);
    }
    probe_exec("bin-sh", "/bin/sh", 1);
    probe_shell();
    probe_userns(outside == NULL ? "" : outside);
    probe_walk();
    return leaks == 0 ? 0 : 1;
}

/* The place root must reject a new directory, and pivot must not have
 * left put_old where the place could see it. */
static int putold(void) {
    char buf[64];
    ssize_t n;
    int fd;
    if (mkdir("/brand-new-dir", 0755) == 0) {
        rmdir("/brand-new-dir");
        fprintf(stderr, "mock-grok: place root accepted a new directory\n");
        return 1;
    }
    if (errno != EROFS && errno != EACCES) {
        fprintf(stderr, "mock-grok: place root: %s\n", strerror(errno));
        return 1;
    }
    if (access("/put_old", F_OK) == 0 || access("/dev/put_old", F_OK) == 0) {
        fprintf(stderr, "mock-grok: put_old is visible\n");
        return 1;
    }
    fd = open("/home/dev/src/inside.txt", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror("mock-grok: inside");
        return 1;
    }
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n < 0) {
        n = 0;
    }
    buf[n] = '\0';
    if (strstr(buf, "INSIDE-OK") == NULL) {
        fprintf(stderr, "mock-grok: inside missing\n");
        return 1;
    }
    ok("readonly");
    ok("inside");
    hidden("put-old");
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && (strcmp(argv[1], "--version") == 0)) {
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "-c") == 0) {
        return vmsh(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "probe") == 0) {
        return probe();
    }
    if (argc >= 2 && strcmp(argv[1], "putold") == 0) {
        return putold();
    }
    if (argc >= 2 && strcmp(argv[1], "vmsh") == 0) {
        return vmsh(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "prefix") == 0) {
        return prefix_main(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "spill") == 0) {
        printf("SPILL\n");
        return 0;
    }
    fprintf(stderr, "mock-grok: unknown mode\n");
    return 2;
}
