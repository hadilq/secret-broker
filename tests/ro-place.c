/* Build a read-only place and exec ai-effect launch against it.
 * The test process is multi-threaded, so this helper is the process that
 * enters the user and mount namespaces.
 *
 * Usage: ro-place AI-EFFECT MOCK WORK
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int write_full(int fd, const char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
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

static int copy_file(const char *src, const char *dst) {
    char buf[8192];
    int in = open(src, O_RDONLY | O_CLOEXEC);
    int out;
    ssize_t n;
    if (in < 0) {
        return -1;
    }
    out = open(dst, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof buf)) > 0) {
        if (write_full(out, buf, (size_t)n) < 0) {
            close(in);
            close(out);
            return -1;
        }
    }
    close(in);
    close(out);
    return n < 0 ? -1 : 0;
}

static int ensure_abs(const char *root, const char *abs) {
    char dest[8192];
    int wr = snprintf(dest, sizeof dest, "%s%s", root, abs);
    if (wr < 0 || wr >= (int)sizeof dest || mkdir_parents(dest) < 0 || ensure_dir(dest) < 0) {
        return -1;
    }
    return 0;
}

static int setup_ro(const char *root, const char *mock) {
    char dest[8192];
    char inside[8192];
    int wr;
    int fd;
    const char *dirs[] = {"/dev", "/tmp", "/proc", "/home/dev/src", NULL};
    int i;
    if (mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755") < 0) {
        perror("ro-place: tmpfs");
        return -1;
    }
    for (i = 0; dirs[i] != NULL; i++) {
        if (ensure_abs(root, dirs[i]) < 0) {
            perror("ro-place: directory");
            return -1;
        }
    }
    wr = snprintf(inside, sizeof inside, "%s/home/dev/src/inside.txt", root);
    if (wr < 0 || wr >= (int)sizeof inside) {
        return -1;
    }
    fd = open(inside, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0 || write_full(fd, "INSIDE-OK\n", 10) < 0) {
        perror("ro-place: inside");
        if (fd >= 0) {
            close(fd);
        }
        return -1;
    }
    close(fd);
    wr = snprintf(dest, sizeof dest, "%s%s", root, mock);
    if (wr < 0 || wr >= (int)sizeof dest || mkdir_parents(dest) < 0 || copy_file(mock, dest) < 0) {
        perror("ro-place: mock");
        return -1;
    }
    if (mount(NULL, root, NULL, MS_REMOUNT | MS_RDONLY, NULL) < 0) {
        perror("ro-place: remount");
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

static int child_place(int sock, char **argv) {
    char ready = 0;
    if (unshare(CLONE_NEWUSER) < 0) {
        perror("ro-place: unshare user");
        return 1;
    }
    if (write_full(sock, "U", 1) < 0 || read(sock, &ready, 1) != 1 || ready != 'M') {
        return 1;
    }
    if (unshare(CLONE_NEWNS) < 0) {
        perror("ro-place: unshare mount");
        return 1;
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) {
        perror("ro-place: private");
        return 1;
    }
    if (setup_ro(argv[3], argv[2]) < 0) {
        return 1;
    }
    execl(argv[1], argv[1], "launch", "--root", argv[3], "--project", "/home/dev/src", "--", argv[2], "putold", (char *)NULL);
    perror("ro-place: exec");
    return 127;
}

int main(int argc, char **argv) {
    int sv[2];
    pid_t pid;
    char ready = 0;
    int status = 0;
    if (argc != 4) {
        fprintf(stderr, "usage: ro-place AI-EFFECT MOCK WORK\n");
        return 2;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        perror("ro-place: socketpair");
        return 1;
    }
    pid = fork();
    if (pid < 0) {
        perror("ro-place: fork");
        return 1;
    }
    if (pid == 0) {
        close(sv[0]);
        _exit(child_place(sv[1], argv));
    }
    close(sv[1]);
    if (read(sv[0], &ready, 1) != 1 || ready != 'U' || map_ids(pid) < 0 || write_full(sv[0], "M", 1) < 0) {
        perror("ro-place: map");
        kill(pid, SIGKILL);
        return 1;
    }
    if (waitpid(pid, &status, 0) < 0) {
        return 1;
    }
    return status_code(status);
}
