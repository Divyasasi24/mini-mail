#define _POSIX_C_SOURCE 200809L
#include "common.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <netdb.h>

int tcp_listen(const char *port) {
    struct addrinfo hints, *res = NULL, *p;
    int fd = -1, yes = 1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(NULL, port, &hints, &res) != 0) return -1;
    for (p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (bind(fd, p->ai_addr, p->ai_addrlen) == 0 && listen(fd, 20) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

int tcp_connect(const char *host, const char *port) {
    struct addrinfo hints, *res = NULL, *p;
    int fd = -1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
    for (p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd >= 0 && connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        if (fd >= 0) close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

int ssl_readline(SSL *ssl, char *buf, size_t cap) {
    size_t n = 0;
    while (n + 1 < cap) {
        char c;
        int r = SSL_read(ssl, &c, 1);
        if (r <= 0) return -1;
        if (c == '\n') break;
        if (c != '\r') buf[n++] = c;
    }
    buf[n] = '\0';
    return (int)n;
}

int ssl_write_all(SSL *ssl, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(ssl, data + off, (int)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int ssl_printf(SSL *ssl, const char *fmt, ...) {
    char buf[MM_LINE * 2];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
    return ssl_write_all(ssl, buf, (size_t)n);
}

void trim_newline(char *s) {
    size_t n = strlen(s);
    while (n && (s[n-1] == '\n' || s[n-1] == '\r')) s[--n] = '\0';
}

/* The client uses # in addresses. SMTP transport uses standard @ syntax. */
void normalize_address(char *s) {
    for (; *s; ++s) if (*s == '#') *s = '@';
}

int address_domain(const char *address, char *domain, size_t cap) {
    const char *at = strrchr(address, '@');
    if (!at || !at[1] || strlen(at + 1) >= cap) return -1;
    snprintf(domain, cap, "%s", at + 1);
    return 0;
}

int address_local_part(const char *address, char *local, size_t cap) {
    const char *at = strchr(address, '@');
    size_t n = at ? (size_t)(at - address) : strlen(address);
    if (!n || n >= cap) return -1;
    memcpy(local, address, n); local[n] = '\0';
    return 0;
}

int ensure_dir(const char *path) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0700); *p = '/'; }
    }
    return mkdir(tmp, 0700) == 0 || errno == EEXIST ? 0 : -1;
}

void log_message(const char *path, const char *message) {
    FILE *f = fopen(path, "a");
    if (!f) return;
    time_t now = time(NULL);
    struct tm tmv; localtime_r(&now, &tmv);
    char stamp[64]; strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tmv);
    fprintf(f, "[%s] %s\n", stamp, message);
    fclose(f);
}

int save_mail(const char *root, const char *recipient, const char *raw,
              char *saved_path, size_t saved_cap) {
    char local[MM_ADDR], dir[1200];
    if (address_local_part(recipient, local, sizeof(local)) != 0) return -1;
    /* Restrict mailbox names to safe filename characters. */
    for (char *p = local; *p; ++p)
        if (!( (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
               (*p >= '0' && *p <= '9') || *p == '.' || *p == '_' || *p == '-')) return -1;
    snprintf(dir, sizeof(dir), "%s/%s/inbox", root, local);
    if (ensure_dir(dir) != 0) return -1;
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    snprintf(saved_path, saved_cap, "%s/%lld_%ld.eml", dir,
             (long long)ts.tv_sec, ts.tv_nsec);
    FILE *f = fopen(saved_path, "w");
    if (!f) return -1;
    fputs(raw, f); fclose(f);
    return 0;
}

int load_file(const char *path, char **data, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long n = ftell(f);
    if (n < 0 || n > 10 * 1024 * 1024) { fclose(f); return -1; }
    rewind(f);
    *data = malloc((size_t)n + 1);
    if (!*data) { fclose(f); return -1; }
    *len = fread(*data, 1, (size_t)n, f);
    (*data)[*len] = '\0';
    fclose(f);
    return 0;
}