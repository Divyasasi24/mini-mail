#define _POSIX_C_SOURCE 200809L
#include "common.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <pthread.h>
#include <dirent.h>

static volatile sig_atomic_t stopping = 0;
static SSL_CTX *tls_ctx;
static char domain_name[256], storage_root[512], log_path[512];
static char smtp_port[16], imap_port[16];
static char peer_host[256] = "127.0.0.1", peer_port[16] = "";
static int smtp_fd = -1, imap_fd = -1;

static void stop_handler(int sig) { (void)sig; stopping = 1; }

static SSL_CTX *make_server_ctx(const char *cert, const char *key) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) <= 0 ||
        !SSL_CTX_check_private_key(ctx)) {
        SSL_CTX_free(ctx); return NULL;
    }
    return ctx;
}

static int is_local(const char *addr) {
    char d[256];
    return address_domain(addr, d, sizeof(d)) == 0 && strcasecmp(d, domain_name) == 0;
}

static int relay_to_peer(const char *from, const char *recipient, const char *raw) {
    if (!peer_port[0]) return -1;
    int fd = tcp_connect(peer_host, peer_port);
    if (fd < 0) return -1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = NULL;
    int ok = -1;
    if (!ctx) { close(fd); return -1; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); /* lab only; verify certificates in deployment */
    ssl = SSL_new(ctx); SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) <= 0) goto done;
    char line[MM_LINE];
    if (ssl_readline(ssl, line, sizeof(line)) < 0) goto done;
    ssl_printf(ssl, "EHLO minimail\r\n");
    if (ssl_readline(ssl, line, sizeof(line)) < 0) goto done;
    ssl_printf(ssl, "MAIL FROM:<%s>\r\n", from);
    if (ssl_readline(ssl, line, sizeof(line)) < 0 || strncmp(line, "250", 3)) goto done;
    ssl_printf(ssl, "RCPT TO:<%s>\r\n", recipient);
    if (ssl_readline(ssl, line, sizeof(line)) < 0 || strncmp(line, "250", 3)) goto done;
    ssl_printf(ssl, "DATA\r\n");
    if (ssl_readline(ssl, line, sizeof(line)) < 0 || strncmp(line, "354", 3)) goto done;
    ssl_write_all(ssl, raw, strlen(raw));
    if (raw[strlen(raw)-1] != '\n') ssl_write_all(ssl, "\r\n", 2);
    ssl_write_all(ssl, ".\r\n", 3);
    if (ssl_readline(ssl, line, sizeof(line)) < 0 || strncmp(line, "250", 3)) goto done;
    ssl_printf(ssl, "QUIT\r\n"); ok = 0;
done:
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    SSL_CTX_free(ctx); close(fd);
    return ok;
}

static void smtp_session(SSL *ssl) {
    char line[MM_LINE], from[MM_ADDR] = "", recipients[32][MM_ADDR];
    int nr = 0, in_data = 0;
    char *message = NULL; size_t used = 0, cap = 0;
    ssl_printf(ssl, "220 %s MiniMail SMTP ready\r\n", domain_name);
    while (!stopping && ssl_readline(ssl, line, sizeof(line)) >= 0) {
        if (in_data) {
            if (!strcmp(line, ".")) {
                in_data = 0;
                if (!message) message = strdup("");
                int delivered = 0;
                for (int i = 0; i < nr; ++i) {
                    int r = is_local(recipients[i]) ?
                        (save_mail(storage_root, recipients[i], message, line, sizeof(line)) == 0 ? 0 : -1) :
                        relay_to_peer(from, recipients[i], message);
                    if (r == 0) delivered++;
                }
                char logbuf[MM_LINE];
                snprintf(logbuf, sizeof(logbuf), "SMTP from=%s recipients=%d delivered=%d", from, nr, delivered);
                log_message(log_path, logbuf);
                ssl_printf(ssl, delivered == nr && nr ? "250 Message accepted for delivery\r\n" :
                           "451 One or more recipients could not be delivered\r\n");
                free(message); message = NULL; used = cap = 0; nr = 0; from[0] = '\0';
            } else {
                size_t n = strlen(line) + 2;
                if (used + n + 1 > cap) { cap = (used + n + 1) * 2; message = realloc(message, cap); }
                if (!message) { ssl_printf(ssl, "552 Message too large\r\n"); in_data = 0; continue; }
                memcpy(message + used, line, strlen(line)); used += strlen(line);
                message[used++] = '\r'; message[used++] = '\n'; message[used] = '\0';
            }
            continue;
        }
        if (!strncasecmp(line, "EHLO", 4) || !strncasecmp(line, "HELO", 4))
            ssl_printf(ssl, "250-%s\r\n250 SIZE 10485760\r\n", domain_name);
        else if (!strncasecmp(line, "MAIL FROM:", 10)) {
            snprintf(from, sizeof(from), "%s", line + 10);
            while (*from && (from[0] == '<' || from[0] == ' ')) memmove(from, from+1, strlen(from));
            char *e = strchr(from, '>'); if (e) *e = '\0';
            ssl_printf(ssl, "250 Sender OK\r\n");
        } else if (!strncasecmp(line, "RCPT TO:", 8)) {
            if (nr >= 32) ssl_printf(ssl, "452 Too many recipients\r\n");
            else {
                char a[MM_ADDR]; snprintf(a, sizeof(a), "%s", line + 8);
                while (*a && (a[0] == '<' || a[0] == ' ')) memmove(a, a+1, strlen(a));
                char *e = strchr(a, '>'); if (e) *e = '\0';
                snprintf(recipients[nr++], MM_ADDR, "%s", a);
                ssl_printf(ssl, "250 Recipient OK\r\n");
            }
        } else if (!strcasecmp(line, "DATA")) {
            if (!from[0] || !nr) ssl_printf(ssl, "503 Need MAIL FROM and RCPT TO\r\n");
            else { in_data = 1; ssl_printf(ssl, "354 End data with <CRLF>.<CRLF>\r\n"); }
        } else if (!strcasecmp(line, "RSET")) { from[0] = '\0'; nr = 0; ssl_printf(ssl, "250 Reset\r\n"); }
        else if (!strcasecmp(line, "NOOP")) ssl_printf(ssl, "250 OK\r\n");
        else if (!strcasecmp(line, "QUIT")) { ssl_printf(ssl, "221 Bye\r\n"); break; }
        else ssl_printf(ssl, "502 Command not implemented\r\n");
    }
    free(message);
}

static void imap_session(SSL *ssl) {
    char line[MM_LINE], local[MM_ADDR] = "";
    int authenticated = 0, selected = 0;
    ssl_printf(ssl, "* OK MiniMail IMAP4rev1 ready\r\n");
    while (!stopping && ssl_readline(ssl, line, sizeof(line)) >= 0) {
        char tag[32] = "A1", cmd[32] = "", arg[MM_ADDR] = "";
        sscanf(line, "%31s %31s %255s", tag, cmd, arg);
        if (!strcasecmp(cmd, "LOGIN")) {
            /* Demo authentication: user name must be a local mailbox.
               Add hashed-password verification before exposing this beyond localhost. */
            snprintf(local, sizeof(local), "%s", arg);
            authenticated = 1;
            ssl_printf(ssl, "%s OK LOGIN completed\r\n", tag);
        } else if (!strcasecmp(cmd, "SELECT") && authenticated) {
            selected = 1;
            ssl_printf(ssl, "* 0 EXISTS\r\n* 0 RECENT\r\n%s OK [READ-WRITE] SELECT completed\r\n", tag);
        } else if (!strcasecmp(cmd, "LIST") && authenticated) {
            ssl_printf(ssl, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n%s OK LIST completed\r\n", tag);
        } else if (!strcasecmp(cmd, "FETCH") && selected) {
            char dir[1024]; snprintf(dir, sizeof(dir), "%s/%s/inbox", storage_root, local);
            DIR *d = opendir(dir); int count = 0; struct dirent *de;
            if (d) {
                while ((de = readdir(d)) != NULL) {
                    if (de->d_name[0] == '.') continue;
                    char path[1400], *data = NULL; size_t len = 0;
                    snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
                    if (load_file(path, &data, &len) == 0) {
                        count++;
                        ssl_printf(ssl, "* %d FETCH (BODY[] {%zu}\r\n", count, len);
                        ssl_write_all(ssl, data, len); ssl_printf(ssl, ")\r\n");
                        free(data);
                    }
                }
                closedir(d);
            }
            ssl_printf(ssl, "%s OK FETCH completed\r\n", tag);
        } else if (!strcasecmp(cmd, "STORE") && selected) {
            ssl_printf(ssl, "%s OK STORE accepted (flags are a prototype)\r\n", tag);
        } else if (!strcasecmp(cmd, "EXPUNGE") && selected) {
            ssl_printf(ssl, "%s OK EXPUNGE completed\r\n", tag);
        } else if (!strcasecmp(cmd, "LOGOUT")) {
            ssl_printf(ssl, "* BYE Logging out\r\n%s OK LOGOUT completed\r\n", tag); break;
        } else ssl_printf(ssl, "%s BAD Unsupported command or authenticate/select first\r\n", tag);
    }
}

typedef struct { int fd; int is_imap; } Conn;
static void *connection_thread(void *vp) {
    Conn *c = vp; int fd = c->fd, is_imap = c->is_imap; free(c);
    SSL *ssl = SSL_new(tls_ctx);
    if (ssl) {
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) == 1) {
            if (is_imap) imap_session(ssl); else smtp_session(ssl);
        }
        SSL_shutdown(ssl); SSL_free(ssl);
    }
    close(fd);
    return NULL;
}

static void *accept_loop(void *vp) {
    int is_imap = *(int *)vp;
    int listen_fd = is_imap ? imap_fd : smtp_fd;
    while (!stopping) {
        struct sockaddr_storage ss; socklen_t sl = sizeof(ss);
        int fd = accept(listen_fd, (struct sockaddr *)&ss, &sl);
        if (fd < 0) { if (stopping) break; continue; }
        Conn *c = malloc(sizeof(*c)); if (!c) { close(fd); continue; }
        c->fd = fd; c->is_imap = is_imap;
        pthread_t t;
        if (pthread_create(&t, NULL, connection_thread, c) == 0) pthread_detach(t);
        else { free(c); close(fd); }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 7 || argc > 9) {
        fprintf(stderr, "Usage: %s DOMAIN SMTP_PORT IMAP_PORT STORAGE CERT KEY [PEER_HOST PEER_SMTP_PORT]\n", argv[0]);
        return 1;
    }
    snprintf(domain_name, sizeof(domain_name), "%s", argv[1]);
    snprintf(smtp_port, sizeof(smtp_port), "%s", argv[2]);
    snprintf(imap_port, sizeof(imap_port), "%s", argv[3]);
    snprintf(storage_root, sizeof(storage_root), "%s", argv[4]);
    snprintf(log_path, sizeof(log_path), "logs/%s.log", domain_name);
    if (argc == 9) { snprintf(peer_host, sizeof(peer_host), "%s", argv[7]); snprintf(peer_port, sizeof(peer_port), "%s", argv[8]); }
    signal(SIGINT, stop_handler); signal(SIGTERM, stop_handler); signal(SIGPIPE, SIG_IGN);
    ensure_dir(storage_root); ensure_dir("logs");
    SSL_library_init(); OpenSSL_add_all_algorithms(); SSL_load_error_strings();
    tls_ctx = make_server_ctx(argv[5], argv[6]);
    if (!tls_ctx) { fprintf(stderr, "TLS certificate/key error\n"); return 1; }
    smtp_fd = tcp_listen(smtp_port); imap_fd = tcp_listen(imap_port);
    if (smtp_fd < 0 || imap_fd < 0) { perror("listen"); return 1; }
    printf("%s running: SMTP TLS %s, IMAP TLS %s\n", domain_name, smtp_port, imap_port);
    int a = 0, b = 1; pthread_t ta, tb;
    pthread_create(&ta, NULL, accept_loop, &a);
    pthread_create(&tb, NULL, accept_loop, &b);
    while (!stopping) sleep(1);
    shutdown(smtp_fd, SHUT_RDWR); shutdown(imap_fd, SHUT_RDWR);
    close(smtp_fd); close(imap_fd);
    pthread_join(ta, NULL); pthread_join(tb, NULL);
    SSL_CTX_free(tls_ctx);
    log_message(log_path, "Server shut down gracefully");
    puts("Server stopped.");
    return 0;
}