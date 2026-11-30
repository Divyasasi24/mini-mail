#ifndef MINIMAIL_COMMON_H
#define MINIMAIL_COMMON_H

#include <openssl/ssl.h>
#include <stddef.h>

#define MM_LINE 4096
#define MM_ADDR 256
#define MM_SUBJECT 512
#define MM_BODY 16384

typedef struct {
    char from[MM_ADDR];
    char to[MM_ADDR];       /* comma-separated recipients */
    char cc[MM_ADDR];
    char bcc[MM_ADDR];
    char subject[MM_SUBJECT];
    char body[MM_BODY];
    char attachment[1024]; /* optional local file path */
} Email;

int tcp_listen(const char *port);
int tcp_connect(const char *host, const char *port);
int ssl_readline(SSL *ssl, char *buf, size_t cap);
int ssl_write_all(SSL *ssl, const char *data, size_t len);
int ssl_printf(SSL *ssl, const char *fmt, ...);
void trim_newline(char *s);
void normalize_address(char *s); /* user syntax name#domain */
int address_domain(const char *address, char *domain, size_t cap);
int address_local_part(const char *address, char *local, size_t cap);
int ensure_dir(const char *path);
void log_message(const char *path, const char *message);
int save_mail(const char *root, const char *recipient, const char *raw,
              char *saved_path, size_t saved_cap);
int load_file(const char *path, char **data, size_t *len);

#endif