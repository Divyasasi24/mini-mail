#define _POSIX_C_SOURCE 200809L
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <openssl/err.h>

/* Client uses implicit TLS on the configured lab ports.
   For a trusted deployment, load a CA and verify the server certificate. */

static SSL_CTX *client_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); /* localhost lab only */
    return ctx;
}

static SSL *connect_tls(SSL_CTX *ctx, const char *host, const char *port, int *fdout) {
    int fd = tcp_connect(host, port);
    if (fd < 0) return NULL;
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) { SSL_free(ssl); close(fd); return NULL; }
    *fdout = fd;
    return ssl;
}

static int smtp_expect(SSL *ssl, const char *cmd, const char *prefix) {
    char line[MM_LINE];
    if (ssl_printf(ssl, "%s\r\n", cmd) < 0 || ssl_readline(ssl, line, sizeof(line)) < 0) return -1;
    if (prefix && strncmp(line, prefix, strlen(prefix)) != 0) {
        printf("Server response: %s\n", line); return -1;
    }
    return 0;
}

static void replace_hash(char *s) { normalize_address(s); }

static void compose_send(SSL_CTX *ctx, const char *host, const char *port) {
    Email e; memset(&e, 0, sizeof(e));
    char input[MM_LINE], wire_from[MM_ADDR], wire_to[MM_ADDR], wire_cc[MM_ADDR], wire_bcc[MM_ADDR];
    printf("From (e.g. abc#hcltech.com): "); fgets(e.from, sizeof(e.from), stdin); trim_newline(e.from);
    printf("To (one or more, comma-separated): "); fgets(e.to, sizeof(e.to), stdin); trim_newline(e.to);
    printf("CC (optional, comma-separated): "); fgets(e.cc, sizeof(e.cc), stdin); trim_newline(e.cc);
    printf("BCC (optional, comma-separated): "); fgets(e.bcc, sizeof(e.bcc), stdin); trim_newline(e.bcc);
    printf("Subject: "); fgets(e.subject, sizeof(e.subject), stdin); trim_newline(e.subject);
    printf("Body (single line in this starter): "); fgets(e.body, sizeof(e.body), stdin); trim_newline(e.body);
    printf("Attachment path (optional; blank for none): "); fgets(e.attachment, sizeof(e.attachment), stdin); trim_newline(e.attachment);

    snprintf(wire_from, sizeof(wire_from), "%s", e.from); replace_hash(wire_from);
    snprintf(wire_to, sizeof(wire_to), "%s", e.to); replace_hash(wire_to);
    snprintf(wire_cc, sizeof(wire_cc), "%s", e.cc); replace_hash(wire_cc);
    snprintf(wire_bcc, sizeof(wire_bcc), "%s", e.bcc); replace_hash(wire_bcc);

    int fd = -1; SSL *ssl = connect_tls(ctx, host, port, &fd);
    if (!ssl) { puts("Could not connect to SMTP server."); return; }
    char line[MM_LINE];
    if (ssl_readline(ssl, line, sizeof(line)) < 0) goto fail;
    if (smtp_expect(ssl, "EHLO minimail", "250") ||
        smtp_expect(ssl, (snprintf(input, sizeof(input), "MAIL FROM:<%s>", wire_from), input), "250")) goto fail;

    /* RCPT includes To, CC and BCC. BCC is deliberately omitted from message headers. */
    char *lists[] = {wire_to, wire_cc, wire_bcc};
    for (int k = 0; k < 3; ++k) {
        char *save = NULL, *tok = strtok_r(lists[k], ",", &save);
        while (tok) {
            while (*tok == ' ') tok++;
            snprintf(input, sizeof(input), "RCPT TO:<%s>", tok);
            if (smtp_expect(ssl, input, "250")) goto fail;
            tok = strtok_r(NULL, ",", &save);
        }
    }
    if (smtp_expect(ssl, "DATA", "354")) goto fail;

    char msg[MM_BODY + 4096];
    snprintf(msg, sizeof(msg),
        "From: %s\r\nTo: %s\r\n%s%sSubject: %s\r\n"
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
        wire_from, wire_to,
        e.cc[0] ? "Cc: " : "", e.cc[0] ? wire_cc : "",
        e.subject, e.body);
    /* Add CRLF after Cc header if present. */
    if (e.cc[0]) {
        char *p = strstr(msg, "Subject:");
        if (p && p > msg && p[-2] != '\n') {
            memmove(p + 2, p, strlen(p) + 1); p[0] = '\r'; p[1] = '\n';
        }
    }
    if (e.attachment[0])
        printf("Note: attachment path recorded, but MIME attachment encoding is not yet enabled in this starter: %s\n", e.attachment);
    ssl_write_all(ssl, msg, strlen(msg));
    ssl_write_all(ssl, ".\r\n", 3);
    if (ssl_readline(ssl, line, sizeof(line)) >= 0) printf("%s\n", line);
    ssl_printf(ssl, "QUIT\r\n");
    SSL_shutdown(ssl); SSL_free(ssl); close(fd);
    return;
fail:
    puts("SMTP operation failed.");
    SSL_shutdown(ssl); SSL_free(ssl); close(fd);
}

static void read_inbox(SSL_CTX *ctx, const char *host, const char *port) {
    char user[MM_ADDR], line[MM_LINE];
    printf("Mailbox username (e.g. abc): "); fgets(user, sizeof(user), stdin); trim_newline(user);
    int fd = -1; SSL *ssl = connect_tls(ctx, host, port, &fd);
    if (!ssl) { puts("Could not connect to IMAP server."); return; }
    if (ssl_readline(ssl, line, sizeof(line)) < 0) goto done;
    printf("%s\n", line);
    ssl_printf(ssl, "A1 LOGIN %s local-demo-password\r\n", user);
    if (ssl_readline(ssl, line, sizeof(line)) < 0) goto done;
    printf("%s\n", line);
    ssl_printf(ssl, "A2 SELECT INBOX\r\n");
    while (ssl_readline(ssl, line, sizeof(line)) >= 0) {
        printf("%s\n", line);
        if (!strncmp(line, "A2 ", 3)) break;
    }
    ssl_printf(ssl, "A3 FETCH 1:* BODY[]\r\n");
    while (ssl_readline(ssl, line, sizeof(line)) >= 0) {
        printf("%s\n", line);
        if (!strncmp(line, "A3 ", 3)) break;
    }
    ssl_printf(ssl, "A4 LOGOUT\r\n");
done:
    SSL_shutdown(ssl); SSL_free(ssl); close(fd);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s SERVER_HOST SMTP_PORT IMAP_PORT\n", argv[0]);
        return 1;
    }
    SSL_library_init(); OpenSSL_add_all_algorithms(); SSL_load_error_strings();
    SSL_CTX *ctx = client_ctx();
    if (!ctx) return 1;
    char choice[32];
    for (;;) {
        puts("\n=== MiniMail Client ===");
        puts("1. Compose and send");
        puts("2. Read inbox");
        puts("3. Exit");
        printf("Choose: ");
        if (!fgets(choice, sizeof(choice), stdin)) break;
        if (choice[0] == '1') compose_send(ctx, argv[1], argv[2]);
        else if (choice[0] == '2') read_inbox(ctx, argv[1], argv[3]);
        else if (choice[0] == '3') break;
        else puts("Invalid choice.");
    }
    SSL_CTX_free(ctx);
    return 0;
}