// Copyright (C) 2018-2019, Cloudflare, Inc.
// All rights reserved.
// ... (license header) ...

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <ev.h>
#include <uthash.h>
#include <quiche.h>

#define LOCAL_CONN_ID_LEN 16
#define MAX_DATAGRAM_SIZE 1350
#define MAX_TOKEN_LEN \
    sizeof("quiche") - 1 + \
    sizeof(struct sockaddr_storage) + \
    QUICHE_MAX_CONN_ID_LEN
#define FILE_TO_SEND "file_to_send.txt"

struct connections {
    int sock;
    struct sockaddr *local_addr;
    socklen_t local_addr_len;
    struct conn_io *h;
};

struct file_send_ctx {
    FILE *file;
    uint64_t offset;
};

struct conn_io {
    ev_timer timer;
    int sock;
    uint8_t cid[LOCAL_CONN_ID_LEN];
    quiche_conn *conn;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;
    struct stream_ctx {
        uint64_t stream_id;
        struct file_send_ctx file_ctx;
        UT_hash_handle hh;
    } *stream_ctxs;
    UT_hash_handle hh;
};

static quiche_config *config = NULL;
static struct connections *conns = NULL;

static void timeout_cb(EV_P_ ev_timer *w, int revents);

static void debug_log(const char *line, void *argp) {
    fprintf(stderr, "%s\n", line);
}

static void flush_egress(struct ev_loop *loop, struct conn_io *conn_io) {
    static uint8_t out[MAX_DATAGRAM_SIZE];
    quiche_send_info send_info;

    while (1) {
        quiche_stream_iter *writable = quiche_conn_writable(conn_io->conn);
        uint64_t s = 0;
        
        while (quiche_stream_iter_next(writable, &s)) {
            struct stream_ctx *ctx;
            HASH_FIND(hh, conn_io->stream_ctxs, &s, sizeof(s), ctx);
            
            if (ctx != NULL && ctx->file_ctx.file != NULL) {
                fprintf(stderr, "stream %" PRIu64 " is writable, continuing to send file\n", s);
                
                static uint8_t file_buf[4096];
                size_t read_len = fread(file_buf, 1, sizeof(file_buf), ctx->file_ctx.file);
                
                if (read_len == 0 && ferror(ctx->file_ctx.file)) {
                    perror("failed to read from file");
                    fclose(ctx->file_ctx.file);
                    ctx->file_ctx.file = NULL;
                    break;
                }
                
                bool fin = feof(ctx->file_ctx.file);
                
                uint64_t error_code;
                ssize_t sent = quiche_conn_stream_send(conn_io->conn, s, file_buf, read_len, fin, &error_code);
                
                if (sent == QUICHE_ERR_DONE) {
                    fprintf(stderr, "stream %" PRIu64 " is blocked, seeking back %zu bytes\n", s, read_len);
                    // Seek back as data was not sent
                    fseek(ctx->file_ctx.file, -read_len, SEEK_CUR);
                    break;
                }
                
                if (sent < 0) {
                    fprintf(stderr, "failed to send on stream %" PRIu64 ": %zd\n", s, sent);
                    fclose(ctx->file_ctx.file);
                    ctx->file_ctx.file = NULL;
                    break;
                }
                
                if ((size_t)sent < read_len) {
                    fprintf(stderr, "partially sent %zd of %zu bytes, seeking back\n", sent, read_len);
                    // Seek back the unsent part
                    fseek(ctx->file_ctx.file, sent - read_len, SEEK_CUR);
                }
                
                if (sent > 0) {
                    fprintf(stderr, "sent %zd file bytes on stream %" PRIu64 "\n", sent, s);
                }

                if (fin) {
                    fprintf(stderr, "finished sending file on stream %" PRIu64 "\n", s);
                    fclose(ctx->file_ctx.file);
                    ctx->file_ctx.file = NULL;
                }
            }
        }
        quiche_stream_iter_free(writable);

        ssize_t written = quiche_conn_send(conn_io->conn, out, sizeof(out), &send_info);

        if (written == QUICHE_ERR_DONE) {
            break;
        }
        if (written < 0) {
            fprintf(stderr, "failed to create packet: %zd\n", written);
            return;
        }
        ssize_t sent = sendto(conn_io->sock, out, written, 0, (struct sockaddr *) &send_info.to, send_info.to_len);
        if (sent != written) {
            perror("failed to send");
            return;
        }
        fprintf(stderr, "sent %zd bytes\n", sent);
    }

    double t = quiche_conn_timeout_as_nanos(conn_io->conn) / 1e9f;
    conn_io->timer.repeat = t;
    ev_timer_again(loop, &conn_io->timer);
}

// ... (mint_token, validate_token, gen_cid remain unchanged from the previous complete version) ...
static void mint_token(const uint8_t *dcid, size_t dcid_len,
                       struct sockaddr_storage *addr, socklen_t addr_len,
                       uint8_t *token, size_t *token_len) {
    memcpy(token, "quiche", sizeof("quiche") - 1);
    memcpy(token + sizeof("quiche") - 1, addr, addr_len);
    memcpy(token + sizeof("quiche") - 1 + addr_len, dcid, dcid_len);
    *token_len = sizeof("quiche") - 1 + addr_len + dcid_len;
}

static bool validate_token(const uint8_t *token, size_t token_len,
                           struct sockaddr_storage *addr, socklen_t addr_len,
                           uint8_t *odcid, size_t *odcid_len) {
    if ((token_len < sizeof("quiche") - 1) || memcmp(token, "quiche", sizeof("quiche") - 1)) return false;
    token += sizeof("quiche") - 1; token_len -= sizeof("quiche") - 1;
    if ((token_len < addr_len) || memcmp(token, addr, addr_len)) return false;
    token += addr_len; token_len -= addr_len;
    if (*odcid_len < token_len) return false;
    memcpy(odcid, token, token_len);
    *odcid_len = token_len;
    return true;
}

static uint8_t *gen_cid(uint8_t *cid, size_t cid_len) {
    int rng = open("/dev/urandom", O_RDONLY);
    if (rng < 0) {
        perror("failed to open /dev/urandom");
        return NULL;
    }
    ssize_t rand_len = read(rng, cid, cid_len);
    if (rand_len < 0) {
        perror("failed to create connection ID");
        close(rng);
        return NULL;
    }
    close(rng);
    return cid;
}

static struct conn_io *create_conn(uint8_t *scid, size_t scid_len, uint8_t *odcid, size_t odcid_len,
                                   struct sockaddr *local_addr, socklen_t local_addr_len,
                                   struct sockaddr_storage *peer_addr, socklen_t peer_addr_len) {
    struct conn_io *conn_io = calloc(1, sizeof(*conn_io));
    if (conn_io == NULL) {
        fprintf(stderr, "failed to allocate connection IO\n");
        return NULL;
    }
    if (scid_len != LOCAL_CONN_ID_LEN) {
        fprintf(stderr, "failed, scid length is not %d\n", LOCAL_CONN_ID_LEN);
        free(conn_io);
        return NULL;
    }
    memcpy(conn_io->cid, scid, LOCAL_CONN_ID_LEN);
    quiche_conn *conn = quiche_accept(conn_io->cid, LOCAL_CONN_ID_LEN, odcid, odcid_len,
                                      local_addr, local_addr_len, (struct sockaddr *) peer_addr,
                                      peer_addr_len, config);
    if (conn == NULL) {
        fprintf(stderr, "failed to create connection\n");
        free(conn_io);
        return NULL;
    }
    conn_io->sock = conns->sock;
    conn_io->conn = conn;
    conn_io->stream_ctxs = NULL;
    memcpy(&conn_io->peer_addr, peer_addr, peer_addr_len);
    conn_io->peer_addr_len = peer_addr_len;
    ev_init(&conn_io->timer, timeout_cb);
    conn_io->timer.data = conn_io;
    HASH_ADD(hh, conns->h, cid, LOCAL_CONN_ID_LEN, conn_io);
    fprintf(stderr, "new connection\n");
    return conn_io;
}

static void recv_cb(EV_P_ ev_io *w, int revents) {
    struct conn_io *tmp, *conn_io = NULL;
    static uint8_t buf[65535];
    static uint8_t out[MAX_DATAGRAM_SIZE];

    while (1) {
        struct sockaddr_storage peer_addr;
        socklen_t peer_addr_len = sizeof(peer_addr);
        memset(&peer_addr, 0, peer_addr_len);
        ssize_t read = recvfrom(conns->sock, buf, sizeof(buf), 0,
                                (struct sockaddr *) &peer_addr, &peer_addr_len);

        if (read < 0) {
            if ((errno == EWOULDBLOCK) || (errno == EAGAIN)) {
                fprintf(stderr, "recv would block\n");
                break;
            }
            perror("failed to read");
            return;
        }

        uint8_t type;
        uint32_t version; // 正确的应该是 uint32_t
        uint8_t scid[QUICHE_MAX_CONN_ID_LEN], dcid[QUICHE_MAX_CONN_ID_LEN], odcid[QUICHE_MAX_CONN_ID_LEN];
        size_t scid_len = sizeof(scid), dcid_len = sizeof(dcid), odcid_len = sizeof(odcid);
        uint8_t token[MAX_TOKEN_LEN];
        size_t token_len = sizeof(token);

        int rc = quiche_header_info(buf, read, LOCAL_CONN_ID_LEN, &version, &type,
                                    scid, &scid_len, dcid, &dcid_len, token, &token_len);
        if (rc < 0) {
            fprintf(stderr, "failed to parse header: %d\n", rc);
            continue;
        }

        HASH_FIND(hh, conns->h, dcid, dcid_len, conn_io);

        if (conn_io == NULL) {
            if (!quiche_version_is_supported(version)) {
                ssize_t written = quiche_negotiate_version(scid, scid_len, dcid, dcid_len, out, sizeof(out));
                if (written < 0) { fprintf(stderr, "failed to create vneg packet: %zd\n", written); continue; }
                sendto(conns->sock, out, written, 0, (struct sockaddr *) &peer_addr, peer_addr_len);
                continue;
            }
            if (token_len == 0) {
                mint_token(dcid, dcid_len, &peer_addr, peer_addr_len, token, &token_len);
                uint8_t new_cid[LOCAL_CONN_ID_LEN];
                if (gen_cid(new_cid, LOCAL_CONN_ID_LEN) == NULL) continue;
                ssize_t written = quiche_retry(scid, scid_len, dcid, dcid_len, new_cid, LOCAL_CONN_ID_LEN,
                                               token, token_len, version, out, sizeof(out));
                if (written < 0) { fprintf(stderr, "failed to create retry packet: %zd\n", written); continue; }
                sendto(conns->sock, out, written, 0, (struct sockaddr *) &peer_addr, peer_addr_len);
                continue;
            }
            if (!validate_token(token, token_len, &peer_addr, peer_addr_len, odcid, &odcid_len)) {
                fprintf(stderr, "invalid address validation token\n");
                continue;
            }
            conn_io = create_conn(dcid, dcid_len, odcid, odcid_len, conns->local_addr,
                                  conns->local_addr_len, &peer_addr, peer_addr_len);
            if (conn_io == NULL) continue;
        }

        quiche_recv_info recv_info = { (struct sockaddr *)&peer_addr, peer_addr_len,
                                       conns->local_addr, conns->local_addr_len };
        ssize_t done = quiche_conn_recv(conn_io->conn, buf, read, &recv_info);
        if (done < 0) {
            fprintf(stderr, "failed to process packet: %zd\n", done);
            continue;
        }
        fprintf(stderr, "recv %zd bytes\n", done);

        if (quiche_conn_is_established(conn_io->conn)) {
            quiche_stream_iter *readable = quiche_conn_readable(conn_io->conn);
            uint64_t s = 0;
            while (quiche_stream_iter_next(readable, &s)) {
                fprintf(stderr, "stream %" PRIu64 " is readable\n", s);
                bool fin = false;
                uint64_t error_code;
                ssize_t recv_len = quiche_conn_stream_recv(conn_io->conn, s, buf, sizeof(buf), &fin, &error_code);
                if (recv_len < 0) break;

                if (strncmp((char*)buf, "GET /file", recv_len) == 0 && fin) {
                    fprintf(stderr, "received GET request on stream %" PRIu64 "\n", s);
                    FILE *file = fopen(FILE_TO_SEND, "rb");
                    if (file == NULL) {
                        perror("failed to open " FILE_TO_SEND);
                        static const char *resp = "File not found\n";
                        quiche_conn_stream_send(conn_io->conn, s, (uint8_t *) resp, strlen(resp), true, &error_code);
                        continue;
                    }
                    struct stream_ctx *ctx = malloc(sizeof(struct stream_ctx));
                    if (ctx == NULL) { fclose(file); continue; }
                    ctx->stream_id = s;
                    ctx->file_ctx.file = file;
                    ctx->file_ctx.offset = 0;
                    HASH_ADD(hh, conn_io->stream_ctxs, stream_id, sizeof(uint64_t), ctx);
                    fprintf(stderr, "starting file transfer on stream %" PRIu64 "\n", s);
                    flush_egress(loop, conn_io);
                }
            }
            quiche_stream_iter_free(readable);
        }
    }

    HASH_ITER(hh, conns->h, conn_io, tmp) {
        flush_egress(loop, conn_io);
        if (quiche_conn_is_closed(conn_io->conn)) {
            quiche_stats stats;
            quiche_path_stats path_stats;
            quiche_conn_stats(conn_io->conn, &stats);
            quiche_conn_path_stats(conn_io->conn, 0, &path_stats);
            fprintf(stderr, "connection closed, recv=%zu sent=%zu lost=%zu rtt=%" PRIu64 "ns cwnd=%zu\n",
                    stats.recv, stats.sent, stats.lost, path_stats.rtt, path_stats.cwnd);
            struct stream_ctx *current_ctx, *tmp_ctx;
            HASH_ITER(hh, conn_io->stream_ctxs, current_ctx, tmp_ctx) {
                if (current_ctx->file_ctx.file != NULL) fclose(current_ctx->file_ctx.file);
                HASH_DELETE(hh, conn_io->stream_ctxs, current_ctx);
                free(current_ctx);
            }
            HASH_DELETE(hh, conns->h, conn_io);
            ev_timer_stop(loop, &conn_io->timer);
            quiche_conn_free(conn_io->conn);
            free(conn_io);
        }
    }
}

// ... (timeout_cb and main remain unchanged from the previous complete version) ...
static void timeout_cb(EV_P_ ev_timer *w, int revents) {
    struct conn_io *conn_io = w->data;
    quiche_conn_on_timeout(conn_io->conn);
    fprintf(stderr, "timeout\n");
    flush_egress(loop, conn_io);
    if (quiche_conn_is_closed(conn_io->conn)) {
        quiche_stats stats; quiche_path_stats path_stats;
        quiche_conn_stats(conn_io->conn, &stats);
        quiche_conn_path_stats(conn_io->conn, 0, &path_stats);
        fprintf(stderr, "connection closed, recv=%zu sent=%zu lost=%zu rtt=%" PRIu64 "ns cwnd=%zu\n",
                stats.recv, stats.sent, stats.lost, path_stats.rtt, path_stats.cwnd);
        struct stream_ctx *current_ctx, *tmp_ctx;
        HASH_ITER(hh, conn_io->stream_ctxs, current_ctx, tmp_ctx) {
            if (current_ctx->file_ctx.file != NULL) fclose(current_ctx->file_ctx.file);
            HASH_DELETE(hh, conn_io->stream_ctxs, current_ctx);
            free(current_ctx);
        }
        HASH_DELETE(hh, conns->h, conn_io);
        ev_timer_stop(loop, &conn_io->timer);
        quiche_conn_free(conn_io->conn);
        free(conn_io);
        return;
    }
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <host> <port>\n", argv[0]);
        return -1;
    }
    const char *host = argv[1];
    const char *port = argv[2];
    const struct addrinfo hints = { .ai_family = PF_UNSPEC, .ai_socktype = SOCK_DGRAM, .ai_protocol = IPPROTO_UDP };
    quiche_enable_debug_logging(debug_log, NULL);
    struct addrinfo *local;
    if (getaddrinfo(host, port, &hints, &local) != 0) {
        perror("failed to resolve host"); return -1;
    }
    int sock = socket(local->ai_family, SOCK_DGRAM, 0);
    if (sock < 0) { perror("failed to create socket"); return -1; }
    if (fcntl(sock, F_SETFL, O_NONBLOCK) != 0) { perror("failed to make socket non-blocking"); return -1; }
    if (bind(sock, local->ai_addr, local->ai_addrlen) < 0) { perror("failed to bind socket"); return -1; }
    config = quiche_config_new(QUICHE_PROTOCOL_VERSION);
    if (config == NULL) { fprintf(stderr, "failed to create config\n"); return -1; }
    quiche_config_load_cert_chain_from_pem_file(config, "./cert.crt");
    quiche_config_load_priv_key_from_pem_file(config, "./cert.key");
    quiche_config_set_application_protos(config, (uint8_t *) "\x0ahq-interop\x05hq-29\x05hq-28\x05hq-27\x08http/0.9", 38);
    quiche_config_set_max_idle_timeout(config, 5000);
    quiche_config_set_max_recv_udp_payload_size(config, MAX_DATAGRAM_SIZE);
    quiche_config_set_max_send_udp_payload_size(config, MAX_DATAGRAM_SIZE);
    quiche_config_set_initial_max_data(config, 10000000);
    quiche_config_set_initial_max_stream_data_bidi_local(config, 1000000);
    quiche_config_set_initial_max_stream_data_bidi_remote(config, 1000000);
    quiche_config_set_initial_max_streams_bidi(config, 100);
    quiche_config_set_cc_algorithm(config, QUICHE_CC_RENO);
    // FILE *f = fopen(FILE_TO_SEND, "w");
    // if (f) {
    //     fprintf(f, "Hello from quiche server!\n");
    //     fprintf(f, "This is a file transfer example.\n");
    //     fprintf(f, "It demonstrates how to send a file over a QUIC stream.\n");
    //     for (int i=0; i<1000; ++i) {
    //         fprintf(f, "This is line number %d of a large test file.\n", i);
    //     }
    //     fclose(f);
    // } else {
    //     perror("Could not create test file");
    //     return -1;
    // }
    struct connections c;
    c.sock = sock; c.h = NULL; c.local_addr = local->ai_addr; c.local_addr_len = local->ai_addrlen;
    conns = &c;
    ev_io watcher;
    struct ev_loop *loop = ev_default_loop(0);
    ev_io_init(&watcher, recv_cb, sock, EV_READ);
    ev_io_start(loop, &watcher);
    watcher.data = &c;
    ev_loop(loop, 0);
    freeaddrinfo(local);
    quiche_config_free(config);
    close(sock);
    return 0;

}
