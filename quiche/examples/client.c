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
#include <quiche.h>

#define LOCAL_CONN_ID_LEN 16
#define MAX_DATAGRAM_SIZE 1350

FILE *output_file = NULL;

struct conn_io {
    ev_timer timer;
    int sock;
    struct sockaddr_storage local_addr;
    socklen_t local_addr_len;
    quiche_conn *conn;
};

static void debug_log(const char *line, void *argp) {
    fprintf(stderr, "%s\n", line);
}

static void flush_egress(struct ev_loop *loop, struct conn_io *conn_io) {
    static uint8_t out[MAX_DATAGRAM_SIZE];
    quiche_send_info send_info;

    while (1) {
        ssize_t written = quiche_conn_send(conn_io->conn, out, sizeof(out), &send_info);
        if (written == QUICHE_ERR_DONE) {
            fprintf(stderr, "done writing\n");
            break;
        }
        if (written < 0) {
            fprintf(stderr, "failed to create packet: %zd\n", written);
            return;
        }
        ssize_t sent = sendto(conn_io->sock, out, written, 0,
                              (struct sockaddr *) &send_info.to, send_info.to_len);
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

static void recv_cb(EV_P_ ev_io *w, int revents) {
    static bool req_sent = false;
    struct conn_io *conn_io = w->data;
    static uint8_t buf[65535];

    while (1) {
        struct sockaddr_storage peer_addr;
        socklen_t peer_addr_len = sizeof(peer_addr);
        memset(&peer_addr, 0, peer_addr_len);

        ssize_t read = recvfrom(conn_io->sock, buf, sizeof(buf), 0,
                                (struct sockaddr *) &peer_addr, &peer_addr_len);

        if (read < 0) {
            if ((errno == EWOULDBLOCK) || (errno == EAGAIN)) {
                fprintf(stderr, "recv would block\n");
                break;
            }
            perror("failed to read");
            return;
        }

        quiche_recv_info recv_info = {
            (struct sockaddr *) &peer_addr,
            peer_addr_len,
            (struct sockaddr *) &conn_io->local_addr,
            conn_io->local_addr_len,
        };

        ssize_t done = quiche_conn_recv(conn_io->conn, buf, read, &recv_info);
        if (done < 0) {
            fprintf(stderr, "failed to process packet: %zd\n", done);
            continue;
        }
        fprintf(stderr, "recv %zd bytes\n", done);
    }

    fprintf(stderr, "done reading\n");

    if (quiche_conn_is_closed(conn_io->conn)) {
        fprintf(stderr, "connection closed\n");
        if (output_file != NULL) {
            fclose(output_file);
            output_file = NULL;
        }
        ev_break(EV_A_ EVBREAK_ONE);
        return;
    }

    if (quiche_conn_is_established(conn_io->conn) && !req_sent) {
        const uint8_t *app_proto;
        size_t app_proto_len;
        quiche_conn_application_proto(conn_io->conn, &app_proto, &app_proto_len);
        fprintf(stderr, "connection established: %.*s\n", (int) app_proto_len, app_proto);

        const static uint8_t r[] = "GET /file";
        uint64_t error_code;
        if (quiche_conn_stream_send(conn_io->conn, 4, r, sizeof(r) - 1, true, &error_code) < 0) {
            fprintf(stderr, "failed to send GET request: %" PRIu64 "\n", error_code);
            return;
        }
        fprintf(stderr, "sent GET request for file\n");

        output_file = fopen("received_file.txt", "wb");
        if (output_file == NULL) {
            perror("failed to open output file");
            return;
        }
        fprintf(stderr, "opened received_file.txt for writing\n");
        req_sent = true;
    }

    if (quiche_conn_is_established(conn_io->conn)) {
        quiche_stream_iter *readable = quiche_conn_readable(conn_io->conn);
        uint64_t s = 0;

        while (quiche_stream_iter_next(readable, &s)) {
            fprintf(stderr, "stream %" PRIu64 " is readable\n", s);

            bool fin = false;
            uint64_t error_code;

            // ========================= MODIFIED BLOCK START =========================
            // 循环读取，直到这个流的数据被读完
            while (true) {
                ssize_t recv_len = quiche_conn_stream_recv(conn_io->conn, s,
                                                           buf, sizeof(buf),
                                                           &fin, &error_code);
                if (recv_len == QUICHE_ERR_DONE) {
                    fprintf(stderr, "stream %" PRIu64 " no more data to read for now\n", s);
                    break; // 当前没有更多连续数据可读
                }

                if (recv_len < 0) {
                    fprintf(stderr, "failed to read from stream %" PRIu64 ": %zd, error code %" PRIu64 "\n", s, recv_len, error_code);
                     if (output_file != NULL) {
                        fclose(output_file);
                        output_file = NULL;
                        fprintf(stderr, "closed received_file.txt due to stream error\n");
                    }
                    // 发生错误，通常需要关闭连接或处理特定错误
                    quiche_conn_close(conn_io->conn, true, 0, NULL, 0);
                    break;
                }

                if (output_file != NULL) {
                    size_t written_bytes = fwrite(buf, 1, recv_len, output_file);
                    if (written_bytes != (size_t)recv_len) {
                        perror("failed to write to file");
                    } else {
                        fprintf(stderr, "wrote %zd bytes to file from stream %" PRIu64 "\n", recv_len, s);
                    }
                }

                if (fin) {
                    fprintf(stderr, "finished receiving file on stream %" PRIu64 "\n", s);
                    if (output_file != NULL) {
                        fclose(output_file);
                        output_file = NULL;
                        fprintf(stderr, "closed received_file.txt\n");
                    }
                    if (quiche_conn_close(conn_io->conn, true, 0, (const uint8_t *)"bye", 3) < 0) {
                        fprintf(stderr, "failed to close connection\n");
                    }
                    break;
                }
            }
            // ========================= MODIFIED BLOCK END =========================
        }

        quiche_stream_iter_free(readable);
    }

    flush_egress(loop, conn_io);
}

// ... (timeout_cb and main remain unchanged from the previous complete version) ...
static void timeout_cb(EV_P_ ev_timer *w, int revents) {
    struct conn_io *conn_io = w->data;
    quiche_conn_on_timeout(conn_io->conn);

    fprintf(stderr, "timeout\n");

    flush_egress(loop, conn_io);

    if (quiche_conn_is_closed(conn_io->conn)) {
        quiche_stats stats;
        quiche_path_stats path_stats;

        quiche_conn_stats(conn_io->conn, &stats);
        quiche_conn_path_stats(conn_io->conn, 0, &path_stats);

        fprintf(stderr, "connection closed, recv=%zu sent=%zu lost=%zu rtt=%" PRIu64 "ns\n",
                stats.recv, stats.sent, stats.lost, path_stats.rtt);

        ev_break(EV_A_ EVBREAK_ONE);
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

    const struct addrinfo hints = {
        .ai_family = PF_UNSPEC,
        .ai_socktype = SOCK_DGRAM,
        .ai_protocol = IPPROTO_UDP
    };

    quiche_enable_debug_logging(debug_log, NULL);

    struct addrinfo *peer;
    if (getaddrinfo(host, port, &hints, &peer) != 0) {
        perror("failed to resolve host");
        return -1;
    }

    int sock = socket(peer->ai_family, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("failed to create socket");
        return -1;
    }

    if (fcntl(sock, F_SETFL, O_NONBLOCK) != 0) {
        perror("failed to make socket non-blocking");
        return -1;
    }

    quiche_config *config = quiche_config_new(QUICHE_PROTOCOL_VERSION);
    if (config == NULL) {
        fprintf(stderr, "failed to create config\n");
        return -1;
    }

    quiche_config_set_application_protos(config,
        (uint8_t *) "\x0ahq-interop\x05hq-29\x05hq-28\x05hq-27\x08http/0.9", 38);

    quiche_config_set_max_idle_timeout(config, 5000);
    quiche_config_set_max_recv_udp_payload_size(config, MAX_DATAGRAM_SIZE);
    quiche_config_set_max_send_udp_payload_size(config, MAX_DATAGRAM_SIZE);
    quiche_config_set_initial_max_data(config, 10000000);
    quiche_config_set_initial_max_stream_data_bidi_local(config, 1000000);
    quiche_config_set_initial_max_stream_data_bidi_remote(config, 1000000);
    quiche_config_set_initial_max_streams_bidi(config, 100);
    quiche_config_set_initial_max_streams_uni(config, 100);
    quiche_config_set_disable_active_migration(config, true);
    quiche_config_verify_peer(config, false); // For self-signed certs

    if (getenv("SSLKEYLOGFILE")) {
      quiche_config_log_keys(config);
    }

    uint8_t scid[LOCAL_CONN_ID_LEN];
    int rng = open("/dev/urandom", O_RDONLY);
    if (rng < 0) {
        perror("failed to open /dev/urandom");
        return -1;
    }

    ssize_t rand_len = read(rng, &scid, sizeof(scid));
    if (rand_len < 0) {
        perror("failed to create connection ID");
        close(rng);
        return -1;
    }
    close(rng);

    struct conn_io *conn_io = malloc(sizeof(*conn_io));
    if (conn_io == NULL) {
        fprintf(stderr, "failed to allocate connection IO\n");
        return -1;
    }
    memset(conn_io, 0, sizeof(*conn_io));


    conn_io->local_addr_len = sizeof(conn_io->local_addr);
    struct sockaddr_in client_addr;
    memset(&client_addr, 0, sizeof(client_addr));
    client_addr.sin_family = AF_INET;
    client_addr.sin_addr.s_addr = INADDR_ANY;
    client_addr.sin_port = 0;

    if (bind(sock, (struct sockaddr *)&client_addr, sizeof(client_addr)) != 0) {
        perror("failed to bind socket");
        free(conn_io);
        return -1;
    }

    if (getsockname(sock, (struct sockaddr *)&conn_io->local_addr,
                    &conn_io->local_addr_len) != 0)
    {
        perror("failed to get local address of socket");
        free(conn_io);
        return -1;
    };

    quiche_conn *conn = quiche_connect(host, (const uint8_t *) scid, sizeof(scid),
                                       (struct sockaddr *) &conn_io->local_addr,
                                       conn_io->local_addr_len,
                                       peer->ai_addr, peer->ai_addrlen, config);

    if (conn == NULL) {
        fprintf(stderr, "failed to create connection\n");
        free(conn_io);
        return -1;
    }

    conn_io->sock = sock;
    conn_io->conn = conn;

    ev_io watcher;

    struct ev_loop *loop = ev_default_loop(0);

    ev_io_init(&watcher, recv_cb, conn_io->sock, EV_READ);
    ev_io_start(loop, &watcher);
    watcher.data = conn_io;

    ev_init(&conn_io->timer, timeout_cb);
    conn_io->timer.data = conn_io;

    flush_egress(loop, conn_io);

    ev_loop(loop, 0);

    freeaddrinfo(peer);

    quiche_conn_free(conn);

    quiche_config_free(config);
    
    free(conn_io);

    close(sock);

    return 0;

}
