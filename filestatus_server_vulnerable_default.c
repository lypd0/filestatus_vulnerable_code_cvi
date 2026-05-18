/*
 * filestatus_server_vulnerable_default.c
 *
 * Cross-platform TCP server for the "filestatus" custom protocol.
 *
 * IMPORTANT:
 *   This build intentionally contains an unsafe logging function.
 *   It is for educational/lab use only. Do not deploy on a real network.
 *
 * Linux / WSL:
 *   gcc -Wall -Wextra -O0 -g -o filestatus_vuln filestatus_server_vulnerable_default.c
 *
 * Linux / WSL with AddressSanitizer:
 *   gcc -Wall -Wextra -O0 -g -fsanitize=address -o filestatus_vuln_asan filestatus_server_vulnerable_default.c
 *
 * Windows / Visual Studio:
 *   - Create a Console C/C++ project
 *   - Add this file
 *   - Link against Ws2_32.lib
 */

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sys/stat.h>

#pragma comment(lib, "Ws2_32.lib")

#ifndef __MINGW32__
typedef SSIZE_T ssize_t;
#endif

typedef SOCKET socket_t;

#define close_socket closesocket

#ifndef PATH_MAX
#define PATH_MAX MAX_PATH
#endif

#else
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <limits.h>

typedef int socket_t;

#define close_socket close
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

#define MAGIC_REQ "FSTS"
#define MAGIC_RES "FSTR"
#define PROTO_VERSION 1

#define MAX_DIR_LEN  1024
#define MAX_FILE_LEN 255
#define MAX_PAYLOAD  2048

#define OPCODE_EXISTS    0x01
#define OPCODE_SIZE      0x02
#define OPCODE_EXTENSION 0x03
#define OPCODE_ALL       0x04
#define OPCODE_CUSTOM    0x10

#define UNIT_BYTES 0x00
#define UNIT_KB    0x01
#define UNIT_MB    0x02
#define UNIT_GB    0x03

#define STATUS_OK              0x00
#define STATUS_BAD_REQUEST     0x01
#define STATUS_NOT_FOUND       0x02
#define STATUS_STAT_FAILED     0x03
#define STATUS_UNKNOWN_OPCODE  0x04

#pragma pack(push, 1)
typedef struct {
    char magic[4];
    uint8_t version;
    uint8_t opcode;
    uint8_t size_unit;
    uint8_t reserved;
    uint16_t dir_len;
    uint16_t file_len;
} RequestHeader;

typedef struct {
    char magic[4];
    uint8_t version;
    uint8_t status;
    uint16_t payload_len;
} ResponseHeader;
#pragma pack(pop)

static ssize_t recv_all(socket_t sock, void *buf, size_t len) {
    size_t total = 0;
    char *p = (char *)buf;

    while (total < len) {
#ifdef _WIN32
        int n = recv(sock, p + total, (int)(len - total), 0);
#else
        ssize_t n = recv(sock, p + total, len - total, 0);
#endif

        if (n <= 0) {
            return n;
        }

        total += (size_t)n;
    }

    return (ssize_t)total;
}

static int send_all(socket_t sock, const void *buf, size_t len) {
    size_t total = 0;
    const char *p = (const char *)buf;

    while (total < len) {
#ifdef _WIN32
        int n = send(sock, p + total, (int)(len - total), 0);
#else
        ssize_t n = send(sock, p + total, len - total, 0);
#endif

        if (n <= 0) {
            return -1;
        }

        total += (size_t)n;
    }

    return 0;
}

static void send_response(socket_t client, uint8_t status, const char *payload) {
    ResponseHeader rh;
    size_t payload_len = payload ? strlen(payload) : 0;

    if (payload_len > UINT16_MAX) {
        payload_len = UINT16_MAX;
    }

    memcpy(rh.magic, MAGIC_RES, 4);
    rh.version = PROTO_VERSION;
    rh.status = status;
    rh.payload_len = htons((uint16_t)payload_len);

    send_all(client, &rh, sizeof(rh));

    if (payload_len > 0) {
        send_all(client, payload, payload_len);
    }
}

static const char *unit_name(uint8_t unit) {
    switch (unit) {
        case UNIT_BYTES:
            return "bytes";
        case UNIT_KB:
            return "KB";
        case UNIT_MB:
            return "MB";
        case UNIT_GB:
            return "GB";
        default:
            return "unknown";
    }
}

static double convert_size(long long size, uint8_t unit) {
    switch (unit) {
        case UNIT_KB:
            return (double)size / 1024.0;
        case UNIT_MB:
            return (double)size / (1024.0 * 1024.0);
        case UNIT_GB:
            return (double)size / (1024.0 * 1024.0 * 1024.0);
        case UNIT_BYTES:
        default:
            return (double)size;
    }
}

static const char *get_extension(const char *filename) {
    const char *dot = strrchr(filename, '.');

    if (!dot || dot == filename || *(dot + 1) == '\0') {
        return "";
    }

    return dot + 1;
}

static int join_path(char *out, size_t out_len, const char *dir, const char *file) {
    size_t dir_len = strlen(dir);

    if (dir_len == 0 || strlen(file) == 0) {
        return -1;
    }

#ifdef _WIN32
    if (dir[dir_len - 1] == '\\' || dir[dir_len - 1] == '/') {
        return snprintf(out, out_len, "%s%s", dir, file) >= (int)out_len ? -1 : 0;
    }

    return snprintf(out, out_len, "%s\\%s", dir, file) >= (int)out_len ? -1 : 0;
#else
    if (dir[dir_len - 1] == '/') {
        return snprintf(out, out_len, "%s%s", dir, file) >= (int)out_len ? -1 : 0;
    }

    return snprintf(out, out_len, "%s/%s", dir, file) >= (int)out_len ? -1 : 0;
#endif
}

static int is_regular_file(const char *path, long long *size_out) {
    struct stat st;

    if (stat(path, &st) != 0) {
        return 0;
    }

#ifdef _WIN32
    if ((st.st_mode & _S_IFREG) == 0) {
        return -1;
    }
#else
    if (!S_ISREG(st.st_mode)) {
        return -1;
    }
#endif

    if (size_out) {
        *size_out = (long long)st.st_size;
    }

    return 1;
}

/*
 * INTENTIONALLY VULNERABLE LOGGER.
 *
 * This is the educational bug.
 *
 * Purpose:
 *   Produce a normal audit log entry for every file query.
 *
 * Vulnerability:
 *   The log line is written into a fixed-size stack buffer with sprintf().
 *   The directory and filename are client-controlled protocol fields.
 *   They may be valid for the protocol, but too long for this local buffer.
 *
 * Do not use this in production.
 */
static void log_file_query_unsafe(
    const char *operation,
    const char *directory,
    const char *filename,
    uint8_t size_unit
) {
    char logline[128];

#ifdef _WIN32
    sprintf(
        logline,
        "[filestatus] operation=%s path=%s\\%s unit=%s",
        operation,
        directory,
        filename,
        unit_name(size_unit)
    );
#else
    sprintf(
        logline,
        "[filestatus] operation=%s path=%s/%s unit=%s",
        operation,
        directory,
        filename,
        unit_name(size_unit)
    );
#endif

    puts(logline);
}

/*
 * Safe version kept for comparison.
 * It is not used by default in this intentionally vulnerable lab build.
 */
static void log_file_query_safe(
    const char *operation,
    const char *directory,
    const char *filename,
    uint8_t size_unit
) {
    char logline[128];

#ifdef _WIN32
    int written = snprintf(
        logline,
        sizeof(logline),
        "[filestatus] operation=%s path=%s\\%s unit=%s",
        operation,
        directory,
        filename,
        unit_name(size_unit)
    );
#else
    int written = snprintf(
        logline,
        sizeof(logline),
        "[filestatus] operation=%s path=%s/%s unit=%s",
        operation,
        directory,
        filename,
        unit_name(size_unit)
    );
#endif

    if (written < 0) {
        puts("[filestatus] failed to format log line");
        return;
    }

    if (written >= (int)sizeof(logline)) {
        puts("[filestatus] log line truncated");
        return;
    }

    puts(logline);
}

static void send_size_response(
    socket_t client,
    const char *fullpath,
    long long file_size,
    uint8_t size_unit
) {
    char payload[MAX_PAYLOAD];

    snprintf(
        payload,
        sizeof(payload),
        "{\"operation\":\"size\",\"path\":\"%s\",\"size\":%.3f,\"unit\":\"%s\"}",
        fullpath,
        convert_size(file_size, size_unit),
        unit_name(size_unit)
    );

    send_response(client, STATUS_OK, payload);
}

static void handle_size_request(
    socket_t client,
    const char *fullpath,
    const char *directory,
    const char *filename,
    uint8_t size_unit
) {
    long long file_size = 0;
    int file_status = is_regular_file(fullpath, &file_size);

    if (file_status == 0) {
        send_response(client, STATUS_NOT_FOUND, "{\"error\":\"file does not exist\"}");
        return;
    }

    if (file_status < 0) {
        send_response(client, STATUS_STAT_FAILED, "{\"error\":\"path exists but is not a regular file\"}");
        return;
    }

    /*
     * Default vulnerable behavior.
     * This is intentionally not gated by ENABLE_UNSAFE_DEMO.
     */
    log_file_query_unsafe("SIZE", directory, filename, size_unit);

    send_size_response(client, fullpath, file_size, size_unit);
}

static void handle_client(socket_t client) {
    RequestHeader req;

    if (recv_all(client, &req, sizeof(req)) != sizeof(req)) {
        send_response(client, STATUS_BAD_REQUEST, "{\"error\":\"failed to read request header\"}");
        return;
    }

    if (memcmp(req.magic, MAGIC_REQ, 4) != 0 || req.version != PROTO_VERSION) {
        send_response(client, STATUS_BAD_REQUEST, "{\"error\":\"invalid magic or protocol version\"}");
        return;
    }

    uint16_t dir_len = ntohs(req.dir_len);
    uint16_t file_len = ntohs(req.file_len);

    if (dir_len == 0 || file_len == 0 || dir_len > MAX_DIR_LEN || file_len > MAX_FILE_LEN) {
        send_response(client, STATUS_BAD_REQUEST, "{\"error\":\"invalid directory or filename length\"}");
        return;
    }

    char directory[MAX_DIR_LEN + 1];
    char filename[MAX_FILE_LEN + 1];

    memset(directory, 0, sizeof(directory));
    memset(filename, 0, sizeof(filename));

    if (recv_all(client, directory, dir_len) != dir_len) {
        send_response(client, STATUS_BAD_REQUEST, "{\"error\":\"failed to read directory\"}");
        return;
    }

    if (recv_all(client, filename, file_len) != file_len) {
        send_response(client, STATUS_BAD_REQUEST, "{\"error\":\"failed to read filename\"}");
        return;
    }

    directory[dir_len] = '\0';
    filename[file_len] = '\0';

    /*
     * Basic filename safety:
     * - no path separators
     * - no parent traversal marker
     *
     * Note:
     *   This does not prevent the logging bug. A filename can be valid and
     *   still too long for the unsafe logger's local 128-byte buffer.
     */
    if (strstr(filename, "..") != NULL ||
        strchr(filename, '/') != NULL ||
        strchr(filename, '\\') != NULL) {
        send_response(client, STATUS_BAD_REQUEST, "{\"error\":\"filename must not contain path separators or traversal\"}");
        return;
    }

    char fullpath[PATH_MAX];

    if (join_path(fullpath, sizeof(fullpath), directory, filename) != 0) {
        send_response(client, STATUS_BAD_REQUEST, "{\"error\":\"path too long\"}");
        return;
    }

    long long file_size = 0;
    int file_status = is_regular_file(fullpath, &file_size);
    int exists = file_status != 0;

    char payload[MAX_PAYLOAD];
    memset(payload, 0, sizeof(payload));

    switch (req.opcode) {
        case OPCODE_EXISTS:
            log_file_query_unsafe("EXISTS", directory, filename, req.size_unit);

            snprintf(payload, sizeof(payload),
                     "{\"operation\":\"exists\",\"path\":\"%s\",\"exists\":%s}",
                     fullpath,
                     exists ? "true" : "false");

            send_response(client, STATUS_OK, payload);
            break;

        case OPCODE_SIZE:
            handle_size_request(client, fullpath, directory, filename, req.size_unit);
            break;

        case OPCODE_EXTENSION:
            log_file_query_unsafe("EXTENSION", directory, filename, req.size_unit);

            snprintf(payload, sizeof(payload),
                     "{\"operation\":\"extension\",\"filename\":\"%s\",\"extension\":\"%s\"}",
                     filename,
                     get_extension(filename));

            send_response(client, STATUS_OK, payload);
            break;

        case OPCODE_ALL:
            log_file_query_unsafe("ALL", directory, filename, req.size_unit);

            if (!exists) {
                snprintf(payload, sizeof(payload),
                         "{\"operation\":\"all\",\"path\":\"%s\",\"exists\":false}",
                         fullpath);
            } else {
                snprintf(payload, sizeof(payload),
                         "{\"operation\":\"all\",\"path\":\"%s\",\"exists\":true,\"regular_file\":%s,\"size\":%.3f,\"unit\":\"%s\",\"extension\":\"%s\"}",
                         fullpath,
                         file_status > 0 ? "true" : "false",
                         file_status > 0 ? convert_size(file_size, req.size_unit) : 0.0,
                         unit_name(req.size_unit),
                         get_extension(filename));
            }

            send_response(client, STATUS_OK, payload);
            break;

        case OPCODE_CUSTOM:
            log_file_query_unsafe("CUSTOM", directory, filename, req.size_unit);
            send_response(client, STATUS_OK, "{\"operation\":\"custom\",\"message\":\"custom opcode placeholder\"}");
            break;

        default:
            send_response(client, STATUS_UNKNOWN_OPCODE, "{\"error\":\"unknown opcode\"}");
            break;
    }
}

static void print_startup_banner(int port) {
    puts("======================================================================");
    puts(" filestatus vulnerable lab server @ lypd0.com");
    puts("======================================================================");
    puts(" WARNING:");
    puts("   This program is intentionally vulnerable.");
    puts("   It contains an unsafe audit logging function that uses sprintf()");
    puts("   with client-controlled directory and filename fields.");
    puts("");
    puts("   Do not deploy this software on a real network.");
    puts("   Run it only in an isolated lab environment.");
    puts("");
    printf(" Listening on port: %d\n", port);
    puts("======================================================================");
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        return EXIT_FAILURE;
    }

    int port = atoi(argv[1]);

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port\n");
        return EXIT_FAILURE;
    }

#ifdef _WIN32
    WSADATA wsa;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return EXIT_FAILURE;
    }
#endif

    socket_t server_fd = socket(AF_INET, SOCK_STREAM, 0);

#ifdef _WIN32
    if (server_fd == INVALID_SOCKET) {
        fprintf(stderr, "socket failed\n");
        WSACleanup();
        return EXIT_FAILURE;
    }
#else
    if (server_fd < 0) {
        perror("socket");
        return EXIT_FAILURE;
    }
#endif

    int opt = 1;

    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt)) < 0) {
        fprintf(stderr, "setsockopt failed\n");
        close_socket(server_fd);

#ifdef _WIN32
        WSACleanup();
#endif

        return EXIT_FAILURE;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));

    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((uint16_t)port);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "bind failed\n");
        close_socket(server_fd);

#ifdef _WIN32
        WSACleanup();
#endif

        return EXIT_FAILURE;
    }

    if (listen(server_fd, 16) < 0) {
        fprintf(stderr, "listen failed\n");
        close_socket(server_fd);

#ifdef _WIN32
        WSACleanup();
#endif

        return EXIT_FAILURE;
    }

    print_startup_banner(port);

    while (1) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);

        socket_t client = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);

#ifdef _WIN32
        if (client == INVALID_SOCKET) {
            fprintf(stderr, "accept failed\n");
            continue;
        }
#else
        if (client < 0) {
            perror("accept");
            continue;
        }
#endif

        printf("[filestatus] client connected\n");

        handle_client(client);
        close_socket(client);
    }

    close_socket(server_fd);

#ifdef _WIN32
    WSACleanup();
#endif

    return EXIT_SUCCESS;
}
