/*
 Copyright NetFoundry Inc.

 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at

 https://www.apache.org/licenses/LICENSE-2.0

 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.
 */

#if _WIN32
// _WIN32_WINNT needs to be declared and needs to be > 0x600 in order for
// some constants used below to be declared
#define _WIN32_WINNT  _WIN32_WINNT_WIN6
 // Windows Server 2008
#include <ws2tcpip.h>
#endif


#include <stdio.h>
#include <ctype.h>
#include <ziti/ziti_log.h>
#include <memory.h>
#include <ziti/ziti_tunnel_cbs.h>
#include "ziti_hosting.h"
#include "tlsuv/tlsuv.h"
#include "../ziti-tunnel/tunnel_l2.h"

#if _WIN32
#ifndef strcasecmp
#define strcasecmp(a,b) stricmp(a,b)
#endif
#endif

#define KEEPALIVE_DELAY 60

/********** hosting **********/
static void on_bridge_close(uv_handle_t *handle);

struct hosted_io_ctx_s {
    struct hosted_service_ctx_s *service;
    ziti_connection client;
    tunneler_app_data *app_data;
    char client_identity[80];
    const char *computed_dst_protocol;
    const char *computed_dst_ip_or_hn;
    const char *computed_dst_port;
    char resolved_dst[80];
    tlsuv_connector_req connector_req;
    // valid (ss_family != AF_UNSPEC) when the client requested a TCP source address; the actual
    // bind happens on the socket the tlsuv connector opens (see on_hosted_client_connect)
    struct sockaddr_storage bound_source_addr;
    union {
        uv_tcp_t tcp;
        uv_udp_t udp;
    } server;
};

static void hosted_io_context_free(hosted_io_context io) {
    if (io) {
        if (io->app_data) {
            free_tunneler_app_data_ptr(io->app_data);
        }
        free(io);
    }
}

static void ziti_conn_close_cb(ziti_connection zc) {
    struct hosted_io_ctx_s *io_ctx = ziti_conn_data(zc);
    if (io_ctx) {
        ZITI_LOG(TRACE, "hosted_service[%s] client[%s] ziti_conn[%p] io[%p] closed",
                 io_ctx->service->service_name, io_ctx->client_identity, zc, io_ctx);
        hosted_io_context_free(io_ctx);
        ziti_conn_set_data(zc, NULL);
    } else {
        ZITI_LOG(TRACE, "ziti_conn[%p] is closed", zc);
    }
}

#define safe_free(p) if ((p) != NULL) free((p))

#define STAILQ_CLEAR(slist_head, free_fn) do { \
    while (!STAILQ_EMPTY(slist_head)) { \
        void *elem = STAILQ_FIRST(slist_head); \
        STAILQ_REMOVE_HEAD((slist_head), entries); \
        free_fn(elem); \
    } \
} while(0)

static void free_hosted_service_ctx(struct hosted_service_ctx_s *hosted_ctx) {
    if (hosted_ctx == NULL) {
        return;
    }
    // cfg is borrowed from the owning ziti_host_t, which frees it (free_ziti_host())
    safe_free(hosted_ctx->service_name);

    if (hosted_ctx->forward_protocol) {
        STAILQ_CLEAR(&hosted_ctx->proto_u.allowed_protocols, safe_free);
    }

    if (hosted_ctx->forward_address) {
        STAILQ_CLEAR(&hosted_ctx->addr_u.allowed_addresses, safe_free);

        while(!LIST_EMPTY(&hosted_ctx->addr_u.allowed_hostnames)) {
            struct allowed_hostname_s *dns_entry = LIST_FIRST(&hosted_ctx->addr_u.allowed_hostnames);
            LIST_REMOVE(dns_entry, _next);
            safe_free(dns_entry->domain_name);
            safe_free(dns_entry);
        }

        ziti_address_translation_array zats = hosted_ctx->addr_u.translations;
        for (int i = 0; zats != NULL && zats[i] != NULL; i++) {
            free(zats[i]);
        }
        safe_free(hosted_ctx->addr_u.translations);
    }

    if (hosted_ctx->forward_port) {
        STAILQ_CLEAR(&hosted_ctx->port_u.allowed_port_ranges, safe_free);
    }

    STAILQ_CLEAR(&hosted_ctx->allowed_source_addresses, safe_free);

    if (hosted_ctx->proxy_connector != NULL) {
        hosted_ctx->proxy_connector->free(hosted_ctx->proxy_connector);
        hosted_ctx->proxy_connector = NULL;
        hosted_ctx->connector = NULL;
    }

    free(hosted_ctx);
}

/** the single place a hosted service is torn down, whatever caused its server connection to
 * close. owner (the ziti_host_t) is kept alive by stop_hosting() until we get here. */
void ziti_hosted_serv_conn_close_cb(ziti_connection serv) {
    struct hosted_service_ctx_s *hosted_ctx = ziti_conn_data(serv);
    if (hosted_ctx == NULL) {
        return;
    }
    void *owner = hosted_ctx->owner;
    free_hosted_service_ctx(hosted_ctx);
    ziti_host_release_conn(owner);
}

static void hosted_server_close_cb(uv_handle_t *handle) {
    struct hosted_io_ctx_s *io_ctx = handle->data;
    if (io_ctx->client) {
        ziti_close(io_ctx->client, ziti_conn_close_cb);
        ZITI_LOG(TRACE, "hosted_service[%s] client[%s] server_conn[%p] closed",
                 io_ctx->service->service_name, io_ctx->client_identity, handle);
    } else {
        ZITI_LOG(TRACE, "server_conn[%p] closed", handle);
        handle->data = NULL;
        safe_free(io_ctx);
    }
}

#define safe_close(h, cb) if(!uv_is_closing((uv_handle_t*)(h))) uv_close((uv_handle_t*)(h), cb)
static void hosted_server_close(struct hosted_io_ctx_s *io_ctx) {
    if (io_ctx == NULL) {
        return;
    }

    safe_close(&io_ctx->server, hosted_server_close_cb);
}

void *local_addr(uv_handle_t *h, struct sockaddr *name, int *len) {
    int err;

    if (h->type == UV_UDP) {
        uv_udp_t *udp = (uv_udp_t *) h;
        if ((err = uv_udp_getsockname(udp, name, len)) != 0) {
            ZITI_LOG(ERROR, "uv_udp_getsockname failed: %s (%d)", uv_strerror(err), err);
            return NULL;
        }
    } else if (h->type == UV_TCP) {
        uv_tcp_t *tcp = (uv_tcp_t *) h;
        if ((err = uv_tcp_getsockname(tcp, name, len)) != 0) {
            ZITI_LOG(ERROR, "uv_tcp_getsockname failed: %s (%d)", uv_strerror(err), err);
            return NULL;
        }
    } else {
        ZITI_LOG(ERROR, "unexpected uv handle type %d", h->type);
        return NULL;
    }

    return name;
}

static void on_hosted_l2_client_connect_complete(ziti_connection clt, int err) {
    io_ctx_t *io = ziti_conn_data(clt);
    if (err != ZITI_OK) {
        ZITI_LOG(ERROR, "connect failed: %s", ziti_errorstr(err));
        if (io) {
            free(io->tnlr_io->service_name);
            free(io->tnlr_io);
            free(io->ziti_io);
            free(io);
        }
        return;
    }

    uint16_t ethtype = strtol(io->tnlr_io->intercepted, NULL, 16);
    tunneler_l2_add_conn(ethtype, io);
}

/** called by ziti sdk when a client connection is established (or fails) */
static void on_hosted_client_connect_complete(ziti_connection clt, int err) {
    struct hosted_io_ctx_s *io_ctx = ziti_conn_data(clt);

    if (io_ctx == NULL) {
        ZITI_LOG(WARN, "missing io_ctx");
        ziti_close(clt, ziti_conn_close_cb);
        return;
    }

    if (err == ZITI_OK) {
        int rc;
        uv_handle_t *server = (uv_handle_t *) &io_ctx->server.tcp;
        uv_os_fd_t fd;
        if ((rc = uv_fileno(server, &fd)) != 0) {
            ZITI_LOG(ERROR, "failed to bridge client[%s] with hosted_service[%s] fd[%d]: %s",
                     io_ctx->client_identity, io_ctx->service->service_name,
                     fd, uv_strerror(rc));
            hosted_server_close(io_ctx);
            return;
        }

        struct sockaddr_storage name_storage;
        struct sockaddr *name = (struct sockaddr *) &name_storage;
        int len = sizeof(name_storage);
        local_addr(server, name, &len);
        uv_getnameinfo_t req = {0};
        uv_getnameinfo(io_ctx->service->tnlr_ctx->loop, &req, NULL, name, NI_NUMERICHOST|NI_NUMERICSERV);
        ZITI_LOG(DEBUG, "hosted_service[%s] client[%s] local_addr[%s:%s] fd[%d] server[%s] connected %d", io_ctx->service->service_name,
                 io_ctx->client_identity, req.host, req.service, fd, io_ctx->resolved_dst, len);
        rc = ziti_conn_bridge(clt, server, on_bridge_close);
        if (rc != 0) {
            ZITI_LOG(ERROR, "failed to bridge client[%s] with hosted_service[%s] laddr[%s:%s] fd[%d]: %s",
                     io_ctx->client_identity, io_ctx->service->service_name,
                     req.host, req.service, fd, uv_strerror(rc));
            hosted_server_close(io_ctx);
        }
    } else {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s] failed to connect: %s", io_ctx->service->service_name,
                 io_ctx->client_identity, ziti_errorstr(err));
        hosted_server_close(io_ctx);
    }
}


/**
 * accepts the client once the server connection is up, reporting the underlay addresses of the
 * server connection with the circuit. An address that can't be read is left out.
 * With a host.v1 proxy the connection goes to the proxy, so the remote address is the proxy's, as
 * the router reports for its own proxied terminators.
 */
static int accept_hosted_client(hosted_io_context io) {
    // a lookup that fails leaves its address AF_UNSPEC, which the SDK leaves out
    struct sockaddr_storage local = {0}, remote = {0};
    int local_len = sizeof(local), remote_len = sizeof(remote);
    if (io->server.tcp.type == UV_UDP) {
        uv_udp_getsockname(&io->server.udp, (struct sockaddr *) &local, &local_len);
        uv_udp_getpeername(&io->server.udp, (struct sockaddr *) &remote, &remote_len);
    } else {
        uv_tcp_getsockname(&io->server.tcp, (struct sockaddr *) &local, &local_len);
        uv_tcp_getpeername(&io->server.tcp, (struct sockaddr *) &remote, &remote_len);
    }

    ziti_accept_opts opts = {
            .local_addr = (const struct sockaddr *) &local,
            .remote_addr = (const struct sockaddr *) &remote,
    };
    return ziti_accept_with_opts(io->client, &opts, on_hosted_client_connect_complete, NULL);
}

static void complete_hosted_tcp_connection(hosted_io_context io_ctx) {
    ZITI_LOG(DEBUG, "hosted_service[%s], client[%s]: connected to server %s", io_ctx->service->service_name,
             io_ctx->client_identity, io_ctx->resolved_dst);

    uv_tcp_t *tcp = &io_ctx->server.tcp;

    if (uv_tcp_keepalive(tcp, 1, KEEPALIVE_DELAY) != 0) {
        ZITI_LOG(WARN, "hosted_service[%s], client[%s]: failed to set TCP keepalive",
                 io_ctx->service->service_name, io_ctx->client_identity);
    }
    if (uv_tcp_nodelay(tcp, 1) != 0)  {
        ZITI_LOG(WARN, "hosted_service[%s], client[%s]: failed to set TCP nodelay",
                 io_ctx->service->service_name, io_ctx->client_identity);
    }

    accept_hosted_client(io_ctx);
}

/**
 * called by tlsuv connector when a TCP connection to a hosted server is established (or failed)
 */
static void on_hosted_tcp_connector_connect(uv_os_sock_t sock, int status, void *ctx) {
    hosted_io_context io = ctx;
    io->connector_req = NULL;

    if (status != 0) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s]: connect to %s:%s failed: %s",
                 io->service->service_name, io->client_identity,
                 io->computed_dst_ip_or_hn, io->computed_dst_port, uv_strerror(status));
        hosted_server_close(io);
        return;
    }

    int uv_err = uv_tcp_open(&io->server.tcp, sock);
    if (uv_err != 0) {
        ZITI_LOG(ERROR, "uv_tcp_open failed: %s (e=%d)", uv_strerror(uv_err), uv_err);
        hosted_server_close(io);
        return;
    }

    struct sockaddr_storage peer_storage;
    struct sockaddr *peer = (struct sockaddr *)&peer_storage;
    int peer_len = sizeof(peer_storage);
    uv_tcp_getpeername(&io->server.tcp, peer, &peer_len);
    uv_getnameinfo_t ni_req = {0};
    int ni_err = uv_getnameinfo(io->service->tnlr_ctx->loop, &ni_req, NULL, peer, NI_NUMERICHOST | NI_NUMERICSERV);
    if (ni_err == 0) {
        snprintf(io->resolved_dst, sizeof(io->resolved_dst), "tcp:%s:%s", ni_req.host, ni_req.service);
    } else {
        snprintf(io->resolved_dst, sizeof(io->resolved_dst), "tcp:%s:%s",
                 io->computed_dst_ip_or_hn, io->computed_dst_port);
    }

    if (io->client == NULL) {
        ZITI_LOG(WARN, "hosted_service[%s] client[%s]: client closed before server connection was established",
                 io->service->service_name, io->client_identity);
        hosted_server_close(io);
        return;
    }

    complete_hosted_tcp_connection(io);
}


static int get_protocol_id(const char *protocol) {
    if (strcasecmp(protocol, "tcp") == 0) {
        return IPPROTO_TCP;
    } else if (strcasecmp(protocol, "udp") == 0) {
        return IPPROTO_UDP;
    }
    return -1;
}

static const char *get_protocol_str(int protocol_id) {
    switch (protocol_id) {
        case IPPROTO_TCP:
            return "tcp";
        case IPPROTO_UDP:
            return "udp";
        default:
            return "NUL";
    }
}

static bool allowed_hostname_match(const char *hostname, const allowed_hostnames_t *hostnames) {
    struct allowed_hostname_s *entry;
    LIST_FOREACH(entry, hostnames, _next) {
        if (entry->domain_name[0] == '*') {
            if (entry->domain_name[1] == '\0') return true;
            for (char *dot = strchr(hostname, '.'); dot != NULL; dot = strchr(dot + 1, '.')) {
                if (strcasecmp(dot, entry->domain_name + 1) == 0) return true;
            }
        } else if (strcasecmp(hostname, entry->domain_name) == 0) {
            return true;
        }
    }
    return false;
}

static const char *compute_dst_protocol(const host_ctx_t *service, const tunneler_app_data *app_data,
                                        int *protocol_number, char *err, size_t err_sz) {
    const char *dst_proto;
    if (service->forward_protocol) {
        if (app_data == NULL || app_data->dst_protocol == NULL || app_data->dst_protocol[0] == '\0') {
            snprintf(err, err_sz, "config specifies 'forwardProtocol', but client didn't send %s in app_data",
                     DST_PROTO_KEY);
            return NULL;
        }
        if (!protocol_match(app_data->dst_protocol, &service->proto_u.allowed_protocols)) {
            snprintf(err, err_sz, "requested protocol '%s' is not in 'allowedProtocols'", app_data->dst_protocol);
            return NULL;
        }
        dst_proto = app_data->dst_protocol;
    } else {
        dst_proto = service->proto_u.protocol;
    }

    if ((*protocol_number = get_protocol_id(dst_proto)) < 0) {
        snprintf(err, err_sz, "requested protocol '%s' is not supported", dst_proto);
        return NULL;
    }

    return dst_proto;
}

/** replace prefix bits in `dst_inout` with those from `to_prefix` */
static bool ziti_address_translate(ziti_address *dst_ip_inout, const ziti_address *to_prefix) {
    if (to_prefix->type != ziti_address_cidr || to_prefix->addr.cidr.af != dst_ip_inout->addr.cidr.af) {
        return false;
    }

    uint8_t prefix_bytes = to_prefix->addr.cidr.bits / 8;
    uint8_t prefix_spare_bits = to_prefix->addr.cidr.bits % 8;
    uint8_t all_bits = to_prefix->addr.cidr.af == AF_INET ? 32 : 128;
    uint8_t *dst_ip_bytes = dst_ip_inout->addr.cidr.ip.s6_addr;

    for (int i = 0; i < prefix_bytes; i++) {
        dst_ip_bytes[i] = to_prefix->addr.cidr.ip.s6_addr[i];
    }
    if (prefix_spare_bits > 0 && prefix_bytes < all_bits / 8) {
        uint8_t mask = 0xff << (8 - prefix_spare_bits);
        dst_ip_bytes[prefix_bytes] =
                (to_prefix->addr.cidr.ip.s6_addr[prefix_bytes]) & mask | (dst_ip_bytes[prefix_bytes] & ~mask);
    }
    return true;
}
static ziti_address_translation *find_translation(const ziti_address *ip, ziti_address_translation_array zats) {
    char ip_str[64], from_str[64];
    ziti_address_print(ip_str, sizeof(ip_str), ip);
    for (int i = 0; zats != NULL && zats[i] != NULL; i++) {
        ziti_address_print(from_str, sizeof(from_str), &zats[i]->from);
        ZITI_LOG(TRACE, "comparing '%s' with %s'", ip_str, from_str);
        if (ziti_address_match(ip, &zats[i]->from) >= 0) {
            return zats[i];
        }
    }
    return NULL;
}

static const char *compute_dst_ip_or_hn(const host_ctx_t *service, const tunneler_app_data *app_data,
                                        bool *is_ip, char *err, size_t err_sz) {
    const char *ip_or_hn;
    bool ip_expected = false;
    bool hn_expected = false;
    if (service->forward_address) {
        if (app_data != NULL) {
            if (app_data->dst_hostname != NULL) {
                ZITI_LOG(VERBOSE, "using address from dst_hostname");
                ip_or_hn = app_data->dst_hostname;
                hn_expected = true;
            } else if (app_data->dst_ip != NULL) {
                ZITI_LOG(VERBOSE, "using address from dst_ip");
                ip_or_hn = app_data->dst_ip;
                ip_expected = true;
            } else {
                snprintf(err, err_sz, "config specifies 'forwardAddress', but client didn't send %s or %s in app_data",
                         DST_IP_KEY, DST_HOST_KEY);
                return NULL;
            }
        } else {
            snprintf(err, err_sz, "config specifies 'forwardAddress', but client didn't send app_data");
            return NULL;
        }
    } else {
        ZITI_LOG(VERBOSE, "using address from config");
        ip_or_hn = service->addr_u.address;
    }

    ziti_address dst;
    if (!ziti_address_from_string(&dst, ip_or_hn)) {
        snprintf(err, err_sz, "failed to parse %s", ip_or_hn);
        return NULL;
    }
    *is_ip = (dst.type == ziti_address_cidr);

    if (ip_expected && *is_ip == false) {
        ZITI_LOG(DEBUG, "client forwarded non-IP %s in dst_ip", ip_or_hn);
    }
    if (hn_expected && *is_ip == true) {
        ZITI_LOG(DEBUG, "client forwarded IP %s in dst_hostname", ip_or_hn);
    }

    // authorize address if forwarding
    if (service->forward_address) {
        if (dst.type == ziti_address_hostname) {
            if (!allowed_hostname_match(ip_or_hn, &service->addr_u.allowed_hostnames)) {
                snprintf(err, err_sz, "requested address '%s' is not in allowedAddresses",
                         app_data->dst_hostname);
                return NULL;
            }
        } else if (dst.type == ziti_address_cidr) {
            if (!address_match(&dst, &service->addr_u.allowed_addresses)) {
                snprintf(err, err_sz, "requested address '%s' is not in allowedAddresses", app_data->dst_ip);
                return NULL;
            }
            // check for a matching translation
            const ziti_address_translation *x = find_translation(&dst, service->addr_u.translations);
            if (x) {
                if (ziti_address_translate(&dst, &x->to)) {
                    static char translated_ip[IP6ADDR_STRLEN_MAX];
                    ziti_address_print(translated_ip, sizeof(translated_ip), &dst);
                    char *slash = strchr(translated_ip, '/');
                    if (slash) *slash = '\0';
                    ip_or_hn = translated_ip;
                }
            }
        }
    }

    return ip_or_hn;
}

static const char *compute_dst_port(const host_ctx_t *service, const tunneler_app_data *app_data, char *err, size_t err_sz) {
    if (service->forward_port) {
        if (app_data == NULL || app_data->dst_port == NULL || app_data->dst_port[0] == '\0') {
            snprintf(err, err_sz, "config specifies 'forwardPort' but client didn't send %s in app_data", DST_PORT_KEY);
            return NULL;
        }
        errno = 0;
        int port = (int) strtol(app_data->dst_port, NULL, 10);
        if (errno != 0) {
            snprintf(err, err_sz, "invalid %s '%s' in app_data", DST_PORT_KEY, app_data->dst_port);
            return NULL;
        }
        if (!port_match(port, &service->port_u.allowed_port_ranges)) {
            snprintf(err, err_sz, "requested port '%s' is not in allowedPortRanges", app_data->dst_port);
            return NULL;
        }
        return app_data->dst_port;
    }

    static char port_from_config[12];
    snprintf(port_from_config, sizeof(port_from_config), "%d", service->port_u.port);
    return port_from_config;
}

/**
 * splits a `host[:port]` string in place. recognizes `[addr]:port` / `[addr]` (required for an
 * IPv6 literal with a port, since the address itself contains colons) and plain `addr:port` /
 * `addr` for everything else. a bare, unbracketed address with more than one colon is assumed to
 * be an IPv6 literal with no port -- splitting on any of its colons would silently corrupt it.
 */
static char *split_host_port(char *buf, char **port_out) {
    *port_out = NULL;

    if (buf[0] == '[') {
        char *end = strchr(buf, ']');
        if (end != NULL) {
            *end = '\0';
            if (end[1] == ':') {
                *port_out = end + 2;
            }
            return buf + 1;
        }
        // malformed: unterminated '[' -- fall through and treat the whole thing as the host
    }

    char *first_colon = strchr(buf, ':');
    if (first_colon != NULL && strchr(first_colon + 1, ':') == NULL) {
        *first_colon = '\0';
        *port_out = first_colon + 1;
    }
    return buf;
}

static int do_bind(hosted_io_context io, const char *addr, int socktype) {
    // split out the ip and port if one was specified; see split_host_port() for the [addr]:port convention
    char *buf = strdup(addr);
    char *port;
    char *src_ip = split_host_port(buf, &port);

    uv_getaddrinfo_t ai_req = {0};
    struct addrinfo hints = {0};
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_protocol = get_protocol_id(io->computed_dst_protocol);
    hints.ai_socktype = socktype;

    int uv_err = uv_getaddrinfo(io->service->tnlr_ctx->loop, &ai_req, NULL, src_ip, port, &hints);
    free(buf);

    if (uv_err != 0) {
        ZITI_LOG(ERROR, "hosted_service[%s], client[%s]: getaddrinfo(%s) failed: %s",
                 io->service->service_name, io->client_identity, addr, uv_strerror(uv_err));
        return -1;
    }

    if (ai_req.addrinfo->ai_next != NULL) {
        ZITI_LOG(DEBUG, "hosted_service[%s], client[%s]: getaddrinfo(%s) returned multiple results; using first",
                 io->service->service_name, io->client_identity, addr);
    }

    ziti_address src_za;
    ziti_address_from_sockaddr(&src_za, ai_req.addrinfo->ai_addr); // convert for easy validation
    if (!address_match(&src_za, &io->service->allowed_source_addresses)) {
        ZITI_LOG(ERROR, "hosted_service[%s], client[%s] client requested source IP %s is not allowed",
                 io->service->service_name, io->client_identity, addr);
        return -1;
    }

    switch (hints.ai_protocol) {
        case IPPROTO_TCP:
            // the source address was validated above; stash it so on_hosted_client_connect can
            // pass it to the connector, which does the actual bind on the socket it opens.
            memcpy(&io->bound_source_addr, ai_req.addrinfo->ai_addr, ai_req.addrinfo->ai_addrlen);
            uv_err = 0;
            break;
        case IPPROTO_UDP:
            uv_err = uv_udp_bind(&io->server.udp, ai_req.addrinfo->ai_addr, 0);
            break;
        default:
            ZITI_LOG(ERROR, "hosted_service[%s] client[%s] unsupported protocol %d when binding source address",
                     io->service->service_name, io->client_identity, hints.ai_protocol);
            uv_err = UV_EINVAL;
    }

    uv_freeaddrinfo(ai_req.addrinfo);

    if (uv_err != 0) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s]: bind failed: %s", io->service->service_name,
                 io->client_identity, uv_strerror(uv_err));
        return -1;
    }

    return 0;
}

static hosted_io_context hosted_io_context_new(struct hosted_service_ctx_s *service_ctx, ziti_connection client,
        tunneler_app_data *app_data, const char *dst_protocol, const char *dst_ip_or_hn, const char *dst_port) {
    hosted_io_context io = calloc(1, sizeof(struct hosted_io_ctx_s));
    io->service = service_ctx;

    // include underlay details in client identity if available
    if (app_data && app_data->src_protocol && app_data->src_ip && app_data->src_port) {
        snprintf(io->client_identity, sizeof(io->client_identity), "%s] client_src_addr[%s:%s:%s", ziti_conn_source_identity(client),
                 app_data->src_protocol, app_data->src_ip, app_data->src_port);
    } else {
        strncpy(io->client_identity, ziti_conn_source_identity(client), sizeof(io->client_identity));
    }
    io->computed_dst_protocol = dst_protocol;
    io->computed_dst_ip_or_hn = dst_ip_or_hn;
    io->computed_dst_port = dst_port;

    int socktype, uv_err;
    int protocol_number = get_protocol_id(dst_protocol);
    switch (protocol_number) {
        case IPPROTO_TCP:
            uv_err = uv_tcp_init(service_ctx->tnlr_ctx->loop, &io->server.tcp);
            socktype = SOCK_STREAM;
            io->server.tcp.data = io;
            break;
        case IPPROTO_UDP:
            uv_err = uv_udp_init(service_ctx->tnlr_ctx->loop, &io->server.udp);
            socktype = SOCK_DGRAM;
            io->server.udp.data = io;
            break;
        default:
            ZITI_LOG(ERROR, "hosted_service[%s] client[%s] unsupported protocol '%s''", service_ctx->service_name,
                     io->client_identity, dst_protocol);
            free(io);
            return NULL;
    }
    if (uv_err != 0) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s] dst[%s:%s:%s] failed to initialize underlay handle: %s",
                 service_ctx->service_name, io->client_identity, dst_protocol, dst_ip_or_hn, dst_port, uv_strerror(uv_err));
        free(io);
        return NULL;
    }
    // uv handle has been initialized and must be closed before freeing `io` now.

    // if app_data includes source ip[:port], verify that it is allowed before attempting to bind
    if (app_data && app_data->source_addr && app_data->source_addr[0] != '\0') {
        if (do_bind(io, app_data->source_addr, socktype) != 0) {
            hosted_server_close(io);
            return NULL;
        }
    }

    // success. now set references to ziti connection and app_data so cleanup happens in ziti_conn_close_cb
    io->client = client;
    io->app_data = app_data;

    return io;
}

static void on_hosted_client_connect_resolved(uv_getaddrinfo_t* req, int status, struct addrinfo* res);

/** called by ziti sdk when a ziti endpoint (client) initiates connection to a hosted service
 * - compute dial address (from appdata if forwarding, or from dial address in config)
 * - if forwarding, validate address is allowed
 * - validate src address if specified
 * - initiate async dns resolution of dial address (if computed address is hostname?)
 */
static void on_hosted_client_connect(ziti_connection serv, ziti_connection clt, int status, const ziti_client_ctx *clt_ctx) {
    struct hosted_service_ctx_s *service_ctx = ziti_conn_data(serv);

    if (service_ctx == NULL) {
        ZITI_LOG(ERROR, "null service_ctx");
        ziti_close(clt, NULL);
        return;
    }

    if (status != ZITI_OK) {
        ZITI_LOG(ERROR, "hosted_service[%s] incoming connection failed: %s", service_ctx->service_name, ziti_errorstr(status));
        ziti_close(clt, NULL);
        // ZITI_SERVICE_UNAVAILABLE here means the sdk gave up on the binding. drop the host from
        // ziti_instance->hosts now rather than in ziti_hosted_serv_conn_close_cb, which waits for
        // serv's children to drain: until then a service event with an unchanged config would reuse
        // this dead host instead of hosting the service again.
        // if stop_hosting() also closes serv, ziti_close() is a no-op.
        if (status == ZITI_SERVICE_UNAVAILABLE) {
            ziti_host_unmap(service_ctx->owner);
            ziti_close(serv, ziti_hosted_serv_conn_close_cb);
        }
        return;
    }

    const char *app_data_json = (const char *) clt_ctx->app_data;
    ZITI_LOG(DEBUG, "hosted_service[%s] client[%s]: received app_data_json='%.*s'", service_ctx->service_name,
             clt_ctx->caller_id, (int) clt_ctx->app_data_sz, app_data_json);

    if (service_ctx->cfg_type == L2_HOST_CFG_V1) {
        // this connection will be handled directly by the l2 netif instead of being handed
        // to ziti_bridge. that's why we attach an io context instead of a hosted io
        // context (yes, these contexts should be unified).
        io_ctx_t *io = calloc(1, sizeof(io_ctx_t));
        io->write_fn = service_ctx->tnlr_ctx->opts.ziti_write;
        io->close_fn = service_ctx->tnlr_ctx->opts.ziti_close;
        io->close_write_fn = service_ctx->tnlr_ctx->opts.ziti_close_write;

        struct ziti_io_ctx_s *ziti_io = io->ziti_io = calloc(1, sizeof(ziti_io_context));
        ziti_io->ziti_conn = clt;
        io->ziti_ctx = service_ctx->ziti_ctx;

        io->tnlr_io = calloc(1, sizeof(struct tunneler_io_ctx_s));
        io->tnlr_io->tnlr_ctx = service_ctx->tnlr_ctx;
        io->tnlr_io->proto = tun_l2;
        io->tnlr_io->service_name = strdup(service_ctx->service_name);
        snprintf(io->tnlr_io->client, sizeof(io->tnlr_io->client), "%s", clt_ctx->caller_id);
        tunneler_l2_app_data *app_data = NULL;
        if (app_data_json != NULL && parse_tunneler_l2_app_data_ptr(&app_data, app_data_json, clt_ctx->app_data_sz) < 0) {
            ZITI_LOG(ERROR, "hosted_service[%s] client[%s]: failed to parse app_data_json '%.*s'",
                     service_ctx->service_name, clt_ctx->caller_id, (int) clt_ctx->app_data_sz, app_data_json);
            ziti_close(clt, NULL);
            return;
        }
        snprintf(io->tnlr_io->intercepted, sizeof(io->tnlr_io->intercepted), "%s", app_data->l2_ethtype);
        free_tunneler_l2_app_data_ptr(app_data);

        // there is no connection to set up on this side of the tunnel, so just accept now.
        ziti_conn_set_data(clt, io);
        int err = ziti_accept(clt, on_hosted_l2_client_connect_complete, on_ziti_data);
        if (err != ZITI_OK) {
            ZITI_LOG(ERROR, "ziti_accept failed: %s", ziti_errorstr(err));
            ziti_close(clt, NULL);
            free(io->ziti_io);
            free(io->tnlr_io->service_name);
            free(io->tnlr_io);
            free(io);
            return;
        }

        return;
    }

    tunneler_app_data *app_data = NULL;
    if (app_data_json != NULL && parse_tunneler_app_data_ptr(&app_data, app_data_json, clt_ctx->app_data_sz) < 0) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s]: failed to parse app_data_json '%.*s'",
                 service_ctx->service_name, clt_ctx->caller_id, (int) clt_ctx->app_data_sz, app_data_json);
        ziti_close(clt, NULL);
        return;
    }

    if (app_data != NULL && app_data->conn_type == TunnelConnectionTypes.resolver) {
        accept_resolver_conn(clt, &service_ctx->addr_u.allowed_hostnames);
        free_tunneler_app_data_ptr(app_data);
        return;
    }

    char err[80];
    int protocol_number;
    const char *protocol = compute_dst_protocol(service_ctx, app_data, &protocol_number, err, sizeof(err));
    if (protocol == NULL) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s] failed to compute destination protocol: %s",
                 service_ctx->service_name, clt_ctx->caller_id, err);
        free_tunneler_app_data_ptr(app_data);
        ziti_close(clt, NULL);
        return;
    }

    bool is_ip;
    const char *ip_or_hn = compute_dst_ip_or_hn(service_ctx, app_data, &is_ip, err, sizeof(err));
    if (ip_or_hn == NULL) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s] failed to compute destination address: %s",
                 service_ctx->service_name, clt_ctx->caller_id, err);
        free_tunneler_app_data_ptr(app_data);
        ziti_close(clt, NULL);
        return;
    }

    const char *port = compute_dst_port(service_ctx, app_data, err, sizeof(err));
    if (port == NULL) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s] failed to compute destination port: %s",
                 service_ctx->service_name, clt_ctx->caller_id, err);
        free_tunneler_app_data_ptr(app_data);
        ziti_close(clt, NULL);
        return;
    }

    hosted_io_context io = hosted_io_context_new(service_ctx, clt, app_data, protocol, ip_or_hn, port);
    if (io == NULL) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s] failed to create io context", service_ctx->service_name,
                 clt_ctx->caller_id);
        free_tunneler_app_data_ptr(app_data);
        ziti_close(clt, NULL);
        return;
    }

    ZITI_LOG(INFO, "hosted_service[%s] client[%s] dst_addr[%s:%s:%s]: incoming connection",
             service_ctx->service_name, io->client_identity, protocol, ip_or_hn, port);

    ziti_conn_set_data(clt, io);

    if (protocol_number == IPPROTO_TCP) {
        const struct sockaddr *bound_source_addr = io->bound_source_addr.ss_family != AF_UNSPEC
                ? (struct sockaddr *) &io->bound_source_addr : NULL;

        char proxy_desc[128] = "";
        if (service_ctx->proxy_connector != NULL) {
            snprintf(proxy_desc, sizeof(proxy_desc), " through proxy[%s]", service_ctx->proxy_addr);
        }
        char source_desc[96] = "";
        if (bound_source_addr != NULL) {
            snprintf(source_desc, sizeof(source_desc), " with source address[%s]", app_data->source_addr);
        }
        ZITI_LOG(DEBUG, "hosted_service[%s] client[%s] dst_addr[%s:%s:%s] connecting%s%s",
                 service_ctx->service_name, io->client_identity, protocol, ip_or_hn, port,
                 proxy_desc, source_desc);

        io->connector_req = service_ctx->connector->connect(service_ctx->tnlr_ctx->loop, service_ctx->connector,
                                                            ip_or_hn, port, bound_source_addr, on_hosted_tcp_connector_connect, io);
        return;
    }

    // UDP: proxy connectors don't support UDP
    if (service_ctx->proxy_connector != NULL) {
        ZITI_LOG(WARN, "hosted_service[%s] client[%s] cannot use proxy for udp. dropping connection",
                 service_ctx->service_name, io->client_identity);
        hosted_server_close(io);
        return;
    }

    struct addrinfo hints = {0};
    hints.ai_protocol = protocol_number;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICSERV;
    if (is_ip) hints.ai_flags |= AI_NUMERICHOST;

    uv_getaddrinfo_t *ai_req = calloc(1, sizeof(uv_getaddrinfo_t));
    ai_req->data = io;
    int s = uv_getaddrinfo(service_ctx->tnlr_ctx->loop, ai_req, on_hosted_client_connect_resolved, ip_or_hn, port, &hints);
    if (s != 0) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s]: getaddrinfo(%s:%s:%s) failed: %s",
                 service_ctx->service_name, io->client_identity, protocol, ip_or_hn, port, uv_strerror(s));
        free(ai_req);
        hosted_server_close(io);
        return;
    }
}

static void on_hosted_client_connect_resolved(uv_getaddrinfo_t* ai_req, int status, struct addrinfo* res) {
    hosted_io_context io = ai_req->data;
    if (io == NULL) {
        ZITI_LOG(ERROR, "null io");
        if (status >= 0) uv_freeaddrinfo(res);
        free(ai_req);
        return;
    }

    if (status < 0) {
        ZITI_LOG(ERROR, "hosted_service[%s] client[%s] getaddrinfo(%s:%s:%s) failed: %s", io->service->service_name,
                 io->client_identity, io->computed_dst_protocol, io->computed_dst_ip_or_hn, io->computed_dst_port,
                 uv_strerror(status));
        free(ai_req);
        ZITI_LOG(DEBUG, "closing c[%p] io[%p]", io->client, ziti_conn_data(io->client));
        hosted_server_close(io);
        return;
    }

    if (res->ai_next != NULL) {
        ZITI_LOG(DEBUG, "hosted_service[%s], client[%s]: getaddrinfo(%s:%s:%s) returned multiple results; using first",
                 io->service->service_name, io->client_identity, io->computed_dst_protocol,
                 io->computed_dst_ip_or_hn, io->computed_dst_port);
    }

    uv_getnameinfo_t ni_req = {0};
    int uv_err = uv_getnameinfo(io->service->tnlr_ctx->loop, &ni_req, NULL, res->ai_addr, NI_NUMERICHOST | NI_NUMERICSERV);
    if (uv_err == 0) {
        snprintf(io->resolved_dst, sizeof(io->resolved_dst), "%s:%s:%s",
                 get_protocol_str(res->ai_protocol), ni_req.host, ni_req.service);
    } else {
        ZITI_LOG(WARN, "hosted_service[%s] client[%s] getnameinfo failed: %s", io->service->service_name,
                 io->client_identity, uv_strerror(uv_err));
        strncpy(io->resolved_dst, "<unknown>", sizeof(io->resolved_dst));
    }

    ZITI_LOG(DEBUG, "hosted_service[%s] client[%s] initiating udp connection to %s",
             io->service->service_name, io->client_identity, io->resolved_dst);

    uv_err = uv_udp_connect(&io->server.udp, res->ai_addr);
    if (uv_err != 0) {
        ZITI_LOG(ERROR, "hosted_service[%s], client[%s]: uv_udp_connect failed: %s",
                 io->service->service_name, io->client_identity, uv_strerror(uv_err));
        hosted_server_close(io);
    } else if (accept_hosted_client(io) != ZITI_OK) {
        ZITI_LOG(ERROR, "ziti_accept failed");
        hosted_server_close(io);
    }

    uv_freeaddrinfo(res);
    free(ai_req);
}

/** called by ziti SDK when a hosted service listener is ready */
static void hosted_listen_cb(ziti_connection serv, int status) {
    ZITI_LOG(DEBUG, "status[%d]", status);
    struct hosted_service_ctx_s *host_ctx = ziti_conn_data(serv);
    if (host_ctx == NULL) {
        ZITI_LOG(DEBUG, "null host_ctx");
        return;
    }

    if (status != ZITI_OK) {
        ZITI_LOG(ERROR, "unable to host service %s: %s", host_ctx->service_name, ziti_errorstr(status));
        ziti_close(serv, ziti_hosted_serv_conn_close_cb);
        return;
    }

    ZITI_LOG(DEBUG, "hosted_service[%s] listening", host_ctx->service_name);
}

#define DEFAULT_LISTEN_OPTS (ziti_listen_opts){ \
.bind_using_edge_identity = false,              \
.identity = NULL,                               \
.max_connections = 3,                           \
.connect_timeout_seconds = 5,                   \
.terminator_precedence = PRECEDENCE.DEFAULT,    \
.terminator_cost = 0, }

static void listen_opts_from_host_cfg_v1(ziti_listen_opts *opts, const ziti_listen_options *config_listen_options) {
    *opts = DEFAULT_LISTEN_OPTS;

    if (config_listen_options) {
        opts->bind_using_edge_identity = config_listen_options->bind_with_identity;
        opts->identity = (char*)config_listen_options->identity;
        int cfg_max_conns = (int)config_listen_options->max_connections;
        opts->max_connections = cfg_max_conns > 0 ? cfg_max_conns : DEFAULT_LISTEN_OPTS.max_connections;
        int cfg_to = (int)config_listen_options->connect_timeout_seconds;
        opts->connect_timeout_seconds = cfg_to > 0 ? cfg_to : DEFAULT_LISTEN_OPTS.connect_timeout_seconds;
        opts->terminator_cost = config_listen_options->cost;

        const char *prec = config_listen_options->precedence;
        if (prec) {
            if (strcmp(prec, "default") == 0) {
                opts->terminator_precedence = PRECEDENCE.DEFAULT;
            } else if (strcmp(prec, "required") == 0) {
                opts->terminator_precedence = PRECEDENCE.REQUIRED;
            } else if (strcmp(prec, "failed") == 0) {
                opts->terminator_precedence = PRECEDENCE.FAILED;
            } else {
                ZITI_LOG(WARN, "unsupported terminator precedence '%s'", prec);
            }
        }
    }
}

static void str_tolower(char *s) {
    for (; s != NULL && *s != '\0'; s++) {
        *s = (char) tolower((unsigned char) *s);
    }
}

#define TUNNELER_ID_NAME_VAR "$tunneler_id.name"

int resolve_listen_identity(const ziti_listen_options *config_listen_options, const char *tunneler_id_name,
                            char **resolved) {
    *resolved = NULL;
    if (config_listen_options == NULL) {
        return 0;
    }

    // dialing tunnelers typically get the identity from a dns query, which may not preserve case
    bool lower = config_listen_options->listen_identity_type == ziti_listen_identity_type_dns;
    const char *template;
    if (config_listen_options->bind_with_identity) {
        if (!lower) {
            return 0; // the sdk binds with the edge identity name
        }
        template = TUNNELER_ID_NAME_VAR;
    } else if (config_listen_options->identity != NULL && config_listen_options->identity[0] != '\0') {
        template = config_listen_options->identity;
    } else {
        return 0;
    }

    bool substitute = strstr(template, TUNNELER_ID_NAME_VAR) != NULL;
    if (!substitute && !lower) {
        return 0; // literal identity can be used as-is
    }
    if (substitute && (tunneler_id_name == NULL || tunneler_id_name[0] == '\0')) {
        return -1;
    }

    char *buf = substitute ? string_replace_all(template, TUNNELER_ID_NAME_VAR, tunneler_id_name) : strdup(template);
    if (lower) {
        str_tolower(buf);
    }

    *resolved = buf;
    return 0;
}

static int ziti_address_translation_cmp(const void *a, const void *b) {
    const ziti_address_translation * const *xa = a;
    const ziti_address_translation * const *xb = b;
    return (int)((*xb)->prefix_length - (*xa)->prefix_length);
}


/** called by the tunneler sdk when a hosted service becomes available */
host_ctx_t *ziti_sdk_c_host(void *ziti_ctx, tunneler_context tnlr, const char *service_name, cfg_type_e cfg_type, const void *cfg) {
    if (service_name == NULL) {
        ZITI_LOG(ERROR, "null service_name");
        return NULL;
    }

    struct hosted_service_ctx_s *host_ctx = calloc(1, sizeof(struct hosted_service_ctx_s));
    host_ctx->service_name = strdup(service_name);
    host_ctx->ziti_ctx = ziti_ctx;
    host_ctx->tnlr_ctx = tnlr;
    host_ctx->cfg_type = cfg_type;
    host_ctx->cfg = cfg;

    const char *display_proto = "?", *display_addr = "?";
    char display_port[12] = { '?', '\0' };
    ziti_listen_opts listen_opts;
    ziti_listen_opts *listen_opts_p = NULL;
    const ziti_listen_options *config_listen_options = NULL;
    switch (cfg_type) {
        case HOST_CFG_V1: {
            const ziti_host_cfg_v1 *host_v1_cfg = cfg;
            config_listen_options = host_v1_cfg->listen_options;
            listen_opts_from_host_cfg_v1(&listen_opts, config_listen_options);
            listen_opts_p = &listen_opts;
            int i;

            host_ctx->forward_protocol = host_v1_cfg->forward_protocol;
            if (host_v1_cfg->forward_protocol) {
                STAILQ_INIT(&host_ctx->proto_u.allowed_protocols);
                model_string_array allowed_protos = host_v1_cfg->allowed_protocols;
                for (i = 0; allowed_protos != NULL && allowed_protos[i] != NULL; i++) {
                    protocol_t *p = calloc(1, sizeof(protocol_t));
                    p->protocol = strdup(allowed_protos[i]);
                    STAILQ_INSERT_TAIL(&host_ctx->proto_u.allowed_protocols, p, entries);
                }
                if (i == 0) {
                    ZITI_LOG(ERROR,
                             "hosted_service[%s] specifies 'forwardProtocol' with zero-length 'allowedProtocols'",
                             host_ctx->service_name);
                    free_hosted_service_ctx(host_ctx);
                    return NULL;
                }
            } else {
                host_ctx->proto_u.protocol = host_v1_cfg->protocol;
                display_proto = host_v1_cfg->protocol;
            }

            host_ctx->forward_address = host_v1_cfg->forward_address;
            if (host_v1_cfg->forward_address) {
                STAILQ_INIT(&host_ctx->addr_u.allowed_addresses);
                LIST_INIT(&host_ctx->addr_u.allowed_hostnames);

                ziti_address_array allowed_addrs = host_v1_cfg->allowed_addresses;
                for (i = 0; allowed_addrs != NULL && allowed_addrs[i] != NULL; i++) {
                    if (allowed_addrs[i]->type == ziti_address_hostname) {
                        ZITI_LOG(DEBUG, "hosted_service[%s] failed to parse allowed_address '%s' as IP address",
                                 host_ctx->service_name, allowed_addrs[i]->addr.hostname);
                        struct allowed_hostname_s *dns_entry = calloc(1, sizeof(struct allowed_hostname_s));
                        dns_entry->domain_name = strdup(allowed_addrs[i]->addr.hostname);
                        LIST_INSERT_HEAD(&host_ctx->addr_u.allowed_hostnames, dns_entry, _next);
                    } else if (allowed_addrs[i]->type == ziti_address_cidr) {
                        address_t *a = calloc(1, sizeof(address_t));
                        ziti_address_print(a->str, sizeof(a->str), allowed_addrs[i]);
                        memcpy(&a->za, allowed_addrs[i], sizeof(a->za));
                        STAILQ_INSERT_TAIL(&host_ctx->addr_u.allowed_addresses, a, entries);
                    } else {
                        ZITI_LOG(WARN, "unknown ziti_address type %d", allowed_addrs[i]->type);
                    }
                }
                if (i == 0) {
                    ZITI_LOG(ERROR, "hosted_service[%s] specifies 'forwardAddress' with zero-length 'allowedAddresses'",
                             host_ctx->service_name);
                    free_hosted_service_ctx(host_ctx);
                    return NULL;
                }

                // sort address translations for easy lookups. work on a copy: cfg is borrowed from
                // the owning ziti_host_t, and mutating it would make the next config comparison fail.
                ziti_address_translation_array cfg_zats = host_v1_cfg->forward_address_translations;
                for (i = 0; cfg_zats != NULL && cfg_zats[i] != NULL; i++);
                if (i > 0) {
                    ziti_address_translation_array zats = calloc(i + 1, sizeof(ziti_address_translation *));
                    for (i = 0; cfg_zats[i] != NULL; i++) {
                        zats[i] = malloc(sizeof(ziti_address_translation));
                        memcpy(zats[i], cfg_zats[i], sizeof(ziti_address_translation));
                        zats[i]->from.addr.cidr.bits = zats[i]->prefix_length;
                        zats[i]->to.addr.cidr.bits = zats[i]->prefix_length;
                    }
                    qsort(zats, i, sizeof(ziti_address_translation *), ziti_address_translation_cmp);
                    for (i = 0; zats[i] != NULL; i++) {
                        char from[64], to[64];
                        ziti_address_print(from, sizeof(from), &zats[i]->from);
                        ziti_address_print(to, sizeof(to), &zats[i]->to);
                        ZITI_LOG(TRACE, "translating %s --> %s", from, to);
                    }
                    host_ctx->addr_u.translations = zats;
                }
            } else {
                host_ctx->addr_u.address = host_v1_cfg->address;
                display_addr = host_v1_cfg->address;
            }

            host_ctx->forward_port = host_v1_cfg->forward_port;
            if (host_v1_cfg->forward_port) {
                STAILQ_INIT(&host_ctx->port_u.allowed_port_ranges);
                ziti_port_range_array port_ranges = host_v1_cfg->allowed_port_ranges;
                for (i = 0; port_ranges != NULL && port_ranges[i] != NULL; i++) {
                    port_range_t *pr = parse_port_range(port_ranges[i]->low, port_ranges[i]->high);
                    STAILQ_INSERT_TAIL(&host_ctx->port_u.allowed_port_ranges, pr, entries);
                }
                if (i == 0) {
                    ZITI_LOG(ERROR, "hosted_service[%s] specifies 'forwardPort' with zero-length 'allowedPortRanges'",
                             host_ctx->service_name);
                    free_hosted_service_ctx(host_ctx);
                    return NULL;
                }
            } else {
                host_ctx->port_u.port = host_v1_cfg->port;
                snprintf(display_port, sizeof(display_port), "%d", (int)host_v1_cfg->port);
            }

            STAILQ_INIT(&host_ctx->allowed_source_addresses);
            ziti_address_array allowed_src_addrs = host_v1_cfg->allowed_source_addresses;
            for (i = 0; allowed_src_addrs != NULL && allowed_src_addrs[i] != NULL; i++) {
                if (allowed_src_addrs[i]->type != ziti_address_cidr) {
                    if (allowed_src_addrs[i]->type == ziti_address_hostname) {
                        ZITI_LOG(ERROR, "hosted_service[%s] cannot use hostname '%s' as `allowed_source_address`",
                                 host_ctx->service_name, allowed_src_addrs[i]->addr.hostname);
                    } else {
                        ZITI_LOG(ERROR, "unknown ziti_address type %d", allowed_src_addrs[i]->type);
                    }
                    free_hosted_service_ctx(host_ctx);
                    return NULL;
                }
                address_t *a = calloc(1, sizeof(address_t));
                ziti_address_print(a->str, sizeof(a->str), allowed_src_addrs[i]);
                memcpy(&a->za, allowed_src_addrs[i], sizeof(a->za));
                STAILQ_INSERT_TAIL(&host_ctx->allowed_source_addresses, a, entries);
            }

            if (host_v1_cfg->proxy.type == ziti_proxy_server_type_http) {
                const char *addr = host_v1_cfg->proxy.address;
                if (addr != NULL && addr[0] != '\0') {
                    struct tlsuv_url_s url = {0};
                    if (tlsuv_parse_url(&url, addr) == 0) {
                        host_ctx->proxy_addr = host_v1_cfg->proxy.address;
                        char host[128], port[6];
                        snprintf(host, sizeof(host), "%.*s", (int) url.hostname_len, url.hostname);
                        snprintf(port, sizeof(port), "%d", url.port);
                        host_ctx->proxy_connector = tlsuv_new_proxy_connector(tlsuv_PROXY_HTTP, host, port);
                        host_ctx->connector = host_ctx->proxy_connector;
                    } else {
                        ZITI_LOG(ERROR, "hosted_service[%s] could not parse host.v1 proxy address '%s' as '<host>:<port>'",
                                 host_ctx->service_name, host_v1_cfg->proxy.address);
                        free_hosted_service_ctx(host_ctx);
                        return NULL;
                    }
                }
            }
        }
            break;
        case L2_HOST_CFG_V1: {
            const ziti_l2_host_cfg_v1 *l2_host_v1_cfg = cfg;
            config_listen_options = l2_host_v1_cfg->listen_options;
            listen_opts_from_host_cfg_v1(&listen_opts, config_listen_options);
            listen_opts_p = &listen_opts;
            break;
        }
        case SERVER_CFG_V1: {
            const ziti_server_cfg_v1 *server_v1_cfg = cfg;
            display_proto = server_v1_cfg->protocol;
            host_ctx->forward_protocol = false;
            host_ctx->proto_u.protocol = server_v1_cfg->protocol;

            display_addr = server_v1_cfg->hostname;
            host_ctx->forward_address = false;
            host_ctx->addr_u.address = server_v1_cfg->hostname;

            snprintf(display_port, sizeof(display_port), "%d", (int)server_v1_cfg->port);
            host_ctx->forward_port = false;
            host_ctx->port_u.port = server_v1_cfg->port;
        }
            break;
        default:
            ZITI_LOG(WARN, "unexpected cfg_type %d", cfg_type);
            break;
    }

    if (host_ctx->connector == NULL) {
        host_ctx->connector = (tlsuv_connector_t *) tlsuv_global_connector();
    }

    snprintf(host_ctx->display_address, sizeof(host_ctx->display_address), "%s:%s:%s", display_proto, display_addr, display_port);

    char *listen_identity = NULL;
    if (listen_opts_p != NULL) {
        const ziti_identity *zid = ziti_get_identity(ziti_ctx);
        if (resolve_listen_identity(config_listen_options, zid != NULL ? zid->name : NULL, &listen_identity) != 0) {
            ZITI_LOG(ERROR, "hosted_service[%s] failed to resolve listen identity '%s'", host_ctx->service_name,
                     config_listen_options->bind_with_identity ? TUNNELER_ID_NAME_VAR : config_listen_options->identity);
            free_hosted_service_ctx(host_ctx);
            return NULL;
        }
        if (listen_identity != NULL) {
            listen_opts_p->identity = listen_identity;
            listen_opts_p->bind_using_edge_identity = false;
        }
    }

    ziti_connection serv;
    ziti_conn_init(ziti_ctx, &serv, host_ctx);
    host_ctx->serv = serv;
    int rc = ziti_listen_with_options(serv, service_name, listen_opts_p, hosted_listen_cb, on_hosted_client_connect);
    free(listen_identity); // ziti_listen_with_options copies it
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "hosted_service[%s] failed to bind: %s", host_ctx->service_name, ziti_errorstr(rc));
        // serv was never bound, so it has no disposer and must not be passed to ziti_close().
        // detach it so nothing can reach the freed host_ctx through it.
        ziti_conn_set_data(serv, NULL);
        free_hosted_service_ctx(host_ctx);
        return NULL;
    }

    return host_ctx;
}


static void on_uv_close(uv_handle_t *handle) {
    struct hosted_io_ctx_s *io_ctx = handle->data;
    hosted_io_context_free(io_ctx);
}

static void on_bridge_close(uv_handle_t *handle) {
    struct hosted_io_ctx_s *io_ctx = handle->data;
    uv_getnameinfo_t req = {0};
    if (io_ctx != NULL) {
        struct sockaddr_storage name_storage;
        struct sockaddr *name = (struct sockaddr *) &name_storage;
        int len = sizeof(name_storage);
        local_addr(handle, name, &len);
        uv_getnameinfo(io_ctx->service->tnlr_ctx->loop, &req, NULL, name, NI_NUMERICHOST | NI_NUMERICSERV);
    }
    uv_os_fd_t fd;
    uv_fileno(handle, &fd);
    ZITI_LOG(DEBUG, "closing local_addr[%s:%s] fd[%d] ", req.host, req.service, fd);
    uv_close(handle, on_uv_close);
}
