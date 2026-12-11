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

#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <errno.h>
#include <unistd.h>
#endif
#include <ziti/ziti_log.h>
#include "proxy-connector.h"

typedef struct proxy_connector_s {
    tlsuv_connector_t api;
    const tlsuv_connector_t *direct;
    bool has_endpoint;
    proxy_endpoint endpoint;
} proxy_connector;

typedef struct proxy_attempt_s {
    const proxy_connector *connector;
    tlsuv_connector_t *proxy;
    tlsuv_connector_req proxy_req;
    int failure;
    tlsuv_connect_cb cb;
    void *ctx;
} proxy_attempt;

static void on_attempt_done(uv_os_sock_t sock, int status, void *ctx) {
    proxy_attempt *attempt = ctx;
    const proxy_connector *connector = attempt->connector;
    if (attempt->proxy != connector->direct) {
        attempt->proxy->free(attempt->proxy);
    }
    // tlsuv's proxy connector reports the answer its worker read even after a cancel, while a tlsuv caller that
    // canceled may have freed ctx and only skips it for UV_ECANCELED
    if (attempt->failure == UV_ECANCELED && status != UV_ECANCELED) {
        if (status == 0) {
#ifdef _WIN32
            if (closesocket(sock) != 0) {
                ZITI_LOG(ERROR, "closing the socket of a canceled connect failed: error %d", WSAGetLastError());
            }
#else
            if (close(sock) != 0) {
                ZITI_LOG(ERROR, "closing the socket of a canceled connect failed: %s", strerror(errno));
            }
#endif
        }
        attempt->cb((uv_os_sock_t) -1, UV_ECANCELED, attempt->ctx);
    } else {
        attempt->cb(sock, status, attempt->ctx);
    }
    free(attempt);
}

static tlsuv_connector_req proxy_connector_connect(uv_loop_t *loop, const tlsuv_connector_t *self,
                                                   const char *host, const char *port,
                                                   const struct sockaddr *source_addr,
                                                   tlsuv_connect_cb cb, void *ctx) {
    const proxy_connector *connector = (const proxy_connector *) self;
    proxy_attempt *attempt = calloc(1, sizeof(*attempt));
    attempt->connector = connector;
    attempt->cb = cb;
    attempt->ctx = ctx;
    if (!connector->has_endpoint) {
        attempt->proxy = (tlsuv_connector_t *) connector->direct;
        attempt->proxy_req = connector->direct->connect(loop, connector->direct, host, port, source_addr,
                                                        on_attempt_done, attempt);
        return attempt;
    }

    attempt->proxy = tlsuv_new_proxy_connector(tlsuv_PROXY_HTTP, connector->endpoint.host, connector->endpoint.port);
    if (connector->endpoint.has_auth) {
        attempt->proxy->set_auth(attempt->proxy, tlsuv_PROXY_BASIC,
                                 connector->endpoint.user, connector->endpoint.passwd);
    }
    attempt->proxy_req = attempt->proxy->connect(loop, attempt->proxy, host, port, source_addr,
                                                 on_attempt_done, attempt);
    return attempt;
}

static void proxy_connector_cancel(tlsuv_connector_req req) {
    proxy_attempt *attempt = (proxy_attempt *) req;
    attempt->failure = UV_ECANCELED;
    attempt->proxy->cancel(attempt->proxy_req);
}

static int proxy_connector_set_auth(tlsuv_connector_t *self, tlsuv_auth_t auth, const char *username, const char *password) {
    return UV_ENOTSUP;
}

static void proxy_connector_free(void *self) {
}

tlsuv_connector_t *new_proxy_connector(const tlsuv_connector_t *direct) {
    proxy_connector *connector = calloc(1, sizeof(*connector));
    connector->direct = direct;
    connector->api.connect = proxy_connector_connect;
    connector->api.set_auth = proxy_connector_set_auth;
    connector->api.cancel = proxy_connector_cancel;
    connector->api.free = proxy_connector_free;
    return &connector->api;
}

void set_connector_proxy(tlsuv_connector_t *connector, const proxy_endpoint *endpoint) {
    ZITI_LOG(INFO, "connecting through proxy %s:%s", endpoint->host, endpoint->port);
    proxy_connector *proxy_conn = (proxy_connector *) connector;
    proxy_conn->endpoint = *endpoint;
    proxy_conn->has_endpoint = true;
}

void set_connector_no_proxy(tlsuv_connector_t *connector) {
    proxy_connector *proxy_conn = (proxy_connector *) connector;
    memset(&proxy_conn->endpoint, 0, sizeof(proxy_conn->endpoint));
    proxy_conn->has_endpoint = false;
}
