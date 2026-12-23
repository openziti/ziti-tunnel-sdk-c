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

#include "underlay_addr.h"

int underlay_sockaddr_from_tunnel_addr(const char *tunnel_addr, struct sockaddr_storage *out) {
    memset(out, 0, sizeof(*out));
    if (tunnel_addr == NULL) return -1;

    const char *proto_sep = strchr(tunnel_addr, ':');
    const char *port_sep = strrchr(tunnel_addr, ':');
    if (proto_sep == NULL || proto_sep == tunnel_addr || port_sep == proto_sep) return -1;

    char ip[64];
    size_t ip_len = (size_t) (port_sep - (proto_sep + 1));
    if (ip_len == 0 || ip_len >= sizeof(ip)) return -1;
    memcpy(ip, proto_sep + 1, ip_len);
    ip[ip_len] = '\0';

    const char *port_str = port_sep + 1;
    char *end = NULL;
    unsigned long port = strtoul(port_str, &end, 10);
    if (*port_str < '0' || *port_str > '9' || *end != '\0' || port > 65535) return -1;

    int rc = memchr(ip, ':', ip_len) != NULL ?
             uv_ip6_addr(ip, (int) port, (struct sockaddr_in6 *) out) :
             uv_ip4_addr(ip, (int) port, (struct sockaddr_in *) out);
    if (rc != 0) {
        memset(out, 0, sizeof(*out));
        return -1;
    }
    return 0;
}
