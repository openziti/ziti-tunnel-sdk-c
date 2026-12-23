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

#ifndef ZITI_TUNNEL_UNDERLAY_ADDR_H
#define ZITI_TUNNEL_UNDERLAY_ADDR_H

#include <uv.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * parses a tunneler address "proto:ip:port" (e.g. "tcp:10.0.0.5:80", "udp:fd00::1:53") into an
 * AF_INET or AF_INET6 address, for the underlay addresses reported with circuits
 * (ziti_dial_opts.local_addr / remote_addr).
 * @return 0, or -1 with out zeroed (AF_UNSPEC) when tunnel_addr is not an IP address and port
 */
int underlay_sockaddr_from_tunnel_addr(const char *tunnel_addr, struct sockaddr_storage *out);

#ifdef __cplusplus
}
#endif

#endif //ZITI_TUNNEL_UNDERLAY_ADDR_H
