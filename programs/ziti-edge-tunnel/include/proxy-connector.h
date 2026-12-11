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

#ifndef ZITI_TUNNEL_SDK_C_PROXY_CONNECTOR_H
#define ZITI_TUNNEL_SDK_C_PROXY_CONNECTOR_H

#include <tlsuv/connector.h>
#include "config-utils.h"

// runs on the loop thread once the proxy answers a connect for the login set_connector_proxy last gave:
// on_accepted for a 200, on_rejected for a 407
typedef void (*proxy_accepted_cb)(void);
typedef void (*proxy_rejected_cb)(const proxy_endpoint *proxy);

// connects through the proxy last given to set_connector_proxy, or through direct with no proxy after
// set_connector_no_proxy.
// each attempt gets its own tlsuv proxy connector, because tlsuv reads it from a worker thread while the attempt runs,
// so a new proxy or login never changes it under that thread. never freed.
tlsuv_connector_t *new_proxy_connector(const tlsuv_connector_t *direct, proxy_accepted_cb on_accepted,
                                       proxy_rejected_cb on_rejected);

// must run on the loop thread that connects through connector
void set_connector_proxy(tlsuv_connector_t *connector, const proxy_endpoint *endpoint);

// must run on the loop thread that connects through connector
void set_connector_no_proxy(tlsuv_connector_t *connector);

// each connect through connector fails until the next set_connector_proxy or set_connector_no_proxy.
// must run on the loop thread that connects through connector
void block_connector_until_proxy(tlsuv_connector_t *connector);

#endif //ZITI_TUNNEL_SDK_C_PROXY_CONNECTOR_H
