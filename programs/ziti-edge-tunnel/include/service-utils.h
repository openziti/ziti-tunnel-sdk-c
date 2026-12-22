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


#ifndef ZITI_TUNNEL_SDK_C_SERVICE_UTILS_H
#define ZITI_TUNNEL_SDK_C_SERVICE_UTILS_H

#include <stdbool.h>
#include <stdint.h>

void endpoint_status_change(bool woken, bool unlocked);

// must run on the loop thread
void remember_proxy_login_sender(uint32_t session_id);

// safe from any thread
void drop_proxy_login_of_session(uint32_t session_id);

#endif //ZITI_TUNNEL_SDK_C_SERVICE_UTILS_H
