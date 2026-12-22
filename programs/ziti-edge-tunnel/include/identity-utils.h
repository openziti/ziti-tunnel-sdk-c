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

#ifndef ZITI_TUNNEL_SDK_C_INSTANCE_H
#define ZITI_TUNNEL_SDK_C_INSTANCE_H

#include <ziti/ziti_model.h>
#include "model/dtos.h"

#ifndef MINTUNPREFIXLENGTH
#define MINTUNPREFIXLENGTH 10
#endif

#ifndef MAXTUNPREFIXLENGTH
#define MAXTUNPREFIXLENGTH 24
#endif

#ifdef __cplusplus
extern "C" {
#endif

extern tunnel_identity *find_tunnel_identity(const char* identifier);

extern tunnel_identity *create_or_get_tunnel_identity(const char* identifier, const char* fingerprint) ;

extern void set_mfa_status(const char* identifier, bool mfa_enabled, bool mfa_needed);

// update MfaEnabled from the controller's view of the identity once its identity data is loaded; returns true
// if it changed. The stored state stands until then.
extern bool sync_mfa_enrolled(tunnel_identity *tnl_id);

// recompute the MFA timeout fields of the identity and its services from the time of the last code
extern void set_mfa_timeout(tunnel_identity *tnl_id);

// apply the state of the MFA code from a PC_MFA posture status event; returns true if anything visible changed
extern bool set_mfa_code_status(tunnel_identity *tnl_id, int64_t last_code_at, bool expiring);

// set MfaNeeded once the last code has run out: the SDK sends no event when a code that was already expiring runs
// out. only ever sets it, at most once per code. returns true if it changed
extern bool refresh_mfa_needed(tunnel_identity *tnl_id);

extern tunnel_service *get_tunnel_service(tunnel_identity* identifier, ziti_service* zs);

extern tunnel_service *find_tunnel_service(tunnel_identity* id, const char* svc_id);

extern void add_or_remove_services_from_tunnel(tunnel_identity *id, tunnel_service_array added_services, tunnel_service_array removed_services);

extern bool load_tunnel_status(const char* config_data);

extern tunnel_status *get_tunnel_status();

extern tunnel_identity_array get_tunnel_identities();

void delete_identity_from_instance(const char* identifier);

void set_ip_info(uint32_t dns_ip, uint32_t tun_ip, int bits);

void set_log_level(const char* log_level);

void set_service_version();

const char* get_log_level_label();

int get_log_level(const char* log_level);

void set_ziti_status(bool enabled, const char* identifier);

void set_tun_ipv4_into_instance(const char* tun_ip, int prefixLength, bool addDns);

char* get_ip_range_from_config();

const char* get_dns_ip();

bool get_add_dns_flag();

char *get_tunnel_config(size_t *json_len);

int get_api_page_size();

void set_config_dir(const char *path);

tunnel_identity_array get_tunnel_identities_for_metrics();

void normalize_identifier(char *str);

void set_tun_name(const char *name);
char* get_zet_instance_id(const char* discriminator);
bool is_valid_discriminator(const char *discriminator);

void set_l2_enabled(bool enabled);
bool get_l2_enabled();
// the intercept-only mode in effect, as Status reports it
void set_intercept_only(bool intercept_only);
bool get_intercept_only();
// the intercept-only choice saved in config.json
void set_saved_intercept_only(bool intercept_only);
bool get_saved_intercept_only();
// the proxy url SetProxy gave, saved in config.json. NULL removes it
void set_saved_proxy_url(const char *url);
const char *get_saved_proxy_url();
// set while the proxy login in use came in SetProxy's Username and Password, which are kept only until the sender
// signs out
void set_proxy_login_in_memory(bool in_memory);
bool has_proxy_login_in_memory();
// where this run is with the saved proxy. none when it does not take one
typedef enum {
    proxy_state_none,
    proxy_state_auth_required,
    proxy_state_login_rejected,
    proxy_state_connecting,
    proxy_state_connected,
} proxy_state;
void set_proxy_state(proxy_state state);
proxy_state get_proxy_state();
proxy_info *get_proxy_status();
// returns NULL when tlsuv cannot parse url, else a string the caller frees
char *url_with_scheme_and_masked_password(const char *url);
// true while nothing may connect through the proxy: after the proxy asked for a login or rejected it, and after the
// sender of the proxy login signed out, until the next SetProxy
bool is_waiting_for_proxy_login();
// the startup option or variable whose proxy wins over SetProxy, and that proxy's url, which status shows in place of
// the saved url. NULL when none does
void set_proxy_override(const char *source, const char *url);
const char *get_proxy_override_source();
void mark_active_identities_not_loaded();
#ifdef ENABLE_PCAP
void set_pcap_ifname(const char* pcap_ifname);
const char *get_pcap_ifname();
#endif
//void set_identity_directory(const char *path);

#ifdef __cplusplus
}
#endif

#endif //ZITI_TUNNEL_SDK_C_INSTANCE_H
