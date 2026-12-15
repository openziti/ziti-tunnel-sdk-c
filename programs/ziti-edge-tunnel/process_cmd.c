// Copyright NetFoundry Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.


#include <ziti/ziti_log.h>
#include <ziti/ziti_tunnel_cbs.h>

#include "config-utils.h"
#include "identity-utils.h"
#include "instance-config.h"

extern char *config_dir;
extern char *config_file;
extern bool uses_config_dir;

#if _WIN32
#include "service-utils.h"
#include "windows/windows-service.h"

#define realpath(rel, abs) _fullpath(abs, rel, MAX_PATH)
#endif

void free_add_id_req(struct add_identity_request_s * req) {
    if (req) {
        free(req->identifier);
        free(req->identifier_file_name);
        free(req->jwt_content);
        free(req->url);
        free(req->key);
        free(req->certificate);
        free(req->provider);
        free(req);
    }
}

static void tunnel_enroll_cb(const ziti_config *cfg, int status, const char *err, void *ctx) {
    struct add_identity_request_s *add_id_req = ctx;

    tunnel_result result = {
        .success = false,
        .error = NULL,
        .data = NULL,
        .code = IPC_ERROR,
    };

    FILE *f = add_id_req->add_id_ctx;

    if (status != ZITI_OK) {
        // f may be NULL for cert/token OIDC failures (handler deferred the fopen);
        // non-NULL for the mode=none path and for cert/token fwrite failures that
        // reach oidc_fail with the file already open.
        if (f != NULL) {
            fflush(f);
            fclose(f);
        }
        ZITI_LOG(ERROR, "enrollment failed: %s(%d)", err, status);

        result.error = (char *) err;
        if (status == ZITI_KEY_GENERATION_FAILED) {
            result.error = "ZITI_KEY_GENERATION_FAILED";
        }

        if (add_id_req != NULL) {
            // Only attempt removal if we actually opened the file; otherwise
            // remove() would return ENOENT for a file that never existed.
            if (f != NULL && add_id_req->identifier != NULL) {
                ZITI_LOG(ERROR, "removing failed identity file: %s", add_id_req->identifier);
                remove(add_id_req->identifier);
            }
            if (add_id_req->cmd_cb != NULL) {
                add_id_req->cmd_cb(&result, add_id_req->cmd_ctx);
            }
        }
        free_add_id_req(add_id_req);
        return;
    }

    size_t len;
    char *cfg_json = ziti_config_to_json(cfg, 0, &len);

    if (fwrite(cfg_json, 1, len, f) != len) {
        ZITI_LOG(ERROR, "failed to write config file");
        free(cfg_json);
        fclose(f);
        result.error = "failed to write config file";
        if (add_id_req->cmd_cb != NULL) {
            add_id_req->cmd_cb(&result,  add_id_req->cmd_ctx);
        }
        free_add_id_req(add_id_req);
        return;
    }

    free(cfg_json);
    fflush(f);
    fclose(f);

    create_or_get_tunnel_identity(add_id_req->identifier, add_id_req->identifier_file_name);

    // send load identity command to the controller
    tunnel_load_identity load_identity_options = {
        .identifier = add_id_req->identifier,
        .path = add_id_req->identifier,
        .apiPageSize = get_api_page_size(),
};
    size_t json_len;
    tunnel_command tnl_cmd = {
        .command = TunnelCommand_LoadIdentity,
        .data = tunnel_load_identity_to_json(&load_identity_options, MODEL_JSON_COMPACT, &json_len),
};
    send_tunnel_command(&tnl_cmd, add_id_req->cmd_ctx);
    free_tunnel_command(&tnl_cmd);
    free_add_id_req(add_id_req);
    save_tunnel_status_to_file();
}

// -- URL + OIDC (enroll-to cert|token) driven from IPC `add` --
//
// Mirrors the CLI's enroll_url_* flow in ziti-edge-tunnel.c, but runs
// inside the daemon so a UI can drive enrollment with a single `add` IPC
// call. The OIDC URL is pushed back to the UI via cmd_cb using the same
// tunnel_ext_auth payload shape that TunnelCommand_ExternalAuth uses; once
// enrollment completes, the final (cert-bearing) config is written to the
// identity dir and LoadIdentity is dispatched over the same IPC pipe.

struct enroll_oidc_state {
    struct add_identity_request_s *add_id_req;
    ziti_context ztx;
    uv_loop_t *loop;
    uv_timer_t cleanup_timer;
};

static ziti_enroll_mode tnl_to_sdk_enroll_mode_local(tnl_enroll_mode m) {
    switch (m) {
        case tnl_enroll_mode_enroll_cert:  return ziti_enroll_cert;
        case tnl_enroll_mode_enroll_token: return ziti_enroll_token;
        default: return ziti_enroll_none;
    }
}

static bool oidc_provider_supports_mode(const ziti_jwt_signer *p, tnl_enroll_mode mode) {
    switch (mode) {
        case tnl_enroll_mode_enroll_cert:  return p->can_cert_enroll;
        case tnl_enroll_mode_enroll_token: return p->can_token_enroll;
        default: return false;
    }
}

static void on_oidc_cleanup_close(uv_handle_t *h) {
    struct enroll_oidc_state *state = h->data;
    free(state);
}

static void on_oidc_cleanup_timer(uv_timer_t *t) {
    uv_timer_stop(t);
    uv_close((uv_handle_t *) t, on_oidc_cleanup_close);
}

static void schedule_oidc_cleanup(struct enroll_oidc_state *state) {
    state->cleanup_timer.data = state;
    uv_timer_init(state->loop, &state->cleanup_timer);
    uv_timer_start(&state->cleanup_timer, on_oidc_cleanup_timer, 100, 0);
}

static void oidc_fail(struct enroll_oidc_state *state, int status, const char *err) {
    if (state->add_id_req != NULL) {
        // tunnel_enroll_cb reports the error via cmd_cb unless the URL reply already
        // used it, fcloses add_id_ctx, removes the partial identity file, and frees add_id_req.
        tunnel_enroll_cb(NULL, status, err, state->add_id_req);
        state->add_id_req = NULL;
    }
    if (state->ztx != NULL) {
        ziti_shutdown(state->ztx);
    }
    schedule_oidc_cleanup(state);
}

static void enroll_oidc_ext_auth_cb(ziti_context ztx, const char *url, void *ctx) {
    struct enroll_oidc_state *state = ziti_app_ctx(ztx);
    if (state == NULL || state->add_id_req == NULL || state->add_id_req->cmd_cb == NULL) {
        return;
    }
    ZITI_LOG(INFO, "OIDC authentication URL for %s: %s", state->add_id_req->identifier, url);
    tunnel_result result = {
        .success = true,
        .code = IPC_SUCCESS,
    };
    tunnel_ext_auth ev = {
        .identifier = state->add_id_req->identifier,
        .ext_auth_url = (char *) url,
    };
    result.data = tunnel_ext_auth_to_json(&ev, MODEL_JSON_COMPACT, NULL);
    state->add_id_req->cmd_cb(&result, state->add_id_req->cmd_ctx);
    // an IPC command gets exactly one reply, so a failure after the URL is only logged
    state->add_id_req->cmd_cb = NULL;
    free(result.data);
}

static void enroll_oidc_event_cb(ziti_context ztx, const ziti_event_t *event) {
    struct enroll_oidc_state *state = ziti_app_ctx(ztx);
    if (state == NULL || state->add_id_req == NULL) return;

    switch (event->type) {
        case ZitiAuthEvent:
            switch (event->auth.action) {
                case ziti_auth_select_external: {
                    const char *selected = NULL;
                    int match_count = 0;
                    tnl_enroll_mode mode = state->add_id_req->enroll_mode;
                    const char *want_provider = state->add_id_req->provider;

                    for (int i = 0; event->auth.providers && event->auth.providers[i]; i++) {
                        if (!oidc_provider_supports_mode(event->auth.providers[i], mode)) continue;
                        match_count++;
                        if (want_provider != NULL) {
                            if (strcmp(event->auth.providers[i]->name, want_provider) == 0) {
                                selected = event->auth.providers[i]->name;
                            }
                        } else if (selected == NULL) {
                            selected = event->auth.providers[i]->name;
                        }
                    }

                    if (selected == NULL) {
                        if (want_provider != NULL) {
                            ZITI_LOG(ERROR, "provider '%s' not found or incompatible with enrollMode",
                                     want_provider);
                        } else {
                            ZITI_LOG(ERROR, "no compatible ext JWT signer available for enrollMode");
                        }
                        oidc_fail(state, ZITI_INVALID_CONFIG, "no compatible ext JWT signer");
                        return;
                    }

                    if (match_count > 1 && want_provider == NULL) {
                        ZITI_LOG(WARN, "multiple compatible providers available, using '%s'", selected);
                    }
                    ZITI_LOG(INFO, "selecting ext JWT signer: %s", selected);
                    ziti_use_ext_jwt_signer(ztx, selected);
                    ziti_ext_auth(ztx, enroll_oidc_ext_auth_cb, NULL);
                    return;
                }
                case ziti_auth_cannot_continue:
                    ZITI_LOG(ERROR, "authentication failed: %s", event->auth.detail);
                    oidc_fail(state, ZITI_AUTHENTICATION_FAILED,
                              event->auth.detail ? event->auth.detail : "authentication failed");
                    return;
                default:
                    break;
            }
            break;

        case ZitiConfigEvent: {
            if (event->cfg.config == NULL) break;
            tnl_enroll_mode mode = state->add_id_req->enroll_mode;
            // cert mode: wait for a config event that carries the cert.
            // token mode: any config event indicates enrollment completed.
            if (mode == tnl_enroll_mode_enroll_cert && event->cfg.config->id.cert == NULL) {
                break;
            }

            ZITI_LOG(INFO, "enrollment complete for %s, writing identity config",
                     state->add_id_req->identifier);

            // Cert/token handler paths defer fopen to here so no 0-byte identity
            // file appears on disk before OIDC succeeds. Open now.
            FILE *f = state->add_id_req->add_id_ctx;
            if (f == NULL) {
                f = fopen(state->add_id_req->identifier, "wb");
                if (f == NULL) {
                    ZITI_LOG(ERROR, "failed to open identity file %s: %s(%d)",
                             state->add_id_req->identifier, strerror(errno), errno);
                    oidc_fail(state, ZITI_INVALID_STATE, "failed to open identity file");
                    return;
                }
                state->add_id_req->add_id_ctx = f;
            }

            size_t len;
            char *cfg_json = ziti_config_to_json(event->cfg.config, 0, &len);
            if (fwrite(cfg_json, 1, len, f) != len) {
                ZITI_LOG(ERROR, "failed to write identity config file");
                free(cfg_json);
                // leave the FILE* on add_id_req so tunnel_enroll_cb can fclose/remove it.
                oidc_fail(state, ZITI_INVALID_STATE, "failed to write config file");
                return;
            }
            fflush(f);
            fclose(f);
            state->add_id_req->add_id_ctx = NULL;
            free(cfg_json);

            create_or_get_tunnel_identity(state->add_id_req->identifier,
                                          state->add_id_req->identifier_file_name);

            tunnel_load_identity load_identity_options = {
                .identifier = state->add_id_req->identifier,
                .path = state->add_id_req->identifier,
                .apiPageSize = get_api_page_size(),
            };
            size_t json_len;
            tunnel_command tnl_cmd = {
                .command = TunnelCommand_LoadIdentity,
                .data = tunnel_load_identity_to_json(&load_identity_options,
                                                     MODEL_JSON_COMPACT, &json_len),
            };
            send_tunnel_command_inline(&tnl_cmd, NULL);
            free_tunnel_command(&tnl_cmd);
            save_tunnel_status_to_file();

            free_add_id_req(state->add_id_req);
            state->add_id_req = NULL;

            ziti_shutdown(ztx);
            schedule_oidc_cleanup(state);
            return;
        }

        default:
            break;
    }
}

static void enroll_oidc_bootstrap_cb(const ziti_config *cfg, int status, const char *err, void *ctx) {
    struct enroll_oidc_state *state = ctx;
    if (status != ZITI_OK || cfg == NULL) {
        ZITI_LOG(ERROR, "failed to fetch controller config: %s(%d)", err ? err : "unknown", status);
        if (state->add_id_req != NULL) {
            tunnel_enroll_cb(NULL, status, err, state->add_id_req);
            state->add_id_req = NULL;
        }
        free(state);
        return;
    }

    int rc = ziti_context_init(&state->ztx, cfg);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "failed to init identity context: %s", ziti_errorstr(rc));
        tunnel_enroll_cb(NULL, rc, ziti_errorstr(rc), state->add_id_req);
        state->add_id_req = NULL;
        free(state);
        return;
    }

    ziti_options opts = {
        .app_ctx = state,
        .event_cb = enroll_oidc_event_cb,
        .events = ZitiContextEvent | ZitiAuthEvent | ZitiConfigEvent,
        .enroll_mode = tnl_to_sdk_enroll_mode_local(state->add_id_req->enroll_mode),
    };
    rc = ziti_context_set_options(state->ztx, &opts);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "failed to set context options: %s", ziti_errorstr(rc));
        oidc_fail(state, rc, ziti_errorstr(rc));
        return;
    }
    rc = ziti_context_run(state->ztx, state->loop);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "failed to run context: %s", ziti_errorstr(rc));
        oidc_fail(state, rc, ziti_errorstr(rc));
        return;
    }
}

static void enroll_ziti_async(uv_loop_t *loop, void *arg) {
    struct add_identity_request_s *add_id_req = arg;

    // URL + enroll-to cert|token: run the full OIDC flow inside the daemon.
    // The resulting (enrolled) config is what gets written to the identity dir,
    // so a UI can drive the whole add-and-enroll cycle with one IPC call.
    // NB: tnl_enroll_mode is a DECLARE_ENUM whose first value is _Unknown = 0,
    // so an unset enrollMode arrives as Unknown (not enroll_none). Test the two
    // modes that actually drive OIDC explicitly — Unknown and enroll_none both
    // fall through to the non-OIDC paths below.
    if (add_id_req->url != NULL
        && (add_id_req->enroll_mode == tnl_enroll_mode_enroll_cert
            || add_id_req->enroll_mode == tnl_enroll_mode_enroll_token)) {
        struct enroll_oidc_state *state = calloc(1, sizeof(*state));
        state->add_id_req = add_id_req;
        state->loop = loop;
        int rc = ziti_enroll_url(add_id_req->url, loop, enroll_oidc_bootstrap_cb, state);
        if (rc == ZITI_OK) {
            ZITI_LOG(INFO, "enrollment started (enroll-to). identity file will be written to: %s",
                     add_id_req->identifier);
            return;
        }
        ZITI_LOG(ERROR, "cannot start enrollment: %d", rc);
        free(state);
        tunnel_enroll_cb(NULL, ZITI_INVALID_STATE, "enrollment failed", add_id_req);
        return;
    }

    int enroll_result;
    if (add_id_req->url != NULL && add_id_req->jwt_content == NULL) {
        // URL-only (enroll-to none): controller must be OS-trusted. Fetches CA
        // bundle and returns base config (no cert/key). The identity is
        // auto-loaded after save; ext auth events then drive the OIDC flow via
        // a subsequent ExternalAuth IPC call.
        enroll_result = ziti_enroll_url(add_id_req->url, loop, tunnel_enroll_cb, add_id_req);
    } else {
        ziti_enroll_opts enroll_opts = {0};
        enroll_opts.name = add_id_req->identifier;
        enroll_opts.token = add_id_req->jwt_content;
        enroll_opts.use_keychain = add_id_req->use_keychain;
        enroll_opts.key = add_id_req->key;
        enroll_opts.cert = add_id_req->certificate;
        enroll_opts.url = add_id_req->url;
        // SDK routes by JWT method: network JWT + URL -> bootstrap for
        // private CA controllers, standard JWT -> OTT/OTTCA/CA enrollment
        enroll_result = ziti_enroll(&enroll_opts, loop, tunnel_enroll_cb, add_id_req);
    }

    if (enroll_result == ZITI_OK) {
        ZITI_LOG(INFO, "enrollment started. identity file will be written to: %s", add_id_req->identifier);
    } else {
        ZITI_LOG(ERROR, "cannot enroll: %d", enroll_result);
        tunnel_enroll_cb(NULL, ZITI_INVALID_STATE, "enrollment failed", add_id_req);
    }
}

// Function to check if the resultant file path is within the config_dir
bool is_within_config_dir(const char *file_path) {
    char resolved_file_path[PATH_MAX];

    // Resolve the file path
    realpath(file_path, resolved_file_path);

    // Compare if the resolved file path is within the config_dir
    int cmp = strncmp(resolved_file_path, config_dir, strlen(config_dir));
    if (cmp == 0) {
        return true; // File is within the config_dir
    }

    return false;  // File is not within the config_dir
}

static void process_update_tun_ipv4_cmd(const char *cmd_json, tunnel_result *result) {
    tunnel_tun_ip_v4 tunnel_tun_ip_v4_cmd = {0};
    if (cmd_json == NULL || parse_tunnel_tun_ip_v4(&tunnel_tun_ip_v4_cmd, cmd_json, strlen(cmd_json)) < 0) {
        result->error = "invalid command";
        result->success = false;
        free_tunnel_tun_ip_v4(&tunnel_tun_ip_v4_cmd);
        return;
    }
    if (tunnel_tun_ip_v4_cmd.prefixLength < MINTUNPREFIXLENGTH || tunnel_tun_ip_v4_cmd.prefixLength > MAXTUNPREFIXLENGTH) {
        result->error = "prefix length should be between 10 and 18";
        result->success = false;
        return;
    }
    if (tunnel_tun_ip_v4_cmd.tunIP == NULL) {
        result->error = "Tun IP is required";
        result->success = false;
        free_tunnel_tun_ip_v4(&tunnel_tun_ip_v4_cmd);
        return;
    }
    char* tun_ip_str = strdup(tunnel_tun_ip_v4_cmd.tunIP);
    // make a copy, so we can free it later - validating ip address input
    char* tun_ip_cpy = tun_ip_str;
    char* ip_ptr = strtok(tun_ip_str, "."); //cut the string using dot delimiter
    if (ip_ptr == NULL) {
        result->error = "Invalid IP address";
        result->success = false;
        free(tun_ip_cpy);
        free_tunnel_tun_ip_v4(&tunnel_tun_ip_v4_cmd);
        return;
    }
    int dots = 0;
    bool validationStatus = true;
    while (ip_ptr) {
        bool isInt = true;
        char* ip_str = ip_ptr;
        while (*ip_str) {
            if(!isdigit(*ip_str)){ //if the character is not a number, break
                isInt = false;
                validationStatus = false;
                break;
            }
            ip_str++; //point to next character
        }
        if (!isInt) {
            break;
        }
        int num = atoi(ip_ptr); //convert substring to number
        if (num >= 0 && num <= 255) {
            ip_ptr = strtok(NULL, "."); //cut the next part of the string
            if (ip_ptr != NULL)
                dots++; //increase the dot count
        } else {
            validationStatus = false;
            break;
        }
    }
    free(tun_ip_cpy);
    if (dots != 3 || !validationStatus) {
        result->error = "Invalid IP address";
        result->success = false;
        free_tunnel_tun_ip_v4(&tunnel_tun_ip_v4_cmd);
        return;
    }
    set_tun_ipv4_into_instance(tunnel_tun_ip_v4_cmd.tunIP,
                               (int)tunnel_tun_ip_v4_cmd.prefixLength,
                               tunnel_tun_ip_v4_cmd.addDns);
    free_tunnel_tun_ip_v4(&tunnel_tun_ip_v4_cmd);
    result->success = true;
    result->code = IPC_SUCCESS;
}

static void process_update_l2_options_cmd(const char *cmd_json, tunnel_result *result) {
    tunnel_l2_options l2_opts = {0};
    if (cmd_json == NULL || parse_tunnel_l2_options(&l2_opts, cmd_json, strlen(cmd_json)) < 0) {
        result->error = "invalid command";
        result->success = false;
        free_tunnel_l2_options(&l2_opts);
        return;
    }
    set_l2_enabled(l2_opts.enabled);
#ifdef ENABLE_PCAP
    set_pcap_ifname(l2_opts.pcap_ifname);
#endif
    result->success = true;
    result->code = IPC_SUCCESS;
    free_tunnel_l2_options(&l2_opts);
}

// the refusal returned may point into err
static const char *parse_user_proxy(const tunnel_set_user_proxy *req, proxy_endpoint *endpoint, char *err,
                                    size_t err_len) {
    bool has_login = req->username != NULL;
    const char *refused = NULL;
    if (req->url == NULL) {
        refused = "SetUserProxy takes Username and Password only with Url";
    } else if (req->password != NULL && !has_login) {
        refused = "SetUserProxy takes Password only with Username";
    }
    if (refused != NULL) {
        return refused;
    }

    if (parse_proxy_url(req->url, endpoint, err, err_len) != 0) {
        return err;
    }
    if (endpoint->has_auth) {
        return "SetUserProxy takes the login in Username and Password, not in Url";
    }
    if (has_login) {
        endpoint->has_auth = true;
        size_t user_len = snprintf(endpoint->user, sizeof(endpoint->user), "%s", req->username);
        // a proxy that takes a username alone gets Basic "username:", the empty password
        const char *password = "";
        if (req->password != NULL) {
            password = req->password;
        }
        size_t passwd_len = snprintf(endpoint->passwd, sizeof(endpoint->passwd), "%s", password);
        if (user_len >= sizeof(endpoint->user) || passwd_len >= sizeof(endpoint->passwd)) {
            snprintf(err, err_len, "SetUserProxy Username and Password must each be shorter than %zu characters",
                     sizeof(endpoint->user));
            return err;
        }
    }
    return NULL;
}

// in manual mode the user can change the proxy login, but not the proxy
static const char *refuse_proxy_other_than_saved(const proxy_endpoint *endpoint, char *err, size_t err_len) {
    proxy_endpoint saved;
    if (parse_proxy_url(get_saved_proxy_url(), &saved, err, err_len) != 0) {
        return err;
    }
    if (strcasecmp(endpoint->host, saved.host) != 0 || strcmp(endpoint->port, saved.port) != 0) {
        snprintf(err, err_len, "SetUserProxy Url %s:%s is not the saved proxy %s:%s: in manual mode the tunneler "
                               "connects only through the saved proxy", endpoint->host, endpoint->port, saved.host, saved.port);
        return err;
    }
    return NULL;
}

bool process_tunnel_commands(const tunnel_command *tnl_cmd, command_cb cb, void *ctx) {
    char dynamic_err[1024];
    tunnel_result result = {
            .success = false,
            .error = NULL,
            .data = NULL,
            .code = IPC_ERROR,
    };
    bool cmd_accepted = false;
    bool cmd_forces_save_file = true;

    const char *proxy_override_source = get_proxy_override_source();
    if (proxy_override_source != NULL &&
        (tnl_cmd->command == TunnelCommand_SetProxy || tnl_cmd->command == TunnelCommand_SetUserProxy)) {
        snprintf(dynamic_err, sizeof(dynamic_err), "the proxy is set with %s when ZET starts: %s cannot change it",
                 proxy_override_source, TunnelCommands.name(tnl_cmd->command));
        ZITI_LOG(WARN, "rejected %s: the proxy is set with %s", TunnelCommands.name(tnl_cmd->command), proxy_override_source);
        result.error = dynamic_err;
        cb(&result, ctx);
        return true;
    }

    if ((tnl_cmd->command == TunnelCommand_IdentityOnOff || tnl_cmd->command == TunnelCommand_AddIdentity) &&
        waits_for_user_proxy()) {
        ZITI_LOG(WARN, "rejected %s: waiting for SetUserProxy", TunnelCommands.name(tnl_cmd->command));
        result.error = "waiting for the signed-in user's proxy: send it with SetUserProxy first";
        cb(&result, ctx);
        return true;
    }

    switch (tnl_cmd->command) {
        case TunnelCommand_SetLogLevel: {
            cmd_accepted = true;

            tunnel_set_log_level tunnel_set_log_level_cmd = {0};
            if (tnl_cmd->data == NULL ||
                parse_tunnel_set_log_level(&tunnel_set_log_level_cmd, tnl_cmd->data, strlen(tnl_cmd->data)) < 0 ||
                tunnel_set_log_level_cmd.loglevel == NULL) {
                result.error = "invalid command";
                result.success = false;
                break;
            }

            const char *requested = tunnel_set_log_level_cmd.loglevel;
            const char *current = ziti_log_level_label();
            if (current != NULL && strcasecmp(current, requested) == 0) {
                ZITI_LOG(INFO, "Log level is already set to %s", requested);
                result.success = true;
                result.code = IPC_SUCCESS;
                break;
            }

            // the SDK ignores an unknown label, so the label reading back unchanged is the rejection
            ziti_log_set_level_by_label(requested);
            const char *level = ziti_log_level_label();
            if (level == NULL || strcasecmp(level, requested) != 0) {
                ZITI_LOG(WARN, "unknown log level %s", requested);
                snprintf(dynamic_err, sizeof(dynamic_err),
                         "unknown log level '%s', expected one of NONE, ERROR, WARN, INFO, DEBUG, VERBOSE, TRACE", requested);
                result.error = dynamic_err;
                result.success = false;
                break;
            }
            ziti_tunnel_set_log_level(get_log_level(level));
            set_log_level(level);
            ZITI_LOG(INFO, "Log level is set to %s", level);
            result.success = true;
            result.code = IPC_SUCCESS;
            break;
        }
        case TunnelCommand_SetInterceptOnly: {
            cmd_accepted = true;
            cmd_forces_save_file = false; // saved here, before the reply, so the reply can say the save failed
            tunnel_set_intercept_only req = {0};
            const char *refused;
            if (tnl_cmd->data == NULL ||
                parse_tunnel_set_intercept_only(&req, tnl_cmd->data, strlen(tnl_cmd->data)) < 0 ||
                req.intercept_only == NULL) {
                result.error = "invalid command";
            } else if ((refused = switch_intercept_only(*req.intercept_only)) != NULL) {
                ZITI_LOG(WARN, "not switching intercept-only %s: %s", *req.intercept_only ? "on" : "off", refused);
                result.error = (char *) refused;
            } else if (uses_config_dir && !save_tunnel_status_to_file()) {
                result.error = "intercept-only is set, but config.json could not be saved";
            } else {
                result.success = true;
                result.code = IPC_SUCCESS;
            }
            free_tunnel_set_intercept_only(&req);
            break;
        }
        case TunnelCommand_SetProxy: {
            cmd_accepted = true;
            cmd_forces_save_file = false; // saved here, before the reply, so the reply can say the save failed
            tunnel_set_proxy req = {0};
            proxy_endpoint endpoint = {0};
            if (tnl_cmd->data == NULL ||
                parse_tunnel_set_proxy(&req, tnl_cmd->data, strlen(tnl_cmd->data)) < 0 ||
                req.mode == proxy_mode_Unknown) {
                result.error = "invalid command";
            } else if (req.mode != proxy_mode_manual && req.url != NULL) {
                snprintf(dynamic_err, sizeof(dynamic_err), "SetProxy in %s mode takes no Url", proxy_modes.name(req.mode));
                result.error = dynamic_err;
            } else if (req.mode == proxy_mode_manual && (req.url == NULL || req.url[0] == '\0')) {
                result.error = "SetProxy in manual mode needs a Url";
            } else if (req.url != NULL &&
                       parse_proxy_url(req.url, &endpoint, dynamic_err, sizeof(dynamic_err)) != 0) {
                result.error = dynamic_err;
            } else {
                // none mode removes the saved proxy
                proxy_mode saved_mode = req.mode;
                if (req.mode == proxy_mode_none) {
                    saved_mode = proxy_mode_Unknown;
                }
                const char *old_url = get_saved_proxy_url();
                bool saved_proxy_changed = saved_mode != get_saved_proxy_mode() ||
                                           (req.url == NULL) != (old_url == NULL) ||
                                           (req.url != NULL && strcmp(req.url, old_url) != 0);
                set_saved_proxy(saved_mode, req.url);
                // the user who sent the replaced proxy no longer owns the proxy in use, so their sign-out must not drop it
                if (saved_proxy_changed || waits_for_user_proxy()) {
                    forget_user_proxy_sender();
                    if (saved_mode == proxy_mode_Unknown) {
                        connect_without_proxy();
                    } else if (saved_mode == proxy_mode_manual) {
                        connect_through_proxy(&endpoint);
                    } else {
                        wait_for_system_proxy();
                    }
                }
                send_tunnel_status("status");
                if (uses_config_dir && !save_tunnel_status_to_file()) {
                    result.error = "proxy is set, but config.json could not be saved";
                } else {
                    const char *when = "was already set";
                    if (saved_proxy_changed) {
                        when = "applies now";
                    }
                    if (saved_mode == proxy_mode_manual) {
                        ZITI_LOG(INFO, "SetProxy manual mode %s:%s %s", endpoint.host, endpoint.port, when);
                    } else {
                        ZITI_LOG(INFO, "SetProxy %s mode %s", proxy_modes.name(req.mode), when);
                    }
                    result.success = true;
                    result.code = IPC_SUCCESS;
                }
            }
            if (result.error != NULL) {
                ZITI_LOG(WARN, "SetProxy failed: %s", result.error);
            }
            free_tunnel_set_proxy(&req);
            break;
        }

        case TunnelCommand_SetUserProxy: {
            cmd_accepted = true;
            cmd_forces_save_file = false;
            tunnel_set_user_proxy req = {0};
            proxy_endpoint endpoint = {0};
            const char *refused;
            if (get_saved_proxy_mode() == proxy_mode_Unknown) {
                result.error = "SetUserProxy is not needed: the saved proxy setup takes no proxy or login from the user";
            } else if (tnl_cmd->data == NULL ||
                       parse_tunnel_set_user_proxy(&req, tnl_cmd->data, strlen(tnl_cmd->data)) < 0) {
                result.error = "invalid command";
            } else if (req.url == NULL && req.username == NULL && req.password == NULL) {
                if (get_saved_proxy_mode() == proxy_mode_manual) {
                    result.error = "SetUserProxy with no Url is for system mode: in manual mode the tunneler connects only through the saved proxy";
                } else {
                    connect_without_proxy();
                    result.success = true;
                    result.code = IPC_SUCCESS;
                }
            } else if ((refused = parse_user_proxy(&req, &endpoint, dynamic_err, sizeof(dynamic_err))) != NULL) {
                result.error = (char *) refused;
            } else if (get_saved_proxy_mode() == proxy_mode_manual &&
                       (refused = refuse_proxy_other_than_saved(&endpoint, dynamic_err, sizeof(dynamic_err))) != NULL) {
                result.error = (char *) refused;
            } else {
                set_user_proxy_url(req.url);
                connect_through_proxy(&endpoint);
                result.success = true;
                result.code = IPC_SUCCESS;
            }
            if (result.success) {
                send_tunnel_status("status");
            } else {
                ZITI_LOG(WARN, "SetUserProxy failed: %s", result.error);
            }
            free_tunnel_set_user_proxy(&req);
            break;
        }

        case TunnelCommand_UpdateTunIpv4: {
            cmd_accepted = true;
            process_update_tun_ipv4_cmd(tnl_cmd->data, &result);
            break;
        }

        case TunnelCommand_UpdateL2Options: {
            cmd_accepted = true;
            process_update_l2_options_cmd(tnl_cmd->data, &result);
            break;
        }

        case TunnelCommand_UpdateInterfaceConfig: {
            // for now this combines UpdateTunIpv4 and UpdateL2Options commands.
            cmd_accepted = true;
            tunnel_interface_config tunnel_interface_config = {0};
            if (tnl_cmd->data == NULL || parse_tunnel_interface_config(&tunnel_interface_config, tnl_cmd->data, strlen(tnl_cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_interface_config(&tunnel_interface_config);
                break;
            }

            char json[1024];
            memset(json, 0, sizeof(json));
            if (tunnel_tun_ip_v4_to_json_r(&tunnel_interface_config.l3, MODEL_JSON_COMPACT, json, sizeof(json)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_interface_config(&tunnel_interface_config);
                break;
            }

            process_update_tun_ipv4_cmd(json, &result);
            if (result.success == false) {
                free_tunnel_interface_config(&tunnel_interface_config);
                break;
            }

            memset(json, 0, sizeof(json));
            if (tunnel_l2_options_to_json_r(&tunnel_interface_config.l2, MODEL_JSON_COMPACT, json, sizeof(json)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_interface_config(&tunnel_interface_config);
                break;
            }

            process_update_l2_options_cmd(json, &result);
            free_tunnel_interface_config(&tunnel_interface_config);
            break;
        }

        case TunnelCommand_Status: {
            cmd_accepted = true;
            cmd_forces_save_file = false;
            tunnel_status* status = get_tunnel_status();
            result.success = true;
            result.code = IPC_SUCCESS;
            size_t json_len;
            result.data = tunnel_status_to_json(status, MODEL_JSON_COMPACT, &json_len);
            break;
        }

        case TunnelCommand_AddIdentity : {
            cmd_accepted = true;
            if (tnl_cmd->data == NULL) {
                result.error = "invalid command";
                result.success = false;
                break;
            }

            if (!uses_config_dir) {
                result.error = "config directory not set, add command requires an identity-dir";
                result.success = false;
                break;
            }

            tunnel_add_identity tunnel_add_identity_cmd = {0};
            int parse_result = parse_tunnel_add_identity(&tunnel_add_identity_cmd, tnl_cmd->data, strlen(tnl_cmd->data));

            if (parse_result < 0) {
                result.error = "invalid command - could not parse";
                result.success = false;
                free_tunnel_add_identity(&tunnel_add_identity_cmd);
                break;
            }
            bool is_jwt = tunnel_add_identity_cmd.identityFilename != NULL || tunnel_add_identity_cmd.jwtContent != NULL;
            bool is_url = tunnel_add_identity_cmd.controllerURL != NULL;
            bool is_3rd_party_ca = tunnel_add_identity_cmd.cert != NULL || tunnel_add_identity_cmd.key != NULL;
            bool enrollment_methods_supplied = is_jwt || is_url;

            if (!enrollment_methods_supplied) {
                result.error = "no enrollment options detected. either JWT or URL must be specified.";
                result.success = false;
                free_tunnel_add_identity(&tunnel_add_identity_cmd);
                break;
            }

            if ((tunnel_add_identity_cmd.enrollMode == tnl_enroll_mode_enroll_cert
                 || tunnel_add_identity_cmd.enrollMode == tnl_enroll_mode_enroll_token)
                && !is_url) {
                result.error = "enrollMode requires controllerURL";
                result.success = false;
                free_tunnel_add_identity(&tunnel_add_identity_cmd);
                break;
            }

            char new_identifier_with_ext[FILENAME_MAX] = {0};
            char new_identifier_path[FILENAME_MAX] = {0};
            if(is_jwt) {
                if (tunnel_add_identity_cmd.identityFilename == NULL) {
                    result.error = "identity filename not provided";
                    result.success = false;
                    break;
                }

                if ((strlen(config_dir) + strlen(tunnel_add_identity_cmd.identityFilename) + 6 /* 6 == ".json\0" */) >= FILENAME_MAX) {
                    ZITI_LOG(ERROR, "failed to identity file: %s%c%s.json, The file name is longer than the max allowed: %d", config_file, PATH_SEP, tunnel_add_identity_cmd.identityFilename, FILENAME_MAX);
                    result.error = "invalid file name";
                    result.success = false;
                    free_tunnel_add_identity(&tunnel_add_identity_cmd);
                    break;
                }
            } else if (is_3rd_party_ca) {
                if (tunnel_add_identity_cmd.cert == NULL) {
                    result.error = "certificate content not provided";
                    result.success = false;
                    free_tunnel_add_identity(&tunnel_add_identity_cmd);
                    break;
                }
                if (tunnel_add_identity_cmd.key == NULL) {
                    result.error = "key content not provided";
                    result.success = false;
                    free_tunnel_add_identity(&tunnel_add_identity_cmd);
                    break;
                }
            } else if (is_url) {
                if (tunnel_add_identity_cmd.identityFilename == NULL) {
                    result.error = "identity filename is required for URL enrollment";
                    result.success = false;
                    free_tunnel_add_identity(&tunnel_add_identity_cmd);
                    break;
                }
                if ((strlen(config_dir) + strlen(tunnel_add_identity_cmd.identityFilename) + 6) >= FILENAME_MAX) {
                    result.error = "invalid file name";
                    result.success = false;
                    free_tunnel_add_identity(&tunnel_add_identity_cmd);
                    break;
                }
            } else {
                result.error = "programming error. this case should not be hit. please file an issue";
                result.success = false;
                free_tunnel_add_identity(&tunnel_add_identity_cmd);
                break;
            }

            snprintf(new_identifier_with_ext, PATH_MAX, "%s.json", tunnel_add_identity_cmd.identityFilename);
            snprintf(new_identifier_path, PATH_MAX, "%s%c%s", config_dir, PATH_SEP, new_identifier_with_ext);

            //verify the resolved file is within the config_dir
            if (!is_within_config_dir(new_identifier_path)) {
                result.error = "identity file invalid. not within the configuration directory";
                result.success = false;
                free_tunnel_add_identity(&tunnel_add_identity_cmd);
                break;
            }

            normalize_identifier(new_identifier_path);

            struct stat file_exists;
            if (stat(new_identifier_path, &file_exists) == 0) {
                snprintf(dynamic_err, sizeof(dynamic_err), "identity exists with the same name: %s", tunnel_add_identity_cmd.identityFilename);
                result.error = dynamic_err;
                result.success = false;
                free_tunnel_add_identity(&tunnel_add_identity_cmd);
                break;
            }

            // For cert/token modes the file must NOT be created on disk until OIDC
            // succeeds — a 0-byte file at handler time would make the identity
            // briefly visible to UIs before it's actually enrolled. Defer the fopen
            // to enroll_oidc_event_cb's success branch. For mode=none (and JWT
            // paths) keep the eager open: tunnel_enroll_cb writes straight into it.
            FILE *outfile = NULL;
            bool defer_open = (tunnel_add_identity_cmd.enrollMode == tnl_enroll_mode_enroll_cert
                               || tunnel_add_identity_cmd.enrollMode == tnl_enroll_mode_enroll_token);
            if (!defer_open) {
                if ((outfile = fopen(new_identifier_path, "wb")) == NULL) {
                    ZITI_LOG(ERROR, "failed to open file %s: %s(%d)", new_identifier_path, strerror(errno), errno);
                    result.error = "invalid file name";
                    result.success = false;
                    free_tunnel_add_identity(&tunnel_add_identity_cmd);
                    break;
                }
            }

#define s_dup(s) ((s) ? strdup(s) : NULL)
            struct add_identity_request_s *add_id_req = calloc(1, sizeof(struct add_identity_request_s));
            add_id_req->cmd_ctx = ctx;
            add_id_req->cmd_cb = cb;
            add_id_req->add_id_ctx = outfile;
            add_id_req->identifier = strdup(new_identifier_path);
            add_id_req->identifier_file_name = strdup(new_identifier_with_ext);
            add_id_req->jwt_content = s_dup(tunnel_add_identity_cmd.jwtContent);
            add_id_req->use_keychain = tunnel_add_identity_cmd.useKeychain;
            add_id_req->key = s_dup(tunnel_add_identity_cmd.key);
            add_id_req->certificate = s_dup(tunnel_add_identity_cmd.cert);
            add_id_req->url = s_dup(tunnel_add_identity_cmd.controllerURL);
            add_id_req->provider = s_dup(tunnel_add_identity_cmd.provider);
            add_id_req->enroll_mode = tunnel_add_identity_cmd.enrollMode;

            enroll_ziti_async(global_loop_ref, add_id_req);
            free_tunnel_add_identity(&tunnel_add_identity_cmd);
            return true; // do not break here. add_id_req->cmd_cb will respond with success/fail when executed
        }
#if _WIN32
        case TunnelCommand_ServiceControl: {
            cmd_accepted = true;
            tunnel_service_control tunnel_service_control_opts = {0};
            if (tnl_cmd->data == NULL ||
                parse_tunnel_service_control(&tunnel_service_control_opts, tnl_cmd->data, strlen(tnl_cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_service_control(&tunnel_service_control_opts);
                break;
            }
            result.success = true;
            result.code = IPC_SUCCESS;
            if (tunnel_service_control_opts.operation != NULL && strcmp(tunnel_service_control_opts.operation, "stop") == 0) {
                // stops the windows service in scm
                if (!stop_windows_service()) {
                    ZITI_LOG(INFO, "Could not send stop signal to scm, Tunnel must not be started as service");
                    stop_tunnel_and_cleanup();
                    uv_stop(global_loop_ref);
                }
            }
            free_tunnel_service_control(&tunnel_service_control_opts);
            break;
        }
        case TunnelCommand_StatusChange: {
            cmd_accepted = true;
            tunnel_status_change tunnel_status_change_opts = {0};
            if (tnl_cmd->data == NULL ||
                parse_tunnel_status_change(&tunnel_status_change_opts, tnl_cmd->data, strlen(tnl_cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_status_change(&tunnel_status_change_opts);
                break;
            }
            result.success = true;
            result.code = IPC_SUCCESS;

            endpoint_status_change(tunnel_status_change_opts.woken, tunnel_status_change_opts.unlocked);

            free_tunnel_status_change(&tunnel_status_change_opts);
        }
#else
        case TunnelCommand_ServiceControl:
        case TunnelCommand_StatusChange:
#endif
        case TunnelCommand_Unknown:
        case TunnelCommand_ZitiDump:
        case TunnelCommand_IpDump:
        case TunnelCommand_LoadIdentity:
        case TunnelCommand_ListIdentities:
        case TunnelCommand_IdentityOnOff:
        case TunnelCommand_EnableMFA:
        case TunnelCommand_SubmitMFA:
        case TunnelCommand_VerifyMFA:
        case TunnelCommand_RemoveMFA:
        case TunnelCommand_GenerateMFACodes:
        case TunnelCommand_GetMFACodes:
        case TunnelCommand_GetMetrics:
        case TunnelCommand_RefreshIdentity:
        case TunnelCommand_RemoveIdentity:
        case TunnelCommand_Enroll:
        case TunnelCommand_ExternalAuth:
        case TunnelCommand_SetUpstreamDNS:
            ZITI_LOG(DEBUG, "command not implemented: %d", tnl_cmd->command);
            break;
    }
    if (cmd_accepted) {
        cb(&result, ctx);
        if (result.success) {
            // should be the last line in this function as it calls the mutex/lock
            if(cmd_forces_save_file) {
                save_tunnel_status_to_file();
            }
        }
        if (result.data) {
            free(result.data);
        }
        return true;
    } else {
        return false;
    }
}
