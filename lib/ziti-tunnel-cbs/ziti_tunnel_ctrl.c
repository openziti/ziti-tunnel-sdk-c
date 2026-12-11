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


#include <ziti/ziti_dns.h>
#include <ziti/ziti_tunnel_cbs.h>
#include <ziti/ziti_log.h>
#include <ziti/ziti_buffer.h>

#include "ziti_hosting.h"
#include "ziti_instance.h"

#include <tlsuv/http.h>

#include <string.h>
#include <stdarg.h>
#include <time.h>

#ifndef MAXBUFFERLEN
#define MAXBUFFERLEN 8192
#endif

#ifndef HOST_NAME_MAX
#define HOST_NAME_MAX 254
#endif

// renew identity certificate if expired/expiring in the next 30 days
#define CERT_EXT_WINDOW 30

#define FREE(x) do { if(x) free((void*)(x)); (x) = NULL; } while(0)

// temporary list to pass info between parse and run
// static LIST_HEAD(instance_list, ziti_instance_s) instance_init_list;

// map<path -> ziti_instance>
static model_map instances;

static void on_ziti_event(ziti_context ztx, const ziti_event_t *event);
static void on_service(ziti_context ziti_ctx, ziti_service *service, int status, void *tnlr_ctx);
static void apply_intercept_only_mode(void);

static const char * cfg_types[] = { "ziti-tunneler-client.v1", "intercept.v1", "ziti-tunneler-server.v1", "host.v1", NULL };

static unsigned long refresh_interval = 10;

static int process_cmd(const tunnel_command *cmd, void (*cb)(const tunnel_result *, void *ctx), void *ctx);
static int load_identity_cfg(const char *identifier, const ziti_config *cfg, bool disabled,
                             int api_page_size, command_cb cb, void *ctx);
static int load_identity(const char *identifier, const char *path, bool disabled, int api_page_size, command_cb cb, void *ctx);
static void get_transfer_rates(const char *identifier, command_cb cb, void *ctx);
static void load_ziti_async(uv_loop_t *loop, struct ziti_instance_s *inst);
static void on_sigdump(uv_signal_t *sig, int signum);
static void enable_mfa(ziti_context ztx, void *ctx);
static void verify_mfa(ziti_context ztx, char *code, void *ctx);
static void remove_mfa(ziti_context ztx, char *code, void *ctx);
// static void on_mfa_query(ziti_context ztx, void* mfa_ctx, ziti_auth_query_mfa *aq_mfa, ziti_ar_mfa_cb response_cb);
static void submit_mfa(ziti_context ztx, const char *code, void *ctx);
static void generate_mfa_codes(ziti_context ztx, char *code, void *ctx);
static void get_mfa_codes(ziti_context ztx, char *code, void *ctx);
static void tunnel_status_event(TunnelEvent event, int status, void *event_data, void *ctx);
static ziti_context get_ziti(const char *identifier);
static void update_config(uv_work_t *wr);
static void update_config_done(uv_work_t *wr, int err);
static void on_cmd_enroll(const ziti_config *cfg, int status, const char *err_message, void *ctx);

static void on_ext_auth(ziti_context ztx, const char *url, void *ctx);

struct tunnel_cb_s {
    void *ctx;
    command_cb cmd_cb;
    void *cmd_ctx;
};

typedef struct api_update_req_s {
    uv_work_t wr;
    ziti_context ztx;
    char *new_url;
    char *new_ca;
    int err;
    const char *errmsg;
} api_update_req;

#ifndef _WIN32
static uv_signal_t sigusr1;
static uv_once_t sigusr1_once = UV_ONCE_INIT;

// the handle is static and stays registered with the loop for good: initializing it again would corrupt the loop's
// handle queue
static void init_sigusr1(void) {
    uv_signal_init(CMD_CTX.loop, &sigusr1);
    uv_signal_start(&sigusr1, on_sigdump, SIGUSR1);
    uv_unref((uv_handle_t *) &sigusr1);
}
#endif

const ziti_tunnel_ctrl* ziti_tunnel_init_cmd(uv_loop_t *loop, tunneler_context tunnel_ctx, event_cb on_event) {
    CMD_CTX.loop = loop;
    CMD_CTX.tunnel_ctx = tunnel_ctx;
    CMD_CTX.on_event = on_event;
    CMD_CTX.ctrl.process = process_cmd;
    CMD_CTX.ctrl.load_identity = load_identity;
    CMD_CTX.ctrl.get_ziti = get_ziti;

#ifndef _WIN32
    uv_once(&sigusr1_once, init_sigusr1);
#endif

    // the mode may have been set before there was a tunneler
    if (tunnel_ctx != NULL) {
        apply_intercept_only_mode();
    }
    return &CMD_CTX.ctrl;
}

IMPL_ENUM(tnl_enroll_mode, TNL_ENROLL_MODE)

static ziti_enroll_mode to_sdk_enroll_mode(tnl_enroll_mode m) {
    switch (m) {
        case tnl_enroll_mode_enroll_cert:  return ziti_enroll_cert;
        case tnl_enroll_mode_enroll_token: return ziti_enroll_token;
        default: return ziti_enroll_none;
    }
}

void ziti_tunnel_set_enroll_key_cb(ziti_enroll_key_cb cb, void *ctx) {
    CMD_CTX.enroll_key_cb = cb;
    CMD_CTX.enroll_key_ctx = ctx;
}

void ziti_tunnel_set_ext_auth_params(const ziti_auth_query_param *params, int count) {
    for (int i = 0; i < CMD_CTX.ext_auth_params_count; i++) {
        free((void *) CMD_CTX.ext_auth_params[i].name);
        free((void *) CMD_CTX.ext_auth_params[i].value);
    }
    FREE(CMD_CTX.ext_auth_params);
    CMD_CTX.ext_auth_params_count = 0;

    if (params == NULL || count <= 0) {
        return;
    }
    CMD_CTX.ext_auth_params = calloc(count, sizeof(ziti_auth_query_param));
    for (int i = 0; i < count; i++) {
        if (params[i].name && params[i].value) {
            int n = CMD_CTX.ext_auth_params_count++;
            CMD_CTX.ext_auth_params[n].name = strdup(params[i].name);
            CMD_CTX.ext_auth_params[n].value = strdup(params[i].value);
        }
    }
}

void ziti_tunnel_set_intercept_only(bool intercept_only) {
    if (CMD_CTX.intercept_only != intercept_only) {
        ZITI_LOG(INFO, "intercept-only %s", intercept_only ? "on: no new hosting" : "off");
    }
    CMD_CTX.intercept_only = intercept_only;
    // applied even when unchanged: the tunneler's own flag may have been set apart from this one
    if (CMD_CTX.tunnel_ctx != NULL) {
        apply_intercept_only_mode();
    }
}

static void rehost_service(ziti_context ztx, const ziti_service *service, int status, void *tnlr_ctx) {
    if (status != ZITI_OK) {
        ZITI_LOG(WARN, "not hosting service[%s]: %s", service ? service->name : "?", ziti_errorstr(status));
        return;
    }
    on_service(ztx, (ziti_service *) service, ZITI_OK, tnlr_ctx);
}

// changes nothing for an identity that is already in line with the mode
static void apply_intercept_only_mode(void) {
    tunneler_context tnlr = CMD_CTX.tunnel_ctx;
    ziti_tunneler_set_intercept_only(tnlr, CMD_CTX.intercept_only);
    size_t asked = 0;
    const char *id;
    struct ziti_instance_s *inst;
    MODEL_MAP_FOREACH(id, inst, &instances) {
        asked += apply_intercept_only(inst, tnlr, ziti_service_available, rehost_service);
    }
    // the answers come from the SDK's cache before ziti_service_available() returns, so commit once, as a batch of
    // service events does
    if (asked > 0) {
        ziti_tunnel_commit_routes(tnlr);
    }
}

IMPL_ENUM(mfa_status, MFA_STATUS)

void ziti_set_refresh_interval(unsigned long seconds) {
    refresh_interval = seconds;
}

void ziti_tunnel_set_dump_dir(const char *dir, const char *instance) {
    FREE(CMD_CTX.dump_dir);
    FREE(CMD_CTX.dump_instance);
    if (dir == NULL) {
        return;
    }
    size_t len = strlen(dir);
    while (len > 0 && dir[len - 1] == PATH_SEP) {
        len--;
    }
    CMD_CTX.dump_dir = calloc(len + 1, sizeof(char));
    memcpy(CMD_CTX.dump_dir, dir, len);
    if (instance != NULL) {
        CMD_CTX.dump_instance = strdup(instance);
    }
}

static bool dump_file_path(const char *name, const char *ext, char *out, size_t out_len) {
    int written = snprintf(out, out_len, "%s%c%s%s%s.%s", CMD_CTX.dump_dir, PATH_SEP, name,
                           CMD_CTX.dump_instance ? "." : "", CMD_CTX.dump_instance ? CMD_CTX.dump_instance : "", ext);
    if (written < 0 || (size_t) written >= out_len) {
        ZITI_LOG(ERROR, "dump file path for %s.%s under %s exceeds %zu bytes", name, ext, CMD_CTX.dump_dir, out_len);
        return false;
    }
    return true;
}

static ziti_context get_ziti(const char *identifier) {
    struct ziti_instance_s *inst = model_map_get(&instances, identifier);

    return inst ? inst->ztx : NULL;
}

/** typedef for e.g. `string_buf_fmt`, `dump_file_op` */
typedef int (*dump_writer)(void *writer_ctx, const char *, ...);
/** typedef for dump fn, e.g. `ziti_dump`, `ip_dump` */
typedef void (*dumper)(void *dumper_ctx, dump_writer writer, void *writer_ctx);

static char * dump_to_string(dumper dump, void *dump_ctx) {
    string_buf_t *out = new_string_buf();
    dump(dump_ctx, (int (*)(void *, const char *, ...)) string_buf_fmt, out);
    char *val =  string_buf_to_string(out, NULL);
    delete_string_buf(out);
    return val;
}

// the identifier's basename, not identity->name, which the controller supplies and can carry a separator or a
// character illegal in a filename. The identifier is caller-supplied too, only its separators are stripped
static void identity_dump_name(const char *identifier, char *out, size_t out_len) {
    const char *base = identifier;
    const char *fwd = strrchr(identifier, '/');
    const char *back = strrchr(identifier, '\\');
    if (fwd != NULL) {
        base = fwd + 1;
    }
    if (back != NULL && back + 1 > base) {
        base = back + 1;
    }

    size_t len = strlen(base);
    if (len > 5 && strcmp(base + len - 5, ".json") == 0) {
        len -= 5;
    }
    snprintf(out, out_len, "%.*s", (int) len, base);
}

static int dump_to_file_op(void* fp, const char *fmt, ...) {
    static char line[4096];

    va_list vargs;
    va_start(vargs, fmt);
    // write/append to file
    vfprintf(fp, fmt, vargs);
    va_end(vargs);

    return 0;
}

static bool dump_to_file(dumper dump, void *dump_ctx, char* outputFile) {
    FILE *fp;
    fp = fopen(outputFile, "w+");
    if(fp == NULL)
    {
        ZITI_LOG(ERROR, "Could not acquire file pointer of dump file: %s - %s", outputFile, strerror(errno));
        return false;
    }
    uv_timeval64_t dump_time;
    uv_gettimeofday(&dump_time);

    char time_str[32];
    time_t sec = (time_t)dump_time.tv_sec;
    struct tm* start_tm = gmtime(&sec);
    strftime(time_str, sizeof(time_str), "%a %b %d %Y, %X %p", start_tm);

    fprintf(fp, "Dump starting: %s\n",time_str);

    dump(dump_ctx, dump_to_file_op, fp);
    fflush(fp);
    fclose(fp);
    return true;
}

static void ip_dump(const tunnel_ip_stats *stats, dump_writer writer, void *writer_ctx) {
    int i;

    writer(writer_ctx, "\n=================\nMemory Pools:\n");
    writer(writer_ctx, "%-16s%-12s%-12s%-12s\n", "Pool Name", "In Use", "Max Used", "Limit");
    tunnel_ip_mem_pool_array pools = stats->pools;
    for (i = 0; pools[i] != NULL; i++) {
        writer(writer_ctx, "%-16s%-12d%-12d%-12d\n", pools[i]->name, pools[i]->used, pools[i]->max, pools[i]->avail);
    }

    writer(writer_ctx, "\n=================\nIP Connections:\n");
    writer(writer_ctx, "%-12s%-40s%-40s%-16s%-24s\n",
           "Protocol", "Local Address", "Remote Address", "State", "Ziti Service");
    tunnel_ip_conn_array conns = stats->connections;
    char local_addr[64];
    char remote_addr[64];
    for (i = 0; conns[i] != NULL; i++) {
        snprintf(local_addr, sizeof(local_addr), "%s:%" PRIu64, conns[i]->local_ip, conns[i]->local_port);
        snprintf(remote_addr, sizeof(remote_addr), "%s:%" PRIu64, conns[i]->remote_ip, conns[i]->remote_port);
        writer(writer_ctx, "%-12s%-40s%-40s%-16s%-24s\n",
               conns[i]->protocol, local_addr, remote_addr, conns[i]->state, conns[i]->service);
    }

}

static void disconnect_identity(ziti_context ziti_ctx, void *tnlr_ctx) {
    // the identity is known only once it has authenticated
    const ziti_identity *identity = ziti_get_identity(ziti_ctx);
    ZITI_LOG(INFO, "Disconnecting Identity %s", identity != NULL ? identity->name : "<not authenticated>");
    remove_intercepts(ziti_ctx, tnlr_ctx);
    ziti_set_enabled(ziti_ctx, false);
}

bool is_null(const void * field, const char* message, tunnel_result* result) {
    if (field == NULL) {
        result->error = message;
        result->success = false;
        result->code = IPC_ERROR;
        return true;
    } else {
        return false;
    }
}

static int process_cmd(const tunnel_command *cmd, command_cb cb, void *ctx) {
    tunnel_result result = {
            .success = false,
            .error = NULL,
            .data = NULL,
            .code = IPC_ERROR,
    };
    char errorMsg[1024];
    ZITI_LOG(TRACE, "processing command[%s] with data[%s]", TunnelCommands.name(cmd->command), cmd->data);
    switch (cmd->command) {
        case TunnelCommand_LoadIdentity: {
            tunnel_load_identity load = {0};
            if (cmd->data == NULL || parse_tunnel_load_identity(&load, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
                break;
            }

            int rc = ZITI_INVALID_CONFIG;
            if (load.config != NULL) {
                if (load.identifier == NULL) {
                    result.success = false;
                    result.code = rc;
                    result.error = "identifier is required when loading with config";
                    free_tunnel_load_identity(&load);
                    break;
                }
                rc = load_identity_cfg(load.identifier, load.config, load.disabled, (int)load.apiPageSize, cb, ctx);
            } else if (load.path != NULL) {
                const char *id = load.identifier ? load.identifier : load.path;
                rc = load_identity(id, load.path, false, (int)load.apiPageSize, cb, ctx);
            }
            free_tunnel_load_identity(&load);

            if (rc == ZITI_OK) {
                return 0;
            }
            result.success = false;
            result.error = (char*)ziti_errorstr(rc);
            result.code = rc;
            break;
        }

        case TunnelCommand_ListIdentities: {
            tunnel_identity_lst id_list = {0};
            id_list.identities = calloc(model_map_size(&instances) + 1, sizeof(tunnel_identity_info*));
            const char *key;
            struct ziti_instance_s *inst;
            int idx = 0;
            MODEL_MAP_FOREACH(key, inst, &instances) {
                tunnel_identity_info *info = alloc_tunnel_identity_info();
                // the controller reports the identity's name and id once the identity has authenticated
                const ziti_identity *identity = ziti_get_identity(inst->ztx);
                if (identity != NULL) {
                    info->name = strdup(identity->name);
                    info->id = strdup(identity->id);
                }
                const char *controller = ziti_get_controller(inst->ztx);
                if (controller == NULL || *controller == '\0') {
                    controller = inst->controller_url;
                }
                if (controller != NULL) {
                    info->network = strdup(controller);
                }
                info->config = strdup(key);
                ziti_instance_sync_mfa_enrolled(inst);
                info->authState = inst->auth_state;
                info->authNeeds = inst->auth_needs;
                info->mfaEnrolled = inst->mfa_enrolled;

                id_list.identities[idx++] = info;
            }

            result.data = tunnel_identity_lst_to_json(&id_list, MODEL_JSON_COMPACT, NULL);
            result.success = true;
            result.code = IPC_SUCCESS;

            cb(&result, ctx);

            free_tunnel_identity_lst(&id_list);
            free(result.data);
            return 0;
        }

        case TunnelCommand_IdentityOnOff: {
            tunnel_on_off_identity on_off_id = {0};
            if (cmd->data == NULL || parse_tunnel_on_off_identity(&on_off_id, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
                free_tunnel_on_off_identity(&on_off_id);
                break;
            }
            if (is_null(on_off_id.identifier, "Identifier info is not found in the request", &result)) {
                free_tunnel_on_off_identity(&on_off_id);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, on_off_id.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_on_off_identity(&on_off_id);
                break;
            }

            ziti_set_enabled(inst->ztx, on_off_id.onOff);
            ziti_instance_set_enabled(inst, on_off_id.onOff);
            result.data = tunnel_command_to_json(cmd, MODEL_JSON_COMPACT, NULL);
            result.success = true;
            result.code = IPC_SUCCESS;

            cb(&result, ctx);
            free_tunnel_on_off_identity(&on_off_id);
            free(result.data);
            return 0;
        }

        case TunnelCommand_ZitiDump: {
            #ifndef MAXPATHLEN
            #define MAXPATHLEN 1024
            #endif
            ZITI_LOG(INFO, "ziti dump started ");
            tunnel_ziti_dump dump = {0};
            if (cmd->data != NULL && parse_tunnel_ziti_dump(&dump, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
                free_tunnel_ziti_dump(&dump);
                break;
            }
            const char *key;
            struct ziti_instance_s *inst;
            tunnel_ziti_dump_result res = {0};
            struct json_object *dumps = json_object_new_object();
            bool success = true;
            bool matched = false;
            MODEL_MAP_FOREACH(key, inst, &instances) {
                if (dump.identifier != NULL && strcmp(dump.identifier, inst->identifier) != 0) {
                    continue;
                }
                matched = true;
                // matched before the NULL checks: a requested identity still mid-auth has no ztx or identity yet
                if (inst->ztx == NULL) {
                    continue;
                }
                const ziti_identity *identity = ziti_get_identity(inst->ztx);
                if (identity == NULL) {
                    continue;
                }
                char *dumpstr = dump_to_string((dumper) ziti_dump, inst->ztx);
                json_object_object_add(dumps, inst->identifier, json_object_new_string(dumpstr));
                free(dumpstr);
                if (CMD_CTX.dump_dir == NULL) {
                    continue;
                }
                char file_name[MAXPATHLEN];
                char dump_file[MAXPATHLEN];
                identity_dump_name(inst->identifier, file_name, sizeof(file_name));
                if (dump_file_path(file_name, "ziti", dump_file, sizeof(dump_file)) &&
                    dump_to_file((dumper) ziti_dump, inst->ztx, dump_file)) {
                    model_list_append(&res.files, strdup(dump_file));
                } else {
                    success = false;
                }
            }
            if (dump.identifier != NULL && !matched) {
                result.success = false;
                result.code = IPC_ERROR;
                snprintf(errorMsg, sizeof(errorMsg), "No matching identifier found for %s", dump.identifier);
                result.error = errorMsg;
                ZITI_LOG(WARN, "%s", result.error);
            } else if (success) {
                result.success = true;
                result.code = IPC_SUCCESS;
                res.dumps = strdup(json_object_to_json_string(dumps));
                result.data = tunnel_ziti_dump_result_to_json(&res, MODEL_JSON_COMPACT, NULL);
            } else {
                result.success = false;
                result.code = IPC_ERROR;
                snprintf(errorMsg, sizeof(errorMsg), "Could not write the ziti dump to %s", CMD_CTX.dump_dir);
                result.error = errorMsg;
                ZITI_LOG(WARN, "%s", result.error);
            }
            json_object_put(dumps);
            free_tunnel_ziti_dump_result(&res);
            ZITI_LOG(INFO, "ziti dump finished ");
            free_tunnel_ziti_dump(&dump);
            break;
        }

        case TunnelCommand_IpDump: {
            ZITI_LOG(INFO, "ip dump started");
            tunnel_ip_dump_result res = {0};
            ziti_tunnel_get_ip_stats(&res.stats);
            bool success = true;
            if (CMD_CTX.dump_dir != NULL) {
                char stamp[64];
                char dump_file[MAXPATHLEN];
                uv_timeval64_t now;
                uv_gettimeofday(&now);
                time_t sec = (time_t) now.tv_sec;
                struct tm *tm = gmtime(&sec);
                // the time uses dashes because a colon cannot appear in a Windows filename
                snprintf(stamp, sizeof(stamp), "%04d-%02d-%02dT%02d-%02d-%02d.%03dZ",
                         1900 + tm->tm_year, tm->tm_mon + 1, tm->tm_mday,
                         tm->tm_hour, tm->tm_min, tm->tm_sec, now.tv_usec / 1000);
                if (dump_file_path(stamp, "ip_dump", dump_file, sizeof(dump_file)) &&
                    dump_to_file((dumper) ip_dump, &res.stats, dump_file)) {
                    model_list_append(&res.files, strdup(dump_file));
                } else {
                    success = false;
                }
            }
            if (success) {
                result.success = true;
                result.code = IPC_SUCCESS;
                result.data = tunnel_ip_dump_result_to_json(&res, MODEL_JSON_COMPACT, NULL);
                ZITI_LOG(INFO, "ip dump finished");
            } else {
                result.success = false;
                result.code = IPC_ERROR;
                result.error = "ip dump failed";
                ZITI_LOG(WARN, "%s", result.error);
            }
            free_tunnel_ip_dump_result(&res);
            break;
        }

        case TunnelCommand_EnableMFA: {
            tunnel_identity_id id = {0};
            if (cmd->data != NULL && parse_tunnel_identity_id(&id, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
                free_tunnel_identity_id(&id);
                break;
            }
            if (is_null(id.identifier, "Identifier info is not found in the request", &result)) {
                free_tunnel_identity_id(&id);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, id.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_identity_id(&id);
                break;
            }
            if (inst->ztx == NULL) {
                result.error = "ziti context is not loaded";
                result.success = false;
                break;
            }

            struct tunnel_cb_s *req = malloc(sizeof(struct tunnel_cb_s));
            req->ctx = (void*)id.identifier;
            id.identifier = NULL;
            req->cmd_cb = cb;
            req->cmd_ctx = ctx;

            enable_mfa(inst->ztx, req);

            free_tunnel_identity_id(&id);
            return 0;
        }

        case TunnelCommand_VerifyMFA: {
            tunnel_verify_mfa verify_mfa_cmd = {0};
            if (cmd->data != NULL && parse_tunnel_verify_mfa(&verify_mfa_cmd, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
                free_tunnel_verify_mfa(&verify_mfa_cmd);
                break;
            }
            if (is_null(verify_mfa_cmd.identifier, "Identifier info is not found in the request", &result) || is_null(verify_mfa_cmd.code, "Authentication code is null", &result)) {
                free_tunnel_verify_mfa(&verify_mfa_cmd);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, verify_mfa_cmd.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_verify_mfa(&verify_mfa_cmd);
                break;
            }

            struct tunnel_cb_s *req = malloc(sizeof(struct tunnel_cb_s));
            req->ctx = strdup(verify_mfa_cmd.identifier);
            req->cmd_cb = cb;
            req->cmd_ctx = ctx;

            verify_mfa(inst->ztx, strdup(verify_mfa_cmd.code), req);

            free_tunnel_verify_mfa(&verify_mfa_cmd);
            return 0;
        }

        case TunnelCommand_RemoveMFA: {
            tunnel_remove_mfa remove_mfa_cmd = {0};
            if (cmd->data != NULL && parse_tunnel_remove_mfa(&remove_mfa_cmd, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
                free_tunnel_remove_mfa(&remove_mfa_cmd);
                break;
            }
            if (is_null(remove_mfa_cmd.identifier, "Identifier info is not found in the request", &result) || is_null(remove_mfa_cmd.code, "Authentication code is null", &result)) {
                free_tunnel_remove_mfa(&remove_mfa_cmd);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, remove_mfa_cmd.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_remove_mfa(&remove_mfa_cmd);
                break;
            }

            struct tunnel_cb_s *req = malloc(sizeof(struct tunnel_cb_s));
            req->ctx = strdup(remove_mfa_cmd.identifier);
            req->cmd_cb = cb;
            req->cmd_ctx = ctx;

            remove_mfa(inst->ztx, strdup(remove_mfa_cmd.code), req);

            free_tunnel_remove_mfa(&remove_mfa_cmd);
            return 0;
        }

        case TunnelCommand_SubmitMFA: {
            tunnel_submit_mfa auth = {0};
            if (cmd->data == NULL || parse_tunnel_submit_mfa(&auth, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_submit_mfa(&auth);
                break;
            }
            if (is_null(auth.identifier, "Identifier info is not found in the request", &result) || is_null(auth.code, "Authentication code is null", &result)) {
                free_tunnel_submit_mfa(&auth);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, auth.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_submit_mfa(&auth);
                break;
            }
            if (inst->ztx == NULL) {
                result.error = "ziti context is not loaded";
                result.success = false;
                break;
            }

            struct tunnel_cb_s *req = malloc(sizeof(struct tunnel_cb_s));
            req->ctx = strdup(auth.identifier);
            req->cmd_cb = cb;
            req->cmd_ctx = ctx;

            submit_mfa(inst->ztx, strdup(auth.code), req);
            free_tunnel_submit_mfa(&auth);
            return 0;
        }

        case TunnelCommand_GenerateMFACodes: {
            tunnel_generate_mfa_codes generate_mfa_codes_cmd = {0};
            if (cmd->data == NULL || parse_tunnel_generate_mfa_codes(&generate_mfa_codes_cmd, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_generate_mfa_codes(&generate_mfa_codes_cmd);
                break;
            }
            if (is_null(generate_mfa_codes_cmd.identifier, "Identifier info is not found in the request", &result) || is_null(generate_mfa_codes_cmd.code, "Authentication code is null", &result)) {
                free_tunnel_generate_mfa_codes(&generate_mfa_codes_cmd);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, generate_mfa_codes_cmd.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_generate_mfa_codes(&generate_mfa_codes_cmd);
                break;
            }

            struct tunnel_cb_s *req = malloc(sizeof(struct tunnel_cb_s));
            req->ctx = strdup(generate_mfa_codes_cmd.identifier);
            req->cmd_cb = cb;
            req->cmd_ctx = ctx;

            generate_mfa_codes(inst->ztx, strdup(generate_mfa_codes_cmd.code), req);
            free_tunnel_generate_mfa_codes(&generate_mfa_codes_cmd);
            return 0;
        }

        case TunnelCommand_GetMFACodes: {
            tunnel_get_mfa_codes get_mfa_codes_cmd = {0};
            if (cmd->data == NULL || parse_tunnel_get_mfa_codes(&get_mfa_codes_cmd, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_get_mfa_codes(&get_mfa_codes_cmd);
                break;
            }
            if (is_null(get_mfa_codes_cmd.identifier, "Identifier info is not found in the request", &result) || is_null(get_mfa_codes_cmd.code, "Authentication code is null", &result)) {
                free_tunnel_get_mfa_codes(&get_mfa_codes_cmd);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, get_mfa_codes_cmd.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_get_mfa_codes(&get_mfa_codes_cmd);
                break;
            }

            struct tunnel_cb_s *req = malloc(sizeof(struct tunnel_cb_s));
            req->ctx = strdup(get_mfa_codes_cmd.identifier);
            req->cmd_cb = cb;
            req->cmd_ctx = ctx;

            get_mfa_codes(inst->ztx, strdup(get_mfa_codes_cmd.code), req);
            free_tunnel_get_mfa_codes(&get_mfa_codes_cmd);
            return 0;
        }

        case TunnelCommand_GetMetrics: {
            tunnel_identity_id get_identity_metrics_cmd = {0};
            if (cmd->data == NULL || parse_tunnel_identity_id(&get_identity_metrics_cmd, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_identity_id(&get_identity_metrics_cmd);
                break;
            }
            if (is_null(get_identity_metrics_cmd.identifier, "Identifier info is not found in the request", &result)) {
                free_tunnel_identity_id(&get_identity_metrics_cmd);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, get_identity_metrics_cmd.identifier);
            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_identity_id(&get_identity_metrics_cmd);
                break;
            }

            get_transfer_rates(get_identity_metrics_cmd.identifier, (command_cb) cb, ctx);
            free_tunnel_identity_id(&get_identity_metrics_cmd);
            return 0;
        }

        case TunnelCommand_RefreshIdentity: {
            tunnel_identity_id id = {0};
            if (cmd->data == NULL || parse_tunnel_identity_id(&id, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
            } else if (!is_null(id.identifier,
                                "Identifier info is not found in the remove identity request",
                                &result)) {
                struct ziti_instance_s *inst = model_map_get(&instances, id.identifier);
                if (inst && inst->ztx) {
                    result.code = ziti_refresh(inst->ztx);
                    result.success = result.code == ZITI_OK;
                    result.error = result.code == ZITI_OK ? NULL : ziti_errorstr((int) result.code);
                } else {
                    result.error = "Identity not found";
                }
            }
            free_tunnel_identity_id(&id);
            break;
        }

        case TunnelCommand_RemoveIdentity: {
            tunnel_identity_id delete_id = {0};
            if (cmd->data == NULL || parse_tunnel_identity_id(&delete_id, cmd->data, strlen(cmd->data)) < 0) {
                result.success = false;
                result.error = "invalid command";
                free_tunnel_identity_id(&delete_id);
                break;
            }
            result.data = tunnel_command_to_json(cmd, MODEL_JSON_COMPACT, NULL);

            if (is_null(delete_id.identifier, "Identifier info is not found in the remove identity request", &result)) {
                free_tunnel_identity_id(&delete_id);
                break;
            }
            struct ziti_instance_s *inst = model_map_get(&instances, delete_id.identifier);

            if (is_null(inst, "ziti context not found", &result) || is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_identity_id(&delete_id);
                break;
            }

            if (ziti_get_identity(inst->ztx)) {
                disconnect_identity(inst->ztx, CMD_CTX.tunnel_ctx);
            }
            model_map_remove(&instances, delete_id.identifier);
            result.success = true;
            result.code = IPC_SUCCESS;

            free_tunnel_identity_id(&delete_id);
            break;
        }

        case TunnelCommand_StatusChange: {
            tunnel_status_change tunnel_status_change_cmd = {0};
            if (cmd->data == NULL ||
                parse_tunnel_status_change(&tunnel_status_change_cmd, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_status_change(&tunnel_status_change_cmd);
                break;
            }
            const char *key;
            struct ziti_instance_s *inst;
            MODEL_MAP_FOREACH(key, inst, &instances) {
                if (inst->ztx == NULL) {
                    continue;
                }
                ziti_endpoint_state_change(inst->ztx, tunnel_status_change_cmd.woken, tunnel_status_change_cmd.unlocked);
                ZITI_LOG(DEBUG, "Endpoint status change function is invoked for %s with woken %d and unlocked %d", inst->identifier,
                         tunnel_status_change_cmd.woken, tunnel_status_change_cmd.unlocked);
            }
            result.success = true;
            free_tunnel_status_change(&tunnel_status_change_cmd);
            break;
        }

        case TunnelCommand_Enroll: {
            tunnel_enroll enroll = {0};
            int rc;
            if (cmd->data == NULL || parse_tunnel_enroll(&enroll, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_enroll(&enroll);
            } else {
                struct tunnel_cb_s *req = malloc(sizeof(struct tunnel_cb_s));
                req->cmd_cb = cb;
                req->cmd_ctx = ctx;

                if (enroll.url != NULL && enroll.jwt == NULL) {
                    // URL-only: controller must be OS-trusted
                    rc = ziti_enroll_url(enroll.url, CMD_CTX.loop, on_cmd_enroll, req);
                } else {
                    ziti_enroll_opts opts = {
                            .name = enroll.name,
                            .token = enroll.jwt,
                            .key = enroll.key,
                            .cert = enroll.cert,
                            .use_keychain = enroll.use_keychain,
                            .url = enroll.url,
                    };
                    // SDK routes by JWT method: network JWT -> bootstrap,
                    // standard JWT -> OTT/OTTCA/CA enrollment
                    rc = ziti_enroll(&opts, CMD_CTX.loop, on_cmd_enroll, req);
                }
                free_tunnel_enroll(&enroll);
                if (rc == 0) {
                    return 0;
                } else {
                    free(req);
                    result.success = false;
                    result.error = ziti_errorstr(rc);
                }
            }
            break;
        }

        case TunnelCommand_SetUpstreamDNS: {
            tunnel_upstream_dns_array upstreams = NULL;
            int rc;
            if (parse_tunnel_upstream_dns_array(&upstreams, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
            } else if ((rc = ziti_dns_set_upstream(CMD_CTX.loop,upstreams)) != 0) {
                result.error = (char*)uv_strerror(rc);
                result.success = false;
            } else {
                result.success = true;
                result.code = IPC_SUCCESS;
            }
            free_tunnel_upstream_dns_array(&upstreams);
            break;
        }

        case TunnelCommand_ExternalAuth: {
            tunnel_id_ext_auth auth = {};
            if (cmd->data == NULL ||
                parse_tunnel_id_ext_auth(&auth, cmd->data, strlen(cmd->data)) < 0) {
                result.error = "invalid command";
                result.success = false;
                free_tunnel_id_ext_auth(&auth);
                break;
            }

            if (is_null(auth.identifier, "identifier not specified", &result)) {
                ZITI_LOG(ERROR, "invalid identifier");
                free_tunnel_id_ext_auth(&auth);
                break;
            }

            struct ziti_instance_s *inst = model_map_get(&instances, auth.identifier);
            if (is_null(inst, "ziti context not found", &result) ||
                is_null(inst->ztx, "ziti context is not loaded", &result)) {
                free_tunnel_id_ext_auth(&auth);
                break;
            }

            if (auth.provider != NULL &&
                ziti_use_ext_jwt_signer(inst->ztx, auth.provider) != ZITI_OK) {
                ZITI_LOG(ERROR, "invalid provider");
                result.success = false;
                result.error = "invalid provider";
                free_tunnel_id_ext_auth(&auth);
                break;
            }

            ziti_enroll_mode mode = to_sdk_enroll_mode(auth.enroll_mode);
            if (mode != ziti_enroll_none) {
                ziti_options opts = { .enroll_mode = mode };
                ziti_context_set_options(inst->ztx, &opts);
            }

            struct tunnel_cb_s *req = calloc(1, sizeof(*req));
            req->ctx = (void*)auth.identifier;
            auth.identifier = NULL;
            req->cmd_cb = cb;
            req->cmd_ctx = ctx;
            if (ziti_ext_auth(inst->ztx, on_ext_auth, req) == ZITI_OK) {
                // on_ext_auth completes the callback
                free_tunnel_id_ext_auth(&auth);
                return 0;
            }
            result.success = false;
            result.error = "failed to start external auth";
            free_tunnel_id_ext_auth(&auth);
            break;
        }
        default: {
            static char err[512];
            snprintf(err, sizeof(err), "unsupported command %d[%s]",
                     cmd->command, TunnelCommands.name(cmd->command));
            ZITI_LOG(VERBOSE, "%s", err);
            result.error = err;
            break;
        }
    }

    cb(&result, ctx);
    FREE(result.data);
    return 0;
}

static int load_identity(const char *identifier, const char *path, bool disabled, int api_page_size, command_cb cb, void *ctx) {
    ziti_config cfg = {0};
    int rc = ziti_load_config(&cfg, path);
    if (rc == ZITI_OK) {
        if (identifier == NULL) {
            identifier = path;
        }
        rc = load_identity_cfg(identifier, &cfg, disabled, api_page_size, cb, ctx);
    }

    free_ziti_config(&cfg);
    return rc;
}

static int load_identity_cfg(const char *identifier, const ziti_config *cfg, bool disabled, int api_page_size, command_cb cb, void *ctx) {
    struct ziti_instance_s *inst = new_ziti_instance(identifier ? identifier : cfg->cfg_source);
    ziti_options opts = {
            .api_page_size = api_page_size > 0 ? api_page_size : 0,
            .disabled = disabled,
            .refresh_interval = (long)refresh_interval,
            .cert_extension_window = CERT_EXT_WINDOW,
    };
    int rc = init_ziti_instance(inst, cfg, &opts);
    if (rc != ZITI_OK) {
        goto on_error;
    }
    inst->load_cb = cb;
    inst->load_ctx = ctx;

    load_ziti_async(CMD_CTX.loop, inst);

    on_error:
    return rc;
}

static void get_transfer_rates(const char *identifier, command_cb cb, void *ctx) {
    tunnel_result result = {0};
    // caller has already verified the instance and its context
    struct ziti_instance_s *inst = model_map_get(&instances, identifier);
    double up = 0, down = 0;
    int rc = ziti_get_transfer_rates(inst->ztx, &up, &down);
    if (rc != ZITI_OK) {
        ZITI_LOG(DEBUG, "ztx[%s] no transfer rates: %s", identifier, ziti_errorstr(rc));
        result.success = false;
        result.error = (char *) ziti_errorstr(rc);
        result.code = IPC_ERROR;
        cb(&result, ctx);
        return;
    }
    tunnel_identity_metrics id_metrics = {
            .identifier = strdup(identifier),
    };
    int metrics_len = 32;
    if (up > 0) {
        char *ups = calloc((metrics_len + 1), sizeof(char));
        id_metrics.up = ups;
        snprintf(ups, metrics_len + 1, "%.2lf", up);
    }
    if (down > 0) {
        char *downs = calloc((metrics_len + 1), sizeof(char));
        id_metrics.down = downs;
        snprintf(downs, metrics_len+1, "%.2lf", down);
    }

    result.success = true;
    result.code = IPC_SUCCESS;
    size_t json_len;
    result.data = tunnel_identity_metrics_to_json(&id_metrics, MODEL_JSON_COMPACT, &json_len);
    free_tunnel_identity_metrics(&id_metrics);
    cb(&result, ctx);
    free(result.data);
}

struct ziti_instance_s *new_ziti_instance(const char *identifier) {
    struct ziti_instance_s *inst = calloc(1, sizeof(struct ziti_instance_s));
    inst->identifier = strdup(identifier);
#if _WIN32
    // normalize: lowercase and convert forward slashes to backslashes
    for (char *p = inst->identifier; *p; p++) {
        *p = (*p == '/') ? '\\' : (char)tolower((unsigned char)*p);
    }
#endif
    return inst;
}

int init_ziti_instance(struct ziti_instance_s *inst, const ziti_config *cfg, const ziti_options *opts) {
    FREE(inst->ztx);
    // what is known of the identity came from the context that is gone
    inst->auth_state = tnl_auth_state_Unknown;
    inst->auth_needs = tnl_auth_needs_Unknown;
    inst->mfa_enrolled = tnl_mfa_enrolled_Unknown;

    int rc = ziti_context_init(&inst->ztx, cfg);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "ziti_context_init failed: %s", ziti_errorstr(rc));
        return rc;
    }

    FREE(inst->controller_url);
    if (cfg->controller_url != NULL) {
        inst->controller_url = strdup(cfg->controller_url);
    }

    if (CMD_CTX.enroll_key_cb) {
        ziti_set_enroll_key_cb(inst->ztx, CMD_CTX.enroll_key_cb, CMD_CTX.enroll_key_ctx);
    }

    if (CMD_CTX.ext_auth_params_count > 0) {
        rc = ziti_ext_auth_set_params(inst->ztx, CMD_CTX.ext_auth_params, CMD_CTX.ext_auth_params_count);
        if (rc != ZITI_OK) {
            ZITI_LOG(WARN, "extra authorize parameters are not applied: %s", ziti_errorstr(rc));
        }
    }

    rc = ziti_context_set_options(inst->ztx, opts);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "ziti_context_set_options failed: %s", ziti_errorstr(rc));
        FREE(inst->ztx);
        return rc;
    }

    rc = set_tnlr_options(inst);
    if (rc != ZITI_OK) {
        FREE(inst->ztx);
    } else {
        // a disabled context reports ZITI_DISABLED only once it runs: list it as disabled from the start
        ziti_instance_set_enabled(inst, !opts->disabled);
    }

    return rc;
}

int set_tnlr_options(struct ziti_instance_s *inst) {
    ziti_options tunneler_ziti_options = {
            .config_types = cfg_types,
            .event_cb = on_ziti_event, // ensure ziti events are propagated (as tunnel events) via the command interface
            .events = -1,
            .app_ctx = inst
    };
    int rc = ziti_context_set_options(inst->ztx, &tunneler_ziti_options);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "ziti_context_set_options failed: %s", ziti_errorstr(rc));
        FREE(inst->ztx);
    }

    return rc;
}

void set_ziti_instance(const char *identifier, struct ziti_instance_s *inst) {
    model_map_set(&instances, identifier, inst);
}

void remove_ziti_instance(const char *identifier) {
    model_map_remove(&instances, identifier);
}

/** callback from ziti SDK when a new service becomes available to our identity */
static void on_service(ziti_context ziti_ctx, ziti_service *service, int status, void *tnlr_ctx) {
    ZITI_LOG(DEBUG, "service[%s]", service->name);
    tunneled_service_t *ts = ziti_sdk_c_on_service(ziti_ctx, service, status, tnlr_ctx);
    if (ts->intercept != NULL) {
        ZITI_LOG(INFO, "starting intercepting for service[%s]", service->name);
        protocol_t *proto;
//        STAILQ_FOREACH(proto, &ts->intercept->protocols, entries) {
//            address_t *address;
//            STAILQ_FOREACH(address, &ts->intercept->addresses, entries) {
//                port_range_t *pr;
//                STAILQ_FOREACH(pr, &ts->intercept->port_ranges, entries) {
//                    ZITI_LOG(INFO, "intercepting address[%s:%s:%s] service[%s]",
//                             proto->protocol, address->str, pr->str, service->name);
//                }
//            }
//        }

    }
    if (ts->host != NULL) {
        ZITI_LOG(INFO, "hosting server_address[%s] service[%s]", ts->host->display_address, service->name);
    }
}

static void on_ziti_event(ziti_context ztx, const ziti_event_t *event) {
    struct ziti_instance_s *instance = ziti_app_ctx(ztx);

    if (instance->ztx == NULL) {
        instance->ztx = ztx;
    }

    if (instance->ztx != ztx) {
        ZITI_LOG(ERROR, "something bad had happened: incorrect context");
    }

    // first, so that the state is current when the event reaches the embedder
    ziti_instance_apply_event(instance, event);

    const ziti_identity *identity = ziti_get_identity(ztx);
    const char *ctx_name = identity ? identity->name : instance->identifier;

    switch (event->type) {
        case ZitiContextEvent: {
            ziti_ctx_event ev = {0};
            ev.event_type = TunnelEvents.ContextEvent;
            ev.identifier = instance->identifier;
            ev.code = event->ctx.ctrl_status;
            if (event->ctx.ctrl_status == ZITI_OK || event->ctx.ctrl_status == ZITI_PARTIALLY_AUTHENTICATED) {
                ev.name = (char*)ctx_name;
                ev.version = ziti_get_controller_version(ztx)->version;
                ev.controller = (char *) ziti_get_controller(ztx);
                ZITI_LOG(INFO, "ziti_ctx[%s] connected to controller", ctx_name);
                ev.status = "OK";
                const char *ctrl = ziti_get_controller(ztx);

                struct tlsuv_url_s ctrl_url;
                if (tlsuv_parse_url(&ctrl_url, ctrl) == 0) {
                    char ctrl_hostname[HOST_NAME_MAX];
                    snprintf(ctrl_hostname, sizeof(ctrl_hostname), "%.*s", (int)ctrl_url.hostname_len, ctrl_url.hostname);
                    ziti_tunneler_exclude_route(CMD_CTX.tunnel_ctx, ctrl_hostname);
                } else {
                    ZITI_LOG(WARN, "failed to parse controller URL(%s)", ctrl);
                }

            } else {
                ZITI_LOG(WARN, "ziti_ctx controller connections failed: %s", ziti_errorstr(event->ctx.ctrl_status));
                ev.status = (char*)ziti_errorstr(event->ctx.ctrl_status);
            }
            CMD_CTX.on_event((const base_event *) &ev);
            break;
        }

        case ZitiServiceEvent: {
            ziti_service **zs;
            service_event ev = {
                    .event_type = TunnelEvents.ServiceEvent,
                    .identifier = instance->identifier,
            };

            bool send_event = false;
            if (event->service.removed != NULL) {
                ev.removed_services = event->service.removed;
                for (zs = event->service.removed; *zs != NULL; zs++) {
                    send_event = true;
                    on_service(ztx, *zs, ZITI_SERVICE_UNAVAILABLE, CMD_CTX.tunnel_ctx);
                }
            }

            if (event->service.added != NULL) {
                ev.added_services = event->service.added;
                for (zs = event->service.added; *zs != NULL; zs++) {
                    send_event = true;
                    on_service(ztx, *zs, ZITI_OK, CMD_CTX.tunnel_ctx);
                }
            }

            // need to send added/removed first because changes clobber both
            if (send_event) {
                CMD_CTX.on_event((const base_event *) &ev);
            }

            if (event->service.changed != NULL) {
                ev.added_services = event->service.changed;
                ev.removed_services = event->service.changed;
                send_event = false;
                for (zs = event->service.changed; *zs != NULL; zs++) {
                    send_event = true;
                    on_service(ztx, *zs, ZITI_OK, CMD_CTX.tunnel_ctx);
                }
                if (send_event) {
                    CMD_CTX.on_event((const base_event *) &ev);
                }
            }

            ziti_tunnel_commit_routes(CMD_CTX.tunnel_ctx);
            break;
        }

        case ZitiRouterEvent: {
            const struct ziti_router_event *rt_event = &event->router;
            router_event ev = {
                .event_type = TunnelEvents.RouterEvent,
                .identifier = instance->identifier,
                .name = rt_event->name,
                .address = rt_event->address,
                .version = rt_event->version,
            };
            switch (rt_event->status) {
                case EdgeRouterAdded:
                    ZITI_LOG(INFO, "ztx[%s] added edge router %s@%s", ctx_name, rt_event->name, rt_event->address);
                    ziti_tunneler_exclude_route(CMD_CTX.tunnel_ctx, rt_event->address);
                    ev.status = rt_status_added;
                    break;
                case EdgeRouterConnected:
                    ZITI_LOG(INFO, "ztx[%s] router %s connected", ctx_name, rt_event->name);
                    ev.status = rt_status_connected;
                    break;
                case EdgeRouterDisconnected:
                    ZITI_LOG(INFO, "ztx[%s] router %s disconnected", ctx_name, rt_event->name);
                    ev.status = rt_status_disconnected;
                    break;
                case EdgeRouterRemoved:
                    ZITI_LOG(INFO, "ztx[%s] router %s removed", ctx_name, rt_event->name);
                    ev.status = rt_status_removed;
                    break;
                default:
                    ev.status = rt_status_Unknown;
                    ZITI_LOG(INFO, "ztx[%s] router %s is unavailable", ctx_name, rt_event->name);
                    break;
            }
            CMD_CTX.on_event((const base_event *) &ev);
            break;
        }

        case ZitiAuthEvent :
            switch (event->auth.action) {
                case ziti_auth_cannot_continue: {
                    ZITI_LOG(ERROR, "ztx[%s/%s] authorization flow cannot continue: %s",
                             instance->identifier, ctx_name, event->auth.detail);
                    ziti_ctx_event ev = {
                            .event_type = TunnelEvent_ContextEvent,
                            .identifier = instance->identifier,
                            .status = event->auth.detail,
                            .code = ZITI_AUTHENTICATION_FAILED,
                            .error_code = event->auth.error_code,
                    };
                    CMD_CTX.on_event((const base_event *) &ev);
                    break;
                }
                case ziti_auth_enroll_totp: {
                    ZITI_LOG(INFO, "ztx[%s/%s] Mfa enroll event received", instance->identifier, ctx_name);
                    mfa_event ev = {0};
                    ev.event_type = TunnelEvents.MFAEvent;
                    ev.identifier = instance->identifier;
                    ev.operation = mfa_status_name(mfa_status_enrollment_required);
                    CMD_CTX.on_event((const base_event *) &ev);
                    break;
                }
                case ziti_auth_prompt_totp: {
                    ZITI_LOG(INFO, "ztx[%s/%s] Mfa auth event received", instance->identifier, ctx_name);
                    mfa_event ev = {0};
                    ev.event_type = TunnelEvents.MFAEvent;
                    ev.identifier = instance->identifier;
                    ev.operation = mfa_status_name(mfa_status_auth_challenge);
                    CMD_CTX.on_event((const base_event *) &ev);
                    break;
                }
                case ziti_auth_prompt_pin: {
                    ZITI_LOG(INFO, "ztx[%s/%s] key pin/password requested", instance->identifier, ctx_name);
                    mfa_event ev = {0};
                    ev.event_type = TunnelEvents.MFAEvent;
                    ev.identifier = instance->identifier;
                    ev.operation = mfa_status_name(mfa_status_key_pass_challenge);
                    CMD_CTX.on_event((const base_event *) &ev);
                    break;
                }
                case ziti_auth_select_external:
                case ziti_auth_login_external: {
                    ZITI_LOG(INFO, "ztx[%s/%s] ext auth event received", instance->identifier, ctx_name);
                    ext_signer_event ev = {0};
                    ev.event_type = TunnelEvents.ExtJWTEvent;
                    ev.identifier = instance->identifier;
                    ev.status = "login_with_ext_signer";

                    for (int idx = 0; event->auth.providers && event->auth.providers[idx]; idx++) {
                        ziti_jwt_signer *signer = event->auth.providers[idx];
                        jwt_provider *provider = calloc(1, sizeof(*provider));
                        provider->name = signer->name;
                        provider->issuer = signer->provider_url;
                        provider->can_cert_enroll = signer->can_cert_enroll;
                        provider->can_token_enroll = signer->can_token_enroll;
                        model_list_append(&ev.providers, provider);
                    }
                    CMD_CTX.on_event((const base_event *) &ev);
                    model_list_clear(&ev.providers, free);
                    break;
                }
                case ziti_auth_success: {
                    ZITI_LOG(INFO, "ztx[%s/%s] authorization successful: %s",
                        instance->identifier, ctx_name, event->auth.detail);
                    break;
                }
                default:
                    ZITI_LOG(WARN, "ztx[%s/%s] unsupported auth request[%d]",
                             instance->identifier, ctx_name, event->auth.action);
                    break;
            }
            break;

        case ZitiConfigEvent: {
            if (event->cfg.config) {
                char *cfg_json = ziti_config_to_json(event->cfg.config, 0, NULL);
                config_event ev = {0};
                ev.event_type = TunnelEvents.ConfigEvent;
                ev.identifier = instance->identifier;
                ev.config_json = cfg_json;
                ev.identity_name = event->cfg.identity_name;
                CMD_CTX.on_event((const base_event *) &ev);
                free(cfg_json);
            } else {
                ZITI_LOG(WARN, "unexpected config event: config is missing");
            }
            break;
        }

        case ZitiPostureStatusEvent: {
            const struct ziti_posture_status_event *pe = &event->posture_status;
            posture_status_event ev = {
                    .event_type = TunnelEvents.PostureStatusEvent,
                    .identifier = instance->identifier,
                    .query_type = pe->query_type,
                    .services = pe->services,
            };
            if (pe->query_type == ziti_posture_query_type_PC_Process ||
                pe->query_type == ziti_posture_query_type_PC_Process_Multi) {
                ev.paths = (model_string_array) pe->process.paths;
                ev.missing_paths = (model_string_array) pe->process.missing_paths;
            } else if (pe->query_type == ziti_posture_query_type_PC_MFA) {
                ev.mfa_timeout = (model_number *) &pe->mfa.timeout;
                ev.mfa_last_code_at = (model_number *) &pe->mfa.last_code_at;
                ev.mfa_expiring = (model_bool *) &pe->mfa.expiring;
            }
            CMD_CTX.on_event((const base_event *) &ev);
            break;
        }

        default:
            ZITI_LOG(WARN, "unhandled event type[%d]", event->type);

    }
}

static void load_ziti_async(uv_loop_t *loop, struct ziti_instance_s *inst) {
    tunnel_result result = {
            .success = true,
            .error = NULL,
            .code = IPC_SUCCESS,
    };

    ZITI_LOG(INFO, "attempting to load ziti instance[%s]", inst->identifier);
    if (model_map_get(&instances, inst->identifier) != NULL) {
        ZITI_LOG(WARN, "ziti context already loaded for %s", inst->identifier);
        result.success = false;
        result.error = "context already loaded";
        result.code = IPC_ERROR;
    } else {
        ZITI_LOG(INFO, "loading ziti instance[%s]", inst->identifier);
        if (ziti_context_run(inst->ztx, loop) == ZITI_OK) {
            model_map_set(&instances, inst->identifier, inst);
        } else {
            result.success = false;
            result.error = "failed to initialize ziti";
            result.code = IPC_ERROR;
        }
    }

    inst->load_cb(&result, inst->load_ctx);
    inst->load_ctx = NULL;
    inst->load_cb = NULL;

    if (!result.success) {
        free(inst->controller_url);
        free(inst);
    }
}

static void on_submit_mfa(ziti_context ztx, int status, void *ctx) {
    struct tunnel_cb_s *req = ctx;
    tunnel_result result = {0};
    if (status != ZITI_OK) {
        result.success = false;
        result.error = (char*)ziti_errorstr(status);
        result.code = IPC_ERROR;
    } else {
        result.success = true;
        result.code = IPC_SUCCESS;
    }

    // what the identity is now is in place before anyone hears of the result: they may list the identity at once
    struct ziti_instance_s *inst = ziti_app_ctx(ztx);
    if (status == ZITI_OK) {
        inst->mfa_enrolled = tnl_mfa_enrolled_enrolled;
    }

    if (req->cmd_cb) {
        req->cmd_cb(&result, req->cmd_ctx);
    }

    mfa_event *ev = calloc(1, sizeof(mfa_event));
    ev->operation = strdup(mfa_status_name(mfa_status_mfa_auth_status));
    ev->operation_type = mfa_status_mfa_auth_status;
    tunnel_status_event(TunnelEvent_MFAStatusEvent, status, ev, inst);

    if (status == ZITI_OK) {
        inst->mfa_req = NULL;
    }
    if (req->ctx){
        free(req->ctx);
    }
    free(req);
}

static void submit_mfa(ziti_context ztx, const char *code, void *ctx) {
    ziti_mfa_auth(ztx, code, on_submit_mfa, ctx);
    free((char *) code);
}

static void on_enable_mfa(ziti_context ztx, int status, ziti_mfa_enrollment *enrollment, void *ctx) {
    // send the response from enroll mfa to client
    struct tunnel_cb_s *req = ctx;
    tunnel_result result = {0};
    if (status != ZITI_OK) {
        result.success = false;
        result.error = (char*)ziti_errorstr(status);
        result.code = IPC_ERROR;
    } else {
        result.success = true;
        result.code = IPC_SUCCESS;

        tunnel_mfa_enrol_res enrol_res = {0};
        enrol_res.identifier = strdup(req->ctx);
        enrol_res.is_verified = enrollment->is_verified;
        enrol_res.provisioning_url = strdup(enrollment->provisioning_url);
        enrol_res.recovery_codes = enrollment->recovery_codes;
        size_t json_len;
        result.data = tunnel_mfa_enrol_res_to_json(&enrol_res, MODEL_JSON_COMPACT, &json_len);
        enrol_res.recovery_codes = NULL;
        free_tunnel_mfa_enrol_res(&enrol_res);
    }
    if (req->cmd_cb) {
        req->cmd_cb(&result, req->cmd_ctx);
    }

    struct ziti_instance_s *inst = ziti_app_ctx(ztx);
    mfa_event *ev = calloc(1, sizeof(mfa_event));
    ev->operation = strdup(mfa_status_name(mfa_status_enrollment_challenge));
    if (status == ZITI_OK) {
        ev->operation_type = mfa_status_enrollment_challenge;
        ev->provisioning_url = strdup(enrollment->provisioning_url);
        const char **rc = enrollment->recovery_codes;
        int size = 0;
        while (rc != NULL && *rc != NULL) {
            rc++;
            size++;
        }
        ev->recovery_codes = calloc((size + 1), sizeof(char *));
        if(enrollment->recovery_codes != NULL) {
            int idx;
            for (idx = 0; enrollment->recovery_codes[idx] != 0; idx++) {
                ev->recovery_codes[idx] = strdup(enrollment->recovery_codes[idx]);
            }
        }
    }

    tunnel_status_event(TunnelEvent_MFAStatusEvent, status, ev, inst);

    if (req->ctx) {
        free(req->ctx);
    }
    FREE(result.data);
    free(req);
}

static void enable_mfa(ziti_context ztx, void *ctx) {
    ziti_mfa_enroll(ztx, on_enable_mfa, ctx);
}

static void on_verify_mfa(ziti_context ztx, int status, void *ctx) {
// send the response from verify mfa to client
    struct tunnel_cb_s *req = ctx;
    tunnel_result result = {0};
    if (status != ZITI_OK) {
        result.success = false;
        result.error = (char*)ziti_errorstr(status);
        result.code = IPC_ERROR;
    } else {
        result.success = true;
        result.code = IPC_SUCCESS;
    }
    // what the identity is now is in place before anyone hears of the result: they may list the identity at once
    struct ziti_instance_s *inst = ziti_app_ctx(ztx);
    if (status == ZITI_OK) {
        inst->mfa_enrolled = tnl_mfa_enrolled_enrolled;
    }

    if (req->cmd_cb) {
        req->cmd_cb(&result, req->cmd_ctx);
    }

    mfa_event *ev = calloc(1, sizeof(mfa_event));
    ev->operation = strdup(mfa_status_name(mfa_status_enrollment_verification));
    ev->operation_type = mfa_status_enrollment_verification;
    tunnel_status_event(TunnelEvent_MFAStatusEvent, status, ev, inst);

    if (req->ctx) {
        free(req->ctx);
    }
    free(req);
}

static void verify_mfa(ziti_context ztx, char *code, void *ctx) {
    ziti_mfa_verify(ztx, code, on_verify_mfa, ctx);
}

static void on_remove_mfa(ziti_context ztx, int status, void *ctx) {
// send the response from verify mfa to client
    struct tunnel_cb_s *req = ctx;
    tunnel_result result = {0};
    if (status != ZITI_OK) {
        result.success = false;
        result.error = (char*)ziti_errorstr(status);
        result.code = IPC_ERROR;
    } else {
        result.success = true;
        result.code = IPC_SUCCESS;
    }
    // what the identity is now is in place before anyone hears of the result: they may list the identity at once
    struct ziti_instance_s *inst = ziti_app_ctx(ztx);
    if (status == ZITI_OK) {
        inst->mfa_enrolled = tnl_mfa_enrolled_not_enrolled;
    }

    if (req->cmd_cb) {
        req->cmd_cb(&result, req->cmd_ctx);
    }

    mfa_event *ev = calloc(1, sizeof(mfa_event));
    ev->operation = strdup(mfa_status_name(mfa_status_enrollment_remove));
    ev->operation_type = mfa_status_enrollment_remove;
    tunnel_status_event(TunnelEvent_MFAStatusEvent, status, ev, inst);

    if (req->ctx) {
        free(req->ctx);
    }
    free(req);
}

static void remove_mfa(ziti_context ztx, char *code, void *ctx) {
    ziti_mfa_remove(ztx, code, on_remove_mfa, ctx);
}

static void on_mfa_recovery_codes(ziti_context ztx, int status, const char **recovery_codes, void *ctx) {
    struct tunnel_cb_s *req = ctx;
    tunnel_result result = {0};
    if (status != ZITI_OK) {
        result.success = false;
        result.error = (char*)ziti_errorstr(status);
        result.code = IPC_ERROR;
    } else {
        result.success = true;
        result.code = IPC_SUCCESS;

        tunnel_mfa_recovery_codes mfa_recovery_codes = {0};
        mfa_recovery_codes.identifier = strdup(req->ctx);
        mfa_recovery_codes.recovery_codes = (model_string_array) recovery_codes;

        size_t json_len;
        result.data = tunnel_mfa_recovery_codes_to_json(&mfa_recovery_codes, MODEL_JSON_COMPACT, &json_len);
        mfa_recovery_codes.recovery_codes = NULL;
        free_tunnel_mfa_recovery_codes(&mfa_recovery_codes);
    }
    if (req->cmd_cb) {
        req->cmd_cb(&result, req->cmd_ctx);
    }
    if (req->ctx) {
        free(req->ctx);
    }
    FREE(result.data);
    free(req);
}

static void generate_mfa_codes(ziti_context ztx, char *code, void *ctx) {
    ziti_mfa_new_recovery_codes(ztx, code, on_mfa_recovery_codes, ctx);
}

static void get_mfa_codes(ziti_context ztx, char *code, void *ctx) {
    ziti_mfa_get_recovery_codes(ztx, code, on_mfa_recovery_codes, ctx);
}

static void on_cmd_enroll(const ziti_config *cfg, int status, const char *err_message, void *ctx) {
    struct tunnel_cb_s *req = ctx;
    char *cfg_json = cfg ? ziti_config_to_json(cfg, MODEL_JSON_COMPACT, NULL) : NULL;

    tunnel_result result = {
            .success = (status == ZITI_OK),
            .error = (char*)err_message,
            .code = status,
            .data = cfg_json,
    };

    req->cmd_cb(&result, req->cmd_ctx);
    free(cfg_json);
}

static void on_ext_auth(ziti_context ztx, const char *url, void *ctx) {
    struct tunnel_cb_s *req = ctx;
    tunnel_result result = {
            .success = true,
            .code = IPC_SUCCESS,
    };
    if (req->cmd_cb) {
        tunnel_ext_auth auth = {
                .identifier = (char*)req->ctx,
                .ext_auth_url = (char*)url,
        };
        result.data = tunnel_ext_auth_to_json(&auth, MODEL_JSON_COMPACT, NULL);

        req->cmd_cb(&result, req->cmd_ctx);
    }
    FREE(result.data);
    FREE(req->ctx);
    free(req);
}

#define CHECK(lbl, op) do{ \
int rc = (op);                  \
if (rc < 0) {              \
ZITI_LOG(ERROR, "operation[%s] failed: %d(%s) errno=%d", #op, rc, strerror(rc), errno); \
goto lbl;\
}                           \
}while(0)

static void tunnel_status_event(TunnelEvent event, int status, void *event_data, void *ctx) {

    switch(event) {
        case TunnelEvent_MFAStatusEvent:{
            mfa_event *ev = event_data;
            ev->event_type = TunnelEvents.MFAStatusEvent;
            struct ziti_instance_s *inst = ctx;
            ev->identifier = strdup(inst->identifier);
            ev->code = status;
            if (status != ZITI_OK) {
                ev->status = strdup((char*)ziti_errorstr(status));
            }
            CMD_CTX.on_event((const base_event *) ev);
            break;
        }

        case TunnelEvent_Unknown:
        default:
            ZITI_LOG(WARN, "unhandled event received: %d", event);
            break;
    }

}

static void on_sigdump(uv_signal_t *sig, int signum) {
#ifndef MAXPATHLEN
#define MAXPATHLEN 1024
#endif
    char fname[MAXPATHLEN];
    snprintf(fname, sizeof(fname), "/tmp/ziti-dump.%lu.dump", (unsigned long)uv_os_getpid());
    ZITI_LOG(INFO, "saving Ziti dump to %s", fname);
    FILE *dumpfile = fopen(fname, "a+");
    if (dumpfile == NULL) {
        ZITI_LOG(ERROR, "failed to open dump output file(%s): %d(%s)", fname, errno, strerror(errno));
        return;
    }

    uv_timeval64_t dump_time;
    uv_gettimeofday(&dump_time);

    char time_str[32];
    time_t sec = (time_t)dump_time.tv_sec;
    struct tm* start_tm = gmtime(&sec);
    strftime(time_str, sizeof(time_str), "%Y-%m-%dT%H:%M:%S", start_tm);

    CHECK(cleanup, fprintf(dumpfile, "Ziti Dump starting: %s\n", time_str));
    const char *k;
    struct ziti_instance_s *inst;
    MODEL_MAP_FOREACH(k, inst, &instances) {
        CHECK(cleanup, fprintf(dumpfile, "instance: %s\n", k));
        ziti_dump(inst->ztx, (dump_writer) fprintf, dumpfile);
    }

    CHECK(cleanup, fprintf(dumpfile, "IP Dump starting: %s\n", time_str));
    tunnel_ip_stats stats = {0};
    ziti_tunnel_get_ip_stats(&stats);
    ip_dump(&stats, (dump_writer) fprintf, dumpfile);
    free_tunnel_ip_stats(&stats);

    CHECK(cleanup, fflush(dumpfile));
    cleanup:
    fclose(dumpfile);
}

#define CHECK_UV(desc, op) do{ \
int rc = op;             \
if (rc < 0) {           \
req->err = rc;           \
req->errmsg = uv_strerror(rc); \
ZITI_LOG(ERROR, "op[" desc "] failed: %d(%s)", req->err, req->errmsg); \
goto DONE;               \
}} while(0)

IMPL_ENUM(TunnelCommand, TUNNEL_COMMANDS)

IMPL_MODEL(tunnel_command, TUNNEL_CMD)
IMPL_MODEL(tunnel_result, TUNNEL_CMD_RES)
IMPL_MODEL(tunnel_load_identity, TNL_LOAD_IDENTITY)

IMPL_MODEL(tunnel_identity_info, TNL_IDENTITY_INFO)
IMPL_MODEL(tunnel_identity_lst, TNL_IDENTITY_LIST)
IMPL_MODEL(tunnel_on_off_identity, TNL_ON_OFF_IDENTITY)
IMPL_MODEL(tunnel_ziti_dump, TNL_ZITI_DUMP)
IMPL_MODEL(tunnel_ziti_dump_result, TNL_ZITI_DUMP_RESULT)
IMPL_MODEL(tunnel_ip_dump_result, TNL_IP_DUMP_RESULT)
IMPL_MODEL(tunnel_identity_id, TNL_IDENTITY_ID)
IMPL_MODEL(tunnel_mfa_enrol_res, TNL_MFA_ENROL_RES)
IMPL_MODEL(tunnel_submit_mfa, TNL_SUBMIT_MFA)
IMPL_MODEL(tunnel_verify_mfa, TNL_VERIFY_MFA)
IMPL_MODEL(tunnel_remove_mfa, TNL_REMOVE_MFA)
IMPL_MODEL(tunnel_generate_mfa_codes, TNL_GENERATE_MFA_CODES)
IMPL_MODEL(tunnel_mfa_recovery_codes, TNL_MFA_RECOVERY_CODES)
IMPL_MODEL(tunnel_get_mfa_codes, TNL_GET_MFA_CODES)
IMPL_MODEL(tunnel_identity_metrics, TNL_IDENTITY_METRICS)
IMPL_MODEL(tunnel_status_change, TUNNEL_STATUS_CHANGE)

// ************** TUNNEL Events
IMPL_ENUM(TunnelEvent, TUNNEL_EVENTS)
IMPL_ENUM(rt_status, ROUTER_STATUS_ENUM)

IMPL_MODEL(base_event, BASE_EVENT_MODEL)
IMPL_MODEL(ziti_ctx_event, ZTX_EVENT_MODEL)
IMPL_MODEL(mfa_event, MFA_EVENT_MODEL)
IMPL_MODEL(service_event, ZTX_SVC_EVENT_MODEL)
IMPL_MODEL(config_event, CONFIG_EVENT_MODEL)
IMPL_MODEL(router_event, ROUTER_EVENT_MODEL)
IMPL_MODEL(posture_status_event, POSTURE_STATUS_EVENT_MODEL)
IMPL_MODEL(tunnel_command_inline, TUNNEL_CMD_INLINE)

IMPL_MODEL(jwt_provider, EXT_JWT_PROVIDER)
IMPL_MODEL(ext_signer_event, EXT_SIGNER_EVENT_MODEL)

