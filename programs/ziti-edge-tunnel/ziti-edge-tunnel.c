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

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uv.h"
#include "ziti/ziti.h"
#include "ziti/ziti_tunnel.h"
#include "ziti/ziti_tunnel_cbs.h"
#include <ziti/ziti_log.h>
#include <ziti/ziti_dns.h>
#include "model/events.h"
#include "identity-utils.h"
#include "instance-config.h"
#include <service-utils.h>
#include <config-utils.h>
#include "proxy-connector.h"

#ifdef HAVE_EXECINFO_H
#include <execinfo.h>
#endif

#if __APPLE__ && __MACH__
#include "netif_driver/darwin/utun.h"
#elif __linux__
#include "netif_driver/linux/tun.h"
#include "linux/diverter.h"
#ifdef ENABLE_PCAP
#include "netif_driver/linux/pcap.h"
#endif
#elif _WIN32
#include <time.h>
#include <io.h>
#include "netif_driver/windows/tun.h"
#include "netif_driver/windows/tap.h"
#ifdef ENABLE_PCAP
#include "netif_driver/windows/pcap.h"
#endif
#include "windows/windows-service.h"
#include "windows/windows-scripts.h"
#include "windows/minidump.h"

extern char* get_log_path();
#endif

#ifndef MAXIPCCOMMANDLEN
#define MAXIPCCOMMANDLEN (4096 * 4)
#endif

#ifndef MAXMESSAGELEN
#define MAXMESSAGELEN 4096
#endif

#ifndef HOST_NAME_MAX
#define HOST_NAME_MAX 254

#ifndef S_IRUSR
#define	S_IRUSR		_S_IREAD
#endif
#ifndef S_IWUSR
#define	S_IWUSR	_S_IWRITE
#endif

//functions for logging on windows
bool log_init(uv_loop_t *, int, log_writer);
void log_set_discriminator(const char *);
void ziti_log_writer(int , const char *, const char *, size_t);
char* get_log_file_name();
#include <stdint.h>
#endif

static int dns_miss_status = DNS_REFUSE;

typedef char * (*to_json_fn)(const void * msg, int flags, size_t *len);
static void scm_service_stop_event(uv_loop_t *loop, void *arg);
static bool is_host_only();
static bool is_intercept_only();
static void run_tunneler_loop(uv_loop_t* ziti_loop);
static tunneler_context initialize_tunneler(netif_driver tun, netif_driver tap, uv_loop_t* ziti_loop);

#if _WIN32
static void move_config_from_previous_windows_backup(uv_loop_t *loop);
#define LAST_CHAR_IPC_CMD '\n'
#define realpath(rel, abs) _fullpath(abs, rel, PATH_MAX)
#else
#define LAST_CHAR_IPC_CMD '\0'
#endif

struct ipc_cmd_s {
    char *cmd_data;
    int len;
    STAILQ_ENTRY(ipc_cmd_s) _next;
};

typedef STAILQ_HEAD(cmd_q, ipc_cmd_s) ipc_cmd_q;

typedef struct ipc_cmd_ctx_s {
    ipc_cmd_q ipc_cmd_queue;
    uv_mutex_t cmd_lock;
} ipc_cmd_ctx_t;

static ipc_cmd_ctx_t *ipc_cmd_ctx;

struct enroll_cb_params {
    uv_buf_t config; /* out */
};

struct cfg_instance_s {
    char *cfg;
    LIST_ENTRY(cfg_instance_s) _next;
};

// temporary list to pass info between parse and run
static LIST_HEAD(instance_list, cfg_instance_s) load_list;
// load_list is complete once this is set, until then the loader thread is still filling it
static bool identities_listed = false;
static tlsuv_connector_t *proxy_connector = NULL;
// set while the active identities' contexts are off because the user who sent the proxy signed out or switched
static bool contexts_off_for_user_proxy = false;

static ziti_enroll_opts enroll_opts;
static ziti_enroll_mode enroll_mode;
static const char *enroll_provider;
char* config_dir;
char* config_file;
bool uses_config_dir = false;

static long refresh_metrics = 5000;
static long metrics_latency = 5000;
static char *configured_cidr = NULL;
static char *configured_log_level = NULL;
static char *configured_proxy = NULL;
char *ipc_discriminator = NULL;
static bool l2_tunnel = false;
#ifdef ENABLE_PCAP
static char *pcap_iface = NULL;
#endif

//timer
static uv_timer_t metrics_timer;

// singleton
const ziti_tunnel_ctrl *CMD_CTRL;

static bool started_by_scm = false;
static bool tunnel_interrupted = false;

uv_loop_t *global_loop_ref = NULL;
tunneler_context tunneler;
static uv_mutex_t stop_mutex;
static uv_cond_t stop_cond;
IMPL_ENUM(event, EVENT_ACTIONS)

#if _WIN32
#define SOCKET_PATH "\\\\.\\pipe\\"
#elif __unix__ || unix || ( __APPLE__ && __MACH__ )
#include <grp.h>
#include <sys/un.h>
#define SOCKET_PATH "/tmp/.ziti/"
#endif
static char sockfilebase[] = "ziti-edge-tunnel.sock";
static char eventsockfilebase[] = "ziti-edge-tunnel-event.sock";
static char *sockfile;
static char *eventsockfile;

extern int start_cmd_socket(uv_loop_t *l, const char *sockfile);
extern int start_event_socket(uv_loop_t *l, const char *eventsockfile);

// creates dir when it is missing, returns 0 when the dir exists afterward
static int ensure_dir(const char *dir) {
    uv_fs_t req;
    int rc = uv_fs_mkdir(NULL, &req, dir, 0700, NULL);
    uv_fs_req_cleanup(&req);
    return rc == UV_EEXIST ? 0 : rc;
}

// tell the apps about the identity, with its MFA enrollment as the controller reports it
static void send_identity_event(tunnel_identity *id, const char *action) {
    sync_mfa_enrolled(id);
    identity_event id_event = {
            .Op = "identity",
            .Action = (char *) action,
            .Id = id,
            .Fingerprint = id->FingerPrint,
    };
    send_events_message(&id_event, (to_json_fn) identity_event_to_json, true);
}

void send_tunnel_status(char* status) {
    tunnel_status_event tnl_sts_evt = {0};
    tnl_sts_evt.Op = strdup(status);
    tnl_sts_evt.Status = get_tunnel_status();
    send_events_message(&tnl_sts_evt, (to_json_fn) tunnel_status_event_to_json, true);
    tnl_sts_evt.Status = NULL; //don't free
    free_tunnel_status_event(&tnl_sts_evt);
}

static char* addUnit(int count, char* unit) {
    char* result = calloc(MAXMESSAGELEN, sizeof(char));

    if ((count == 1) || (count == 0)) {
        snprintf(result, MAXMESSAGELEN, "%d %s", count, unit);
    } else {
        snprintf(result, MAXMESSAGELEN, "%d %ss", count, unit);
    }
    return result;
}

static char* convert_seconds_to_readable_format(int input) {
    int seconds = input % (60 * 60 * 24);
    int hours = (int)((double) seconds / 60 / 60);
    seconds = input % (60 * 60);
    int minutes = (int)((double) seconds)/ 60;
    seconds = input % 60;
    char* result = calloc(MAXMESSAGELEN, sizeof(char));
    char* hours_unit = NULL;
    char* minutes_unit = NULL;
    char* seconds_unit = NULL;

    if (hours > 0) {
        hours_unit = addUnit(hours, "hour");
        minutes_unit = addUnit(minutes, "minute");
        seconds_unit = addUnit(seconds, "second");
        snprintf(result, MAXMESSAGELEN, "%s %s %s", hours_unit, minutes_unit, seconds_unit);
    } else if (minutes > 0) {
        minutes_unit = addUnit(minutes, "minute");
        seconds_unit = addUnit(seconds, "second");
        snprintf(result, MAXMESSAGELEN, "%s %s", minutes_unit, seconds_unit);
    } else {
        seconds_unit = addUnit(seconds, "second");
        snprintf(result, MAXMESSAGELEN, "%s", seconds_unit);
    }

    if (hours_unit != NULL) {
        free(hours_unit);
    }
    if (minutes_unit != NULL) {
        free(minutes_unit);
    }
    if (seconds_unit != NULL) {
        free(seconds_unit);
    }

    return result;
}

static bool check_send_notification(tunnel_identity *tnl_id) {
    if (!tnl_id->MfaEnabled || tnl_id->MfaMinTimeout <= 0) {
        return false;
    }
    set_mfa_timeout(tnl_id);

    if (tnl_id->Notified) {
        // No need to send notification again
        return false;
    }

    if (tnl_id->MfaMinTimeoutRem > 20 * 60) {
        // No services are nearing timeout
        return false;
    } else {
        return true;
    }
}

static notification_message *create_notification_message(tunnel_identity *tnl_id) {
    notification_message *notification = calloc(1, sizeof(struct notification_message_s));
    char *Message = calloc(MAXMESSAGELEN, sizeof(char));
    if (tnl_id->MfaMaxTimeoutRem == 0) {
        snprintf(Message, MAXMESSAGELEN, "All of the services of identity %s have timed out", tnl_id->Name);
        notification->Severity = event_severity_critical;
    } else if (tnl_id->MfaMinTimeoutRem == 0) {
        snprintf(Message, MAXMESSAGELEN, "Some of the services of identity %s have timed out", tnl_id->Name);
        notification->Severity = event_severity_major;
    } else if (tnl_id->MfaMinTimeoutRem <= 20*60) {
        char* message = convert_seconds_to_readable_format((int)tnl_id->MfaMinTimeoutRem);
        snprintf(Message, MAXMESSAGELEN, "Some of the services of identity %s are timing out in %s", tnl_id->Name, message);
        free(message);
        notification->Severity = event_severity_minor;
    } else {
        // do nothing
    }
    notification->Message = Message;

    notification->IdentityName = strdup(tnl_id->Name);
    notification->Identifier = strdup(tnl_id->Identifier);
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    if(tnl_id->MfaLastUpdatedTime) {
        notification->MfaTimeDuration = now.tv_sec - tnl_id->MfaLastUpdatedTime->tv_sec;
    }
    notification->MfaMinimumTimeout = tnl_id->MfaMinTimeoutRem;
    notification->MfaMaximumTimeout = tnl_id->MfaMaxTimeoutRem;

    return notification;
}

static void broadcast_metrics(uv_timer_t *timer) {
    tunnel_metrics_event metrics_event = {0};
    metrics_event.Op = strdup("metrics");
    metrics_event.Identities = get_tunnel_identities_for_metrics();
    tunnel_identity *tnl_id;
    int idx;
    bool active_identities = false;
    if (metrics_event.Identities != NULL) {
        model_map notification_map = {0};
        for(idx = 0; metrics_event.Identities[idx]; idx++) {
            tnl_id = metrics_event.Identities[idx];
            if (tnl_id->Active && tnl_id->Loaded) {
                active_identities = true;

                tunnel_identity_id get_metrics = {
                        .identifier = tnl_id->Identifier,
                };
                size_t json_len;
                tunnel_command tnl_cmd = {
                        .command = TunnelCommand_GetMetrics,
                        .data = tunnel_identity_id_to_json(&get_metrics, MODEL_JSON_COMPACT, &json_len),
                };

                tunnel_command_inline *tnl_cmd_inline = alloc_tunnel_command_inline();
                tnl_cmd_inline->identifier = strdup(tnl_id->Identifier);
                tnl_cmd_inline->command = TunnelCommand_GetMetrics;
                send_tunnel_command_inline(&tnl_cmd, tnl_cmd_inline);
                free_tunnel_command(&tnl_cmd);

                // tnl_id is a copy without the MFA state: use the identity itself
                tunnel_identity *id = find_tunnel_identity(tnl_id->Identifier);
                if (id != NULL && refresh_mfa_needed(id)) {
                    send_identity_event(id, event_name(event_updated));
                }

                // check timeout
                if (check_send_notification(tnl_id)) {
                    notification_message *message = create_notification_message(tnl_id);
                    if (strlen(message->Message) > 0) {
                        model_map_set(&notification_map, tnl_id->Name, message);
                        tnl_id->Notified = true;
                        ZITI_LOG(INFO, "Notification Message: %s", message->Message);
                    }
                }
            }
        }
        if (model_map_size(&notification_map) > 0) {
            notification_event event = {0};
            event.Op = strdup("notification");
            notification_message_array notification_messages = calloc(model_map_size(&notification_map) + 1, sizeof(notification_message *));
            int notification_idx = 0;
            const char* key;
            notification_message *message;
            MODEL_MAP_FOREACH(key, message, &notification_map) {
                notification_messages[notification_idx++] = message;
            }
            event.Notification = notification_messages;

            send_events_message(&event, (to_json_fn) notification_event_to_json, true);
            event.Notification = NULL;
            free_notification_event(&event);
            model_map_clear(&notification_map, (_free_f) free_notification_message);
            free(notification_messages);
        }
    }

    if (active_identities)
    {
        // do not display the metrics events in the logs as this event will get called every 5 seconds
        send_events_message(&metrics_event, (to_json_fn) tunnel_metrics_event_to_json, false);
    }
    if (metrics_event.Identities) {
        for (idx = 0; metrics_event.Identities[idx]; idx++) {
            free(metrics_event.Identities[idx]);
        }
        free(metrics_event.Identities);
        metrics_event.Identities = NULL;
    }
    free_tunnel_metrics_event(&metrics_event);
}

static void start_metrics_timer(uv_loop_t *ziti_loop) {
    uv_timer_init(ziti_loop, &metrics_timer);
    uv_unref((uv_handle_t *) &metrics_timer);
    uv_timer_start(&metrics_timer, broadcast_metrics, metrics_latency, refresh_metrics);
}

const char *get_filename_ext(const char *filename) {
    const char *dot = strrchr(filename, '.');
    if(!dot || dot == filename) return "";
    return dot + 1;
}

bool ends_with(const char *str, const char *suffix) {
    if (!str || !suffix) return false;

    size_t str_len = strlen(str);
    size_t suffix_len = strlen(suffix);

    if (suffix_len > str_len) {
        return false;
    }

    return strcasecmp(str + str_len - suffix_len, suffix) == 0;
}

static void load_identities(uv_work_t *wr) {
    if (uses_config_dir) {
        uv_fs_t fs;
        int rc = uv_fs_scandir(wr->loop, &fs, config_dir, 0, NULL);
        if (rc < 0) {
            ZITI_LOG(ERROR, "failed to scan dir[%s]: %d/%s", config_dir, rc, uv_strerror(rc));
            return;
        }
        ZITI_LOG(TRACE, "scan dir %s, file count: %d", config_dir, rc);

        uv_dirent_t file;
        while (uv_fs_scandir_next(&fs, &file) == 0) {
            ZITI_LOG(TRACE, "processing file: %s %d", file.name, rc);
            if(file.type != UV_DIRENT_FILE) {
                ZITI_LOG(DEBUG, "skipping file in config dir as it's not the proper type. type: %d. file: %s", file.type, file.name);
                continue;
            }

            if (ends_with(config_file, file.name)) {
                ZITI_LOG(DEBUG, "skipping the configuration file: %s", file.name);
                continue;
            }

            const char* ext = get_filename_ext(file.name);

            // ignore back up files
            if (strcasecmp(ext, ".bak") == 0 || strcasecmp(ext, ".original") == 0 || strcasecmp(ext, "json") != 0) {
                ZITI_LOG(DEBUG, "skipping backup file: %s", file.name);
                continue;
            }

            ZITI_LOG(INFO, "loading identity file: %s", file.name);
            if (file.type == UV_DIRENT_FILE) {
                struct cfg_instance_s *inst = calloc(1, sizeof(struct cfg_instance_s));
                inst->cfg = malloc(MAXPATHLEN);
                snprintf(inst->cfg, MAXPATHLEN, "%s%c%s", config_dir, PATH_SEP, file.name);
                normalize_identifier(inst->cfg);
                create_or_get_tunnel_identity(inst->cfg, file.name);
                LIST_INSERT_HEAD(&load_list, inst, _next);
            }
        }
    }
}

static void load_id_cb(const tunnel_result *res, void *ctx) {
    struct cfg_instance_s *inst = ctx;

    if (res->success) {
        ZITI_LOG(INFO, "identity[%s] loaded", inst->cfg);
    } else {
        ZITI_LOG(ERROR, "identity[%s] failed to load: %s", inst->cfg, res->error);
    }
}

static void load_listed_identities() {
    while(!LIST_EMPTY(&load_list)) {
        struct cfg_instance_s *inst = LIST_FIRST(&load_list);
        LIST_REMOVE(inst, _next);

        create_or_get_tunnel_identity(inst->cfg, inst->cfg);

        tunnel_identity *id = find_tunnel_identity(inst->cfg);
        if(id != NULL) {
            CMD_CTRL->load_identity(NULL, inst->cfg, !id->Active, get_api_page_size(), load_id_cb, inst);
        }
    }
}

static void load_identities_complete(uv_work_t * wr, int status) {
    identities_listed = true;
    if (!waits_for_user_proxy()) {
        load_listed_identities();
    } else {
        ZITI_LOG(INFO, "identities wait for SetUserProxy");
    }

    // start even with no identities: ones added later need it too (metrics, MFA timeouts)
    start_metrics_timer(wr->loop);

    if(uses_config_dir) {
        // should be the last line in this function as it calls the mutex/lock
        save_tunnel_status_to_file();
    }
}

static void send_proxy_event(event action, const char *error) {
    proxy_event event = {
            .Op = "proxy",
            .Action = (char *) event_name(action),
            .Error = (char *) error,
    };
    send_events_message(&event, (to_json_fn) proxy_event_to_json, true);
}

static void on_user_proxy_context_switched(const tunnel_result *result, void *ctx) {
    const char *identifier = ctx;
    if (!result->success) {
        ZITI_LOG(ERROR, "identity[%s]: turning its context on or off for the user's proxy failed: %s",
                 identifier, result->error);
    }
}

// unlike an IdentityOnOff from a client, leaves Active and the saved config alone
static void set_active_contexts_enabled(bool enabled) {
    tunnel_identity_array identities = get_tunnel_identities();
    for (int idx = 0; identities[idx] != NULL; idx++) {
        const tunnel_identity *id = identities[idx];
        if (!id->Active) {
            continue;
        }
        if (CMD_CTRL->get_ziti(id->Identifier) == NULL) {
            ZITI_LOG(DEBUG, "identity[%s] has no loaded context to turn on or off for the user's proxy", id->Identifier);
            continue;
        }
        tunnel_on_off_identity on_off = {
                .identifier = (char *) id->Identifier,
                .onOff = enabled,
        };
        tunnel_command on_off_cmd = {
                .command = TunnelCommand_IdentityOnOff,
                .data = tunnel_on_off_identity_to_json(&on_off, MODEL_JSON_COMPACT, NULL),
        };
        CMD_CTRL->process(&on_off_cmd, on_user_proxy_context_switched, (void *) id->Identifier);
        free(on_off_cmd.data);
    }
    free(identities);
}

static void resume_identities_waiting_for_user_proxy(void) {
    if (identities_listed) {
        load_listed_identities();
    }
    if (contexts_off_for_user_proxy) {
        contexts_off_for_user_proxy = false;
        set_active_contexts_enabled(true);
    }
}

void connect_through_proxy(const proxy_endpoint *endpoint) {
    set_connector_proxy(proxy_connector, endpoint);
    if (get_proxy_state() == proxy_state_connected_without_proxy) {
        set_proxy_state(proxy_state_connected);
    }
    if (!waits_for_user_proxy()) {
        return;
    }
    set_proxy_state(proxy_state_connecting);
    resume_identities_waiting_for_user_proxy();
}

// with no proxy to accept a login, it is connected at once
void connect_without_proxy(void) {
    bool waited = waits_for_user_proxy();
    ZITI_LOG(INFO, "connecting to OpenZiti controller and edge routers with no proxy");
    set_connector_no_proxy(proxy_connector);
    set_user_proxy_url(NULL);
    if (get_proxy_state() != proxy_state_connected && get_proxy_state() != proxy_state_connected_without_proxy) {
        send_proxy_event(event_connected, NULL);
    }
    set_proxy_state(proxy_state_connected_without_proxy);
    if (waited) {
        resume_identities_waiting_for_user_proxy();
    }
}

// the next SetUserProxy turns the contexts back on, in connect_through_proxy
static void disable_identities_until_user_proxy(void) {
    block_connector_until_proxy(proxy_connector);
    set_user_proxy_url(NULL);
    mark_active_identities_not_loaded();
    if (!contexts_off_for_user_proxy) {
        ZITI_LOG(INFO, "disabling identities until SetUserProxy");
        set_active_contexts_enabled(false);
        contexts_off_for_user_proxy = true;
    }
}

// set only on Windows, where signing out drops the proxy login the user sent
static bool has_user_proxy_sender = false;
static uint32_t user_proxy_sender_session_id = 0;

void forget_user_proxy_sender(void) {
    has_user_proxy_sender = false;
}

void wait_for_system_proxy(void) {
    set_proxy_state(proxy_state_waiting_for_system_proxy);
    disable_identities_until_user_proxy();
    send_proxy_event(event_waiting_for_system_proxy, NULL);
}

static void wait_for_proxy_login(void) {
    set_proxy_state(proxy_state_auth_required);
    disable_identities_until_user_proxy();
    send_proxy_event(event_proxy_auth_required, NULL);
}

// a saved proxy that answers 407 waits for the next user's login, in drop_rejected_proxy
static void connect_through_saved_proxy(void) {
    proxy_endpoint endpoint;
    char proxy_err[256];
    if (parse_proxy_url(get_saved_proxy_url(), &endpoint, proxy_err, sizeof(proxy_err)) != 0) {
        ZITI_LOG(ERROR, "invalid saved proxy, waiting for SetUserProxy: %s", proxy_err);
        wait_for_proxy_login();
        return;
    }
    set_user_proxy_url(NULL);
    connect_through_proxy(&endpoint);
}

static void drop_rejected_proxy(const proxy_endpoint *proxy) {
    if (!proxy->has_auth) {
        wait_for_proxy_login();
        return;
    }
    char error[sizeof(proxy->host) + sizeof(proxy->port) + 64];
    snprintf(error, sizeof(error), "proxy %s:%s refused the login (407)", proxy->host, proxy->port);
    send_proxy_event(event_login_rejected, error);
    wait_for_proxy_login();
    set_proxy_state(proxy_state_login_rejected);
}

static void report_accepted_proxy(void) {
    if (get_proxy_state() != proxy_state_connecting) {
        return;
    }
    set_proxy_state(proxy_state_connected);
    send_proxy_event(event_connected, NULL);
}

static event rt_status_to_event(rt_status rts) {
    event e;
    switch (rts) {
        case rt_status_added:
            e = event_added;
            break;
        case rt_status_connected:
            e = event_connected;
            break;
        case rt_status_disconnected:
            e = event_disconnected;
            break;
        case rt_status_removed:
            e = event_removed;
            break;
        default:
            e = event_Unknown;
            break;
    }
    return e;
}

static void on_event(const base_event *ev) {
    tunnel_identity *id = find_tunnel_identity(ev->identifier);
    switch (ev->event_type) {
        case TunnelEvent_ContextEvent: {
            const ziti_ctx_event *zev = (ziti_ctx_event *) ev;
            ZITI_LOG(INFO, "ztx[%s] context event : status is %s", ev->identifier, zev->status);
            if (id == NULL) {
                break;
            }
            if (zev->code == ZITI_PARTIALLY_AUTHENTICATED) {
                // don't emit status events for this, because we can't correctly set NeedsExtAuth or MfaNeeded.
                ZITI_LOG(INFO, "ztx[%s] partially authenticated", ev->identifier);
                break;
            }

            // the event of a context turned off when the user's proxy was dropped does not make it loaded
            if (!waits_for_user_proxy()) {
                id->Loaded = true;
            }

            action_event controller_event = {0};
            controller_event.Op = strdup("controller");
            controller_event.Identifier = strdup(ev->identifier);
            if (id->FingerPrint) {
                controller_event.Fingerprint = strdup(id->FingerPrint);
            }

            if (zev->code == ZITI_OK) {
                id->NeedsExtAuth = false;
                // the identity is loaded: keep the controller's view of the MFA enrollment for the next start
                if (sync_mfa_enrolled(id)) {
                    save_tunnel_status_to_file();
                }
                if (zev->name) {
                    if (id->Name != NULL && strcmp(id->Name, zev->name) != 0) {
                        free((char*)id->Name);
                        id->Name = strdup(zev->name);
                    } else if (id->Name == NULL) {
                        id->Name = strdup(zev->name);
                    }
                }
                if (zev->version) {
                    if (id->ControllerVersion != NULL && strcmp(id->ControllerVersion, zev->version) != 0) {
                        free((char*)id->ControllerVersion);
                        id->ControllerVersion = strdup(zev->version);
                    } else if (id->ControllerVersion == NULL) {
                        id->ControllerVersion = strdup(zev->version);
                    }
                }
                if (zev->controller) {
                    if (id->Config != NULL && id->Config->ZtAPI != NULL && strcmp(id->Config->ZtAPI, zev->controller) != 0) {
                        free((char*)id->Config->ZtAPI);
                        id->Config->ZtAPI = strdup(zev->controller);
                    } else if (id->Config == NULL) {
                        id->Config = calloc(1, sizeof(tunnel_config));
                        id->Config->ZtAPI = strdup(zev->controller);
                    } else if (id->Config->ZtAPI == NULL) {
                        id->Config->ZtAPI = strdup(zev->controller);
                    }
                }
                controller_event.Action = strdup(event_name(event_connected));
                ZITI_LOG(DEBUG, "ztx[%s] controller connected", ev->identifier);
            } else {
                controller_event.Action = strdup(event_name(event_disconnected));
                if (zev->code == ZITI_DISABLED && contexts_off_for_user_proxy) {
                    ZITI_LOG(DEBUG, "ztx[%s] context is off until the signed-in user's proxy comes back", ev->identifier);
                } else {
                    ZITI_LOG(ERROR, "ztx[%s] failed to connect to controller due to %s", ev->identifier, zev->status);
                }
            }

            send_identity_event(id, event_name(event_added));

            send_events_message(&controller_event, (to_json_fn) action_event_to_json, true);
            free_action_event(&controller_event);
            break;
        }

        case TunnelEvent_ServiceEvent: {
            const service_event *svc_ev = (service_event *) ev;
            ZITI_LOG(VERBOSE, "=============== ztx[%s] service event ===============", ev->identifier);
            if (id == NULL) {
                break;
            }

            services_event svc_event = {
                .Op = strdup("bulkservice"),
                .Action = strdup(event_name(event_updated)),
                .Identifier = strdup(ev->identifier)
            };

            if (id->FingerPrint) {
                svc_event.Fingerprint = strdup(id->FingerPrint);
            }
            ziti_service **zs;
#if _WIN32
            model_map hostnamesToAdd = {0};
            model_map hostnamesToEdit = {0};
            model_map hostnamesToRemove = {0};
#endif
            if (svc_ev->removed_services != NULL) {
                int svc_array_length = 0;
                for (zs = svc_ev->removed_services; *zs != NULL; zs++) {
                    svc_array_length++;
                }
                svc_event.RemovedServices = calloc(svc_array_length + 1, sizeof(struct tunnel_service_s));
                for (int svc_idx = 0; svc_ev->removed_services[svc_idx]; svc_idx++) {
                    tunnel_service *svc = find_tunnel_service(id, svc_ev->removed_services[svc_idx]->id);
                    if (svc == NULL) {
                        svc = get_tunnel_service(id, svc_ev->removed_services[svc_idx]);
                    }
                    ZITI_LOG(INFO, "=============== service event (removed) - %s:%s ===============", svc->Name, svc->Id);
#if __linux__
                    diverter_remove_svc(svc, !is_intercept_only());
#endif
#if _WIN32
                    if (svc->Addresses != NULL) {
                        for (int i = 0; svc->Addresses[i]; i++) {
                            tunnel_address *addr = svc->Addresses[i];
                            if (addr->IsHost && model_map_get(&hostnamesToRemove, addr->HostName) == NULL) {
                                model_map_set(&hostnamesToRemove, addr->HostName, "TRUE");
                            }
                        }
                    }
#endif
                    svc_event.RemovedServices[svc_idx] = svc;
                }
            }

            if (svc_ev->added_services != NULL) {
                int svc_array_length = 0;
                for (zs = svc_ev->added_services; *zs != NULL; zs++) {
                    svc_array_length++;
                }
                svc_event.AddedServices = calloc(svc_array_length + 1, sizeof(tunnel_service *));
                for (int svc_idx = 0; svc_ev->added_services[svc_idx]; svc_idx++) {
                    tunnel_service *svc = get_tunnel_service(id, svc_ev->added_services[svc_idx]);
                    svc_event.AddedServices[svc_idx] = svc;
                    ZITI_LOG(INFO, "=============== service event (added) - %s:%s ===============", svc->Name, svc->Id);
#if __linux__
                    diverter_add_svc(svc, !is_intercept_only());
#endif
#if _WIN32
                    if (svc->Addresses != NULL) {
                        for (int i = 0; svc->Addresses[i]; i++) {
                            tunnel_address *addr = svc->Addresses[i];
                            bool has_dial = ziti_service_has_permission(svc_ev->added_services[svc_idx], ziti_session_type_Dial);
                            if (addr->IsHost && model_map_get(&hostnamesToAdd, addr->HostName) == NULL && has_dial) {
                                if (model_map_get(&hostnamesToRemove, addr->HostName) != NULL) {
                                    model_map_set(&hostnamesToEdit, addr->HostName, "TRUE");
                                } else {
                                    model_map_set(&hostnamesToAdd, addr->HostName, "TRUE");
                                }
                            }
                        }
                    }
#endif
                }
            }


#if _WIN32
            // remove the hostnames from hostnamesToRemove, if they are present in hostnamesToEdit
            if (model_map_size(&hostnamesToEdit) > 0) {
                model_map_iter it = model_map_iterator(&hostnamesToRemove);
                while (it != NULL) {
                    const char *key = model_map_it_key(it);
                    if (model_map_get(&hostnamesToEdit, key) != NULL) {
                        it = model_map_it_remove(it);
                    } else {
                        it = model_map_it_next(it);
                    }
                }
            }

            if ((model_map_size(&hostnamesToEdit) > 0 || model_map_size(&hostnamesToAdd) > 0 || model_map_size(&hostnamesToRemove) > 0) && !is_host_only()) {
                char* zet_id = get_zet_instance_id(ipc_discriminator);
                if (id->Active && model_map_size(&hostnamesToEdit) > 0) {
                    remove_and_add_nrpt_rules(global_loop_ref, &hostnamesToEdit, get_dns_ip(), zet_id);
                }
                if (id->Active && model_map_size(&hostnamesToAdd) > 0) {
                    add_nrpt_rules(global_loop_ref, &hostnamesToAdd, get_dns_ip(), zet_id);
                }
                if (model_map_size(&hostnamesToRemove) > 0) {
                    remove_nrpt_rules(global_loop_ref, &hostnamesToRemove, zet_id);
                }
                free(zet_id);
            }

#endif

            if (svc_ev->removed_services != NULL || svc_ev->added_services != NULL) {
                add_or_remove_services_from_tunnel(id, svc_event.AddedServices, svc_event.RemovedServices);
            }

            send_events_message(&svc_event, (to_json_fn) services_event_to_json, true);
            if (svc_event.AddedServices != NULL) {
                tunnel_service **tnl_svc_arr = svc_event.AddedServices;
                *tnl_svc_arr = NULL;
                free(tnl_svc_arr);
                svc_event.AddedServices = NULL;
            }
            free_services_event(&svc_event);

            send_identity_event(create_or_get_tunnel_identity(ev->identifier, NULL), event_name(event_updated));
            break;
        }

        case TunnelEvent_MFAEvent: {
            const mfa_event *mfa_ev = (mfa_event *) ev;
            ZITI_LOG(INFO, "ztx[%s] is requesting MFA code. Identity needs MFA", ev->identifier);
            if (id == NULL) {
                break;
            }
            mfa_status s = mfa_statuss.value_of(mfa_ev->operation);
            const char *action = mfa_ev->operation;

            // MfaEnabled is synced from the controller on context events and from the results of this
            // client's own MFA operations; a prompt only tells us that MfaNeeded is true.
            if (s == mfa_status_enrollment_required && id->MfaEnabled) {
                ZITI_LOG(WARN, "ztx[%s] enrollment requested for an identity already enrolled in MFA;"
                               " requesting a code instead", ev->identifier);
                action = mfa_statuss.name(mfa_status_auth_challenge);
            }

            set_mfa_status(ev->identifier, id->MfaEnabled, true);
            // reaching an MFA prompt/enrollment request means any previously-required external auth has already succeeded
            id->NeedsExtAuth = false;
            send_tunnel_status("status");
            mfa_status_event mfa_sts_event = {
                    .Op = "mfa",
                    .Action = (char *) action,
                    .Identifier = mfa_ev->identifier,
                    .Fingerprint = id->FingerPrint,
                    .Successful = false
            };

            send_events_message(&mfa_sts_event, (to_json_fn) mfa_status_event_to_json, true);
            break;
        }

        case TunnelEvent_MFAStatusEvent:{
            const mfa_event *mfa_ev = (mfa_event *) ev;
            ZITI_LOG(INFO, "ztx[%s] MFA Status code : %d", ev->identifier, (int)mfa_ev->code);

            mfa_status_event mfa_sts_event = {
                .Op = strdup("mfa"),
                .Action = strdup(mfa_ev->operation),
                .Identifier = strdup(mfa_ev->identifier)
            };

            if (mfa_ev->code == ZITI_OK) {
                switch (mfa_ev->operation_type) {
                    case mfa_status_mfa_auth_status:
                    case mfa_status_enrollment_verification:
                        // the time of the code comes with the MFA posture status event that follows
                        set_mfa_status(ev->identifier, true, false);

                        send_identity_event(create_or_get_tunnel_identity(ev->identifier, NULL),
                                            event_name(event_updated));
                        save_tunnel_status_to_file(); // persist the mfa change
                        break;
                    case mfa_status_enrollment_remove:
                        set_mfa_status(ev->identifier, false, false);
                        save_tunnel_status_to_file(); // persist the mfa change
                        break;
                    case mfa_status_enrollment_challenge:
                        mfa_sts_event.RecoveryCodes = mfa_ev->recovery_codes;
                        mfa_sts_event.ProvisioningUrl = strdup(mfa_ev->provisioning_url);
                        break;
                    default:
                        ZITI_LOG(WARN, "ztx[%s] MFA unknown status : %d", ev->identifier, mfa_ev->operation_type);
                }

                mfa_sts_event.Successful = true;
            } else {
                mfa_sts_event.Successful = false;
                mfa_sts_event.Error = strdup(mfa_ev->status);
            }

            if (id == NULL) {
                id = create_or_get_tunnel_identity(ev->identifier, NULL);
            }
            if (id->FingerPrint) {
                mfa_sts_event.Fingerprint = strdup(id->FingerPrint);
            }

            send_events_message(&mfa_sts_event, (to_json_fn) mfa_status_event_to_json, true);

            // an enrollment attempt that fails to authenticate means the identity is already enrolled and the
            // session is only waiting for a code. offer the code prompt so the user is not left with an
            // enrollment button that can never succeed.
            // note: operation_type is only populated on success, so match on the operation name
            if (mfa_ev->code == ZITI_AUTHENTICATION_FAILED &&
                mfa_statuss.value_of(mfa_ev->operation) == mfa_status_enrollment_challenge) {
                ZITI_LOG(WARN, "ztx[%s] MFA enrollment could not authenticate; treating identity as enrolled and"
                               " requesting a code", ev->identifier);
                set_mfa_status(ev->identifier, true, true);
                save_tunnel_status_to_file();
                send_tunnel_status("status");

                mfa_status_event mfa_auth_event = {
                        .Op = "mfa",
                        .Action = (char *) mfa_statuss.name(mfa_status_auth_challenge),
                        .Identifier = mfa_ev->identifier,
                        .Fingerprint = id->FingerPrint,
                        .Successful = false
                };
                send_events_message(&mfa_auth_event, (to_json_fn) mfa_status_event_to_json, true);
            }

            mfa_sts_event.RecoveryCodes = NULL;
            free_mfa_status_event(&mfa_sts_event);
            free_mfa_event((mfa_event *) mfa_ev);
            break;
        }

        case TunnelEvent_ConfigEvent: {
            const config_event *config_ev = (config_event *) ev;
            ZITI_LOG(INFO, "ztx[%s] Config Event", config_ev->identifier);
            if (id == NULL) {
                break;
            }

            update_identity_config(global_loop_ref, config_ev->identifier, config_ev->config_json);
            ziti_config zc;
            int rc = parse_ziti_config(&zc, config_ev->config_json, strlen(config_ev->config_json));
            if (rc < 0) {
                ZITI_LOG(ERROR, "unable to parse '%s' as ziti_config", config_ev->config_json);
                break;
            }

            id->Loaded = true;

            if (id->Config == NULL) {
                id->Config = calloc(1, sizeof(tunnel_config));
            }

            free((char *) id->Config->ZtAPI);
            id->Config->ZtAPI = zc.controller_url ? strdup(zc.controller_url) : NULL;

            // free previous controllers
            int i;
            for (i = 0; id->Config->ZtAPIs != NULL && id->Config->ZtAPIs[i] != NULL; i++) {
                free((char *) id->Config->ZtAPIs[i]);
            }
            free(id->Config->ZtAPIs);

            // copy new controllers into the identity
            size_t num_ctrls = model_list_size(&zc.controllers);
            id->Config->ZtAPIs = calloc(num_ctrls + 1, sizeof(model_string));
            i = 0;
            model_string ctrl;
            MODEL_LIST_FOREACH(ctrl, zc.controllers) {
                id->Config->ZtAPIs[i++] = strdup(ctrl);
            }

            // for now assume something was updated or else this event would not have arrived
            send_identity_event(id, event_name(event_updated));
            free_ziti_config(&zc);
            break;
        }
        case TunnelEvent_ExtJWTEvent:
            if (id != NULL){
                const ext_signer_event *ese = (const ext_signer_event *) ev;
                id->NeedsExtAuth = true;
                ZITI_LOG(INFO, "ztx[%s] ext auth: %s", id->Identifier, ese->status);
                if (model_list_size(&ese->providers) > 0) {
                    model_list_clear(&id->ExtAuthProviders, free);
                    const jwt_provider* ext_provider;
                    MODEL_LIST_FOREACH(ext_provider, ese->providers) {
                        model_list_append(&id->ExtAuthProviders, strdup(ext_provider->name));
                    }
                }
                send_identity_event(id, event_name(event_needs_ext_login));
            }
            break;
        case TunnelEvent_RouterEvent: {
            if (id != NULL) {
                const router_event *rte = (const router_event *) ev;
                ZITI_LOG(INFO, "ztx[%s] router: %s, status: %s, address: %s, version: %s, ", id->Identifier,
                    rte->name, rt_statuss.name(rte->status), rte->address ? rte->address : "", rte->version ? rte->version : "");
                tunnel_router_event tre = {
                    .Op = "router",
                    .Action = event_name(rt_status_to_event(rte->status)),
                    .Identifier = ev->identifier,
                    .Name = rte->name,
                    .Address = rte->address,
                    .Version = rte->version,
                };
                if (id->FingerPrint) {
                    tre.Fingerprint = id->FingerPrint;
                }
                send_events_message(&tre, (to_json_fn) tunnel_router_event_to_json, true);
            }
            break;
        }
        case TunnelEvent_PostureStatusEvent: {
            if (id != NULL) {
                const posture_status_event *pse = (const posture_status_event *) ev;
                ZITI_LOG(INFO, "ztx[%s] posture status: %s", id->Identifier,
                         ziti_posture_query_types.name(pse->query_type));
                if (pse->query_type == ziti_posture_query_type_PC_MFA && pse->mfa_last_code_at != NULL &&
                    set_mfa_code_status(id, *pse->mfa_last_code_at, pse->mfa_expiring && *pse->mfa_expiring)) {
                    send_identity_event(id, event_name(event_updated));
                }
                tunnel_posture_status_event tpse = {
                        .Op = "posturestatus",
                        .Action = (char *) event_name(event_updated),
                        .Identifier = ev->identifier,
                        .QueryType = (char *) ziti_posture_query_types.name(pse->query_type),
                        // ziti-tunnel-cbs only sets the fields that belong to query_type
                        .Paths = pse->paths,
                        .MissingPaths = pse->missing_paths,
                        .MfaTimeout = pse->mfa_timeout,
                        .MfaLastCodeAt = pse->mfa_last_code_at,
                        .MfaExpiring = pse->mfa_expiring,
                };
                if (id->FingerPrint) {
                    tpse.Fingerprint = id->FingerPrint;
                }
                if (pse->services != NULL) {
                    int svc_count = 0;
                    for (ziti_service **zs = pse->services; *zs != NULL; zs++) svc_count++;
                    tpse.Services = calloc(svc_count + 1, sizeof(tunnel_service *));
                    for (int svc_idx = 0; pse->services[svc_idx]; svc_idx++) {
                        tpse.Services[svc_idx] = get_tunnel_service(id, pse->services[svc_idx]);
                    }
                }
                send_events_message(&tpse, (to_json_fn) tunnel_posture_status_event_to_json, true);
                if (tpse.Services != NULL) {
                    for (int svc_idx = 0; tpse.Services[svc_idx] != NULL; svc_idx++) {
                        free_tunnel_service(tpse.Services[svc_idx]);
                        free(tpse.Services[svc_idx]);
                    }
                    free(tpse.Services);
                }
            }
            break;
        }
        case TunnelEvent_Unknown:
        default:
            ZITI_LOG(WARN, "unhandled event received: %d", ev->event_type);
            break;
    }
}

static char* normalize_host(char* hostname) {
    size_t len = strlen(hostname);
    char* hostname_new = calloc(len+2, sizeof(char));
    // add . in the beginning of the hostname
    if (hostname[len-1] == '.') {
        // remove the . from the end of the hostname
        snprintf(hostname_new, len * sizeof(char), ".%s", hostname);
    } else {
        snprintf(hostname_new, len + 2, ".%s", hostname);
    }
    return hostname_new;
}

static int run_tunnel(uv_loop_t *ziti_loop, uint32_t tun_ip, uint32_t dns_ip, const char *ip_range, const char *dns_upstream) {
    netif_driver tun, tap = NULL;
    char tun_error[64];

    // remove the host bits from the dns cidr so added routes are valid
    char dns_subnet[64];
    ziti_address dns_subnet_zaddr;
    ziti_address_from_string(&dns_subnet_zaddr, ip_range);
    struct in_addr *dns_subnet_in = (struct in_addr *)&dns_subnet_zaddr.addr.cidr.ip;
    uint32_t dns_subnet_u32 = ntohl(dns_subnet_in->s_addr) & (0xFFFFFFFFUL << (32 - dns_subnet_zaddr.addr.cidr.bits)) & 0xFFFFFFFFUL;
    ip_addr_t dns_ip4_addr = IPADDR4_INIT(htonl(dns_subnet_u32));
    snprintf(dns_subnet, sizeof(dns_subnet), "%s/%d", ipaddr_ntoa(&dns_ip4_addr), dns_subnet_zaddr.addr.cidr.bits);

#if !defined(__linux__) && !defined(_WIN32)
    // todo remove this ifdef and pass `l2_tunnel` to the tun open functions, which can fail if l2 is not possible.
    if (l2_tunnel) {
        ZITI_LOG(ERROR, "l2 tunneling is not supported on this operating system");
        return 1;
    }
#endif

#if __APPLE__ && __MACH__
    tun = utun_open(tun_error, sizeof(tun_error), ip_range);
#elif __linux__
    tun = tun_open(ziti_loop, tun_ip, dns_ip, dns_subnet, tun_error, sizeof(tun_error));
    if (tun != NULL && get_l2_enabled()) {
#ifdef ENABLE_PCAP
        const char *pcap_iface = get_pcap_ifname();
        if (pcap_iface && pcap_iface[0] != '\0') {
            ZITI_LOG(INFO, "L2 mode enabled -- opening pcap interface '%s'", pcap_iface);
            tap = ziti_pcap_open(ziti_loop, pcap_iface, tun_error, sizeof(tun_error));
            if (tap == NULL) {
                ZITI_LOG(ERROR, "failed to open pcap interface '%s': %s", pcap_iface, tun_error);
                return 1;
            }
        } else {
#endif
            ZITI_LOG(INFO, "L2 mode enabled -- opening TAP interface");
            tap = tap_open(ziti_loop, tun_error, sizeof(tun_error));
#ifdef ENABLE_PCAP
        }
#endif
    }
#elif _WIN32
    tun = tun_open(ziti_loop, tun_ip, dns_subnet, tun_error, sizeof(tun_error));
    if (tun != NULL && get_l2_enabled()) {
#ifdef ENABLE_PCAP
        const char *pcap_iface = get_pcap_ifname();
        if (pcap_iface && pcap_iface[0] != '\0') {
            ZITI_LOG(INFO, "L2 mode enabled -- opening pcap interface '%s'", pcap_iface);
            tap = ziti_pcap_open(ziti_loop, pcap_iface, tun_error, sizeof(tun_error));
            if (tap == NULL) {
                ZITI_LOG(ERROR, "failed to open pcap interface '%s': %s", pcap_iface, tun_error);
                return 1;
            }
        } else {
#endif
            ZITI_LOG(INFO, "L2 mode enabled -- opening TAP interface");
            tap = tap_open(ziti_loop, tun_ip, dns_subnet, tun_error, sizeof(tun_error));
#ifdef ENABLE_PCAP
        }
#endif
    }
#else
#error "ziti-edge-tunnel is not supported on this system"
#endif

    if (tun == NULL) {
        ZITI_LOG(ERROR, "failed to open network interface: %s", tun_error);
        return 1;
    }

#if _WIN32
    const char *tun_name = tun->get_name(tun->handle);
    char* zet_id = get_zet_instance_id(ipc_discriminator);
    bool nrpt_effective = is_nrpt_policies_effective(get_dns_ip(), zet_id);
    free(zet_id);
    if (!nrpt_effective || get_add_dns_flag()) {
        if (get_add_dns_flag()) {
            ZITI_LOG(INFO, "DNS is enabled for the TUN interface, because apply Dns flag in the config file is true");
        }
        if (!nrpt_effective && !get_add_dns_flag()) {
            ZITI_LOG(INFO, "DNS is enabled for the TUN interface, because Ziti policies test result in this client is false");
        }
        set_dns(tun, dns_ip);
        ZITI_LOG(INFO, "Setting interface metric to 5");
        update_interface_metric(ziti_loop, tun_name, 5);
    } else {
        ZITI_LOG(INFO, "Setting interface metric to 255");
        update_interface_metric(ziti_loop, tun_name, 255);
    }
    set_tun_name(tun_name); //sets the tunnel status's, tun name...
#else
    set_tun_name(tun->get_name(tun->handle)); //sets the tunnel status's, tun name...
#endif

    tunneler = initialize_tunneler(tun, tap, ziti_loop);

    ip_addr_t dns_ip4 = IPADDR4_INIT(dns_ip);
    ziti_dns_setup(tunneler, ipaddr_ntoa(&dns_ip4), ip_range);
    if (dns_upstream) {
        tunnel_upstream_dns upstream = {
                .host = dns_upstream
        };
        tunnel_upstream_dns *a[] = { &upstream, NULL};
        ziti_dns_set_upstream(ziti_loop, a);
    }
#if __linux__
    diverter_init(dns_ip4_addr.u_addr.ip4.addr, dns_subnet_zaddr.addr.cidr.bits, tun->get_name(tun->handle));
#endif
    run_tunneler_loop(ziti_loop);
    if (tun->close) {
        tun->close(tun->handle);
    }
    return 0;
}

static int run_tunnel_host_mode(uv_loop_t *ziti_loop) {
    tunneler = initialize_tunneler(NULL, NULL, ziti_loop);
    run_tunneler_loop(ziti_loop);
    return 0;
}

static int make_socket_path(uv_loop_t *loop) {

#if defined(SOCKET_PATH) && !_WIN32
#define ZITI_GRNAME "ziti"
    uv_fs_t req;
    int rc;

    // set effective group to "ziti"
    struct group *ziti_grp = getgrnam(ZITI_GRNAME);
    if (!ziti_grp) {
        ZITI_LOG(WARN, "local '%s' group not found.", ZITI_GRNAME);
        ZITI_LOG(WARN, "please create the '%s' group by running these commands:", ZITI_GRNAME);
#if __linux__
        ZITI_LOG(WARN, "sudo groupadd --system %s", ZITI_GRNAME);
        ZITI_LOG(WARN, "users can then be added to the '%s' group with:", ZITI_GRNAME);
        ZITI_LOG(WARN, "sudo usermod --append --groups %s <USER>", ZITI_GRNAME);
#elif (__APPLE__ && __MACH__)
        ZITI_LOG(WARN, "sudo dseditgroup -o create %s", ZITI_GRNAME);
        ZITI_LOG(WARN, "users can then be added to the '%s' group with:", ZITI_GRNAME);
        ZITI_LOG(WARN, "sudo dscl . -append /groups/%s GroupMembership <USER>", ZITI_GRNAME);
#endif
        return -1;
    }

    ZITI_LOG(DEBUG, "local group '%s' exists, gid=%d", ZITI_GRNAME, ziti_grp->gr_gid);
    if (setgid(ziti_grp->gr_gid) == 0) {
        ZITI_LOG(INFO, "effective group set to '%s' (gid=%d)", ziti_grp->gr_name, ziti_grp->gr_gid);
    } else {
        ZITI_LOG(WARN, "failed setting effective group to 'ziti': %s (errno=%d)", strerror(errno), errno);
        return -1;
    }

    rc = uv_fs_mkdir(loop, &req, SOCKET_PATH, S_IRWXU|S_IRGRP|S_IXGRP, NULL);
    uv_fs_req_cleanup(&req);

    if (rc == 0) {
        ZITI_LOG(DEBUG, "created socket directory %s", SOCKET_PATH);
        return 0;
    } else if (rc != UV_EEXIST) {
        ZITI_LOG(WARN, "Cannot create socket directory '%s': %s (%d)", SOCKET_PATH, uv_strerror(rc), rc);
        return -1;
    }

    // the directory already existed, check/set permissions as needed */
    bool perms_ok = true;
    rc = uv_fs_lstat(loop, &req, SOCKET_PATH, NULL);
    if (rc == 0) {
        // ensure SOCKET_PATH is a directory.
        if (!S_ISDIR(req.statbuf.st_mode)) {
            ZITI_LOG(WARN, "IPC socket path '%s' is not a directory", SOCKET_PATH);
            perms_ok = false;
            goto done;
        }
        // ensure it has correct permissions
        if (req.statbuf.st_mode & (S_IRWXO | S_IWGRP)) {
            if (chmod(SOCKET_PATH, S_IRWXU|S_IRGRP|S_IXGRP) == 0) {
                ZITI_LOG(DEBUG, "successfully set permissions of %s to 0%o", SOCKET_PATH, S_IRWXU|S_IRGRP|S_IXGRP);
            } else {
                ZITI_LOG(WARN, "failed to set permissions of %s to 0%o: %s (%d)", SOCKET_PATH, S_IRWXU|S_IRGRP|S_IXGRP, strerror(errno), errno);
                perms_ok = false;
                goto done;
            }
        }
        // ensure it has correct owner/group
        if (geteuid() != req.statbuf.st_uid || req.statbuf.st_gid != ziti_grp->gr_gid) {
            ZITI_LOG(DEBUG, "attempting to set ownership of IPC socket directory %s to %d:%d", SOCKET_PATH,
                     geteuid(), ziti_grp->gr_gid);
            if (chown(SOCKET_PATH, geteuid(), ziti_grp->gr_gid) == 0) {
                ZITI_LOG(DEBUG, "successfully set ownership of %s to %d:%d", SOCKET_PATH, geteuid(), ziti_grp->gr_gid);
            } else {
                ZITI_LOG(WARN, "failed to set ownership of %s to %d:%d: %s (errno=%d)", SOCKET_PATH, geteuid(),
                         ziti_grp->gr_gid, strerror(errno), errno);
                perms_ok = false;
                goto done;
            }
        }
    } else {
        ZITI_LOG(WARN, "lstat(%s) failed: %s (%d)", SOCKET_PATH, uv_strerror(rc), rc);
        perms_ok = false;
    }

    done:
    uv_fs_req_cleanup(&req);
    return perms_ok ? 0 : -1;

#endif

    return 0;
}

#if __linux__ || __APPLE__
static void on_exit_signal(int sig, siginfo_t *info, void *ctx) {
    ZITI_LOG(WARN, "received signal: %s", strsignal(sig));
#if __linux__
    diverter_cleanup();
#endif
    exit(1);
}

static void on_crash(int sig, siginfo_t * siginfo, void *context) {
    ZITI_LOG(ERROR, "received signal: %s", strsignal(sig));

#ifdef HAVE_EXECINFO_H
    void* stack[128];
    int count = backtrace(stack, 128);
    char **symbols = backtrace_symbols(stack, count);
    for (int i = 0; i < count; i++) {
        fprintf(stderr,   "%s\n", symbols[i]);
    }
    free(symbols);
#endif

#if __linux__
    diverter_cleanup();
#endif

    exit(1);
}

// install_crash_handlers arms the backtrace handler for every subcommand, not just `run`. A
// crash in `enroll` otherwise reports nothing beyond the shell's "Segmentation fault".
static void install_crash_handlers(void) {
    struct sigaction crash = { .sa_sigaction = on_crash };
    sigaction(SIGABRT, &crash, NULL);
    sigaction(SIGSEGV, &crash, NULL);
}

#endif

static void run_tunneler_loop(uv_loop_t* ziti_loop) {

#if _WIN32
    // set the service to running state
    scm_running_event();
#endif

#if __linux__ || __APPLE__
#define handle_sig(n, f) \
    struct sigaction sig_##n = { .sa_sigaction = f}; \
    sigaction(n, &sig_##n, NULL)\

    handle_sig(SIGINT, on_exit_signal);
    handle_sig(SIGTERM, on_exit_signal);
    handle_sig(SIGQUIT, on_exit_signal);

    // SIGABRT and SIGSEGV are armed in main() for every subcommand

#undef handle_sig

#endif

    CMD_CTRL = ziti_tunnel_init_cmd(ziti_loop, tunneler, on_event);
    // before any identity loads, so no service is hosted first
    ziti_tunnel_set_intercept_only(is_intercept_only());

    // dump files are written only on Windows, into the log dir ZDEW's feedback bundle collects. Elsewhere logs go to
    // journald or the console and the binary may sit in /usr/local/bin, so the dump travels in the response only.
#if _WIN32
    char *dump_dir = get_log_path();
    ziti_tunnel_set_dump_dir(dump_dir, ipc_discriminator);
    free(dump_dir);
#endif

    if (uses_config_dir) {
        ZITI_LOG(INFO, "Loading identity files from %s", config_dir);
    }

    uv_work_t *loader = calloc(1, sizeof(uv_work_t));
    uv_queue_work(ziti_loop, loader, load_identities, load_identities_complete);

    int rc0 = 0, rc1;
    rc0 = rc1 = make_socket_path(ziti_loop);
    if (rc0 == 0) {
        rc0 = start_cmd_socket(ziti_loop, sockfile);
        rc1 = start_event_socket(ziti_loop, eventsockfile);
    }

    if (rc0 < 0 || rc1 < 0) {
      ZITI_LOG(WARN, "One or more socket servers did not properly start.");
    }

#if _WIN32
    ipc_cmd_ctx = calloc(1, sizeof(struct ipc_cmd_ctx_s));
    STAILQ_INIT(&ipc_cmd_ctx->ipc_cmd_queue);
#endif

    if (uv_run(ziti_loop, UV_RUN_DEFAULT) != 0) {
        if (started_by_scm) {
            ZITI_LOG(INFO, "The event loop is stopped, normal shutdown complete");
        } else if (tunnel_interrupted) {
            ZITI_LOG(INFO, "============================ tunnel interrupted ==================================");
        } else {
            ZITI_LOG(ERROR, "failed to run event loop");
            exit(1);
        }
    }

    free(tunneler);
}

static tunneler_context initialize_tunneler(netif_driver tun, netif_driver tap, uv_loop_t* ziti_loop) {

    tunneler_sdk_options tunneler_opts = {
            .l3_netif_driver = tun,
            .l2_netif_driver = tap,
            .ziti_dial = ziti_sdk_c_dial,
            .ziti_close = ziti_sdk_c_close,
            .ziti_close_write = ziti_sdk_c_close_write,
            .ziti_write = ziti_sdk_c_write,
            .ziti_host = ziti_sdk_c_host
    };

    if (is_host_only()) {
        return ziti_tunneler_init_host_only(&tunneler_opts, ziti_loop);
    } else {
        return ziti_tunneler_init(&tunneler_opts, ziti_loop);
    }
}

#define COMMAND_LINE_IMPLEMENTATION
#include <commandline.h>
#include <getopt.h>

#define CHECK_COMMAND_ERRORS(errors) \
    do { \
        if (errors > 0) { \
            commandline_help(stderr); \
            exit(EXIT_FAILURE); \
        } \
    } while (0)


static CommandLine main_cmd;
static void usage(int argc, char *argv[]) {
    if (argc == 0) {
        commandline_print_usage(&main_cmd, stdout);
        return;
    }

    if (strcmp(argv[0], "help") == 0) {
        printf("seriously? you need help\n");
        return;
    }
    char *help_args[] = {
            "ziti-edge-tunnel",
            argv[0],
            "-h"
    };
    commandline_run(&main_cmd, 3, help_args);
}

static struct option run_options[] = {
        { "identity", required_argument, NULL, 'i' },
        { "identity-dir", required_argument, NULL, 'I'},
        { "verbose", required_argument, NULL, 'v'},
        { "refresh", required_argument, NULL, 'r'},
        { "dns-ip-range", required_argument, NULL, 'd'},
        { "dns-upstream", required_argument, NULL, 'u'},
        { "proxy", required_argument, NULL, 'x' },
        { "l2", no_argument, NULL, '2' },
#ifdef ENABLE_PCAP
        { "pcap-iface", required_argument, NULL, 'N' },
#endif
#if __linux__
        { "diverter", required_argument, NULL, 'D' },
        { "diverter-fw", required_argument, NULL, 'f' },
#endif
};

static struct option run_host_options[] = {
        { "identity", required_argument, NULL, 'i' },
        { "identity-dir", required_argument, NULL, 'I'},
        { "verbose", required_argument, NULL, 'v'},
        { "refresh", required_argument, NULL, 'r'},
        { "proxy", required_argument, NULL, 'x' },
};

#ifndef DEFAULT_DNS_CIDR
#define DEFAULT_DNS_CIDR "100.64.0.1/10"
#endif
static const char* dns_upstream = NULL;
// run-host only hosts and run-intercept never hosts, for the whole run. run follows the saved choice, which IPC
// set_intercept_only switches
static enum {
    RUN_MODE_DEFAULT,
    RUN_MODE_HOST,
    RUN_MODE_INTERCEPT,
} run_mode = RUN_MODE_DEFAULT;

#include "tlsuv/http.h"

typedef struct {
    const char *name;
    const char *url;
} environment_proxy_setting;

// in the order tlsuv's global connector reads them; name and url are NULL when neither is set
static environment_proxy_setting environment_proxy() {
    environment_proxy_setting setting = {NULL, NULL};
    const char *url = getenv("HTTP_PROXY");
    if (url != NULL) {
        setting.name = "HTTP_PROXY";
        setting.url = url;
        return setting;
    }
    url = getenv("http_proxy");
    if (url != NULL) {
        setting.name = "http_proxy";
        setting.url = url;
    }
    return setting;
}

static int init_proxy_connector(const char *url) {
    if (url == NULL) url = environment_proxy().url;
    if (url == NULL) {
        ZITI_LOG(DEBUG, "proxy_url not set");
        return 0;
    }

    proxy_endpoint endpoint;
    char proxy_err[256];
    if (parse_proxy_url(url, &endpoint, proxy_err, sizeof(proxy_err)) != 0) {
        ZITI_LOG(ERROR, "invalid proxy: %s", proxy_err);
        return -1;
    }

    tlsuv_connector_t *proxy = tlsuv_new_proxy_connector(tlsuv_PROXY_HTTP, endpoint.host, endpoint.port);
    if (endpoint.has_auth) {
        proxy->set_auth(proxy, tlsuv_PROXY_BASIC, endpoint.user, endpoint.passwd);
    }
    ZITI_LOG(INFO, "connecting to OpenZiti controller and edge routers through proxy '%s:%s'", endpoint.host, endpoint.port);
    tlsuv_set_global_connector(proxy);

    return 0;
}

// a saved manual proxy that answers 407 makes the run wait for SetUserProxy, in drop_rejected_proxy
static int install_saved_proxy_connector() {
    const char *url = get_saved_proxy_url();
    proxy_endpoint endpoint;
    if (url != NULL) {
        char proxy_err[256];
        if (parse_proxy_url(url, &endpoint, proxy_err, sizeof(proxy_err)) != 0) {
            ZITI_LOG(ERROR, "invalid saved proxy: %s", proxy_err);
            return -1;
        }
    }
    // tlsuv hands out its direct connector only as the global connector
    tlsuv_set_global_connector(NULL);
    const tlsuv_connector_t *direct = tlsuv_global_connector();
    proxy_connector = new_proxy_connector(direct, report_accepted_proxy, drop_rejected_proxy);
    tlsuv_set_global_connector(proxy_connector);
    proxy_mode mode = get_saved_proxy_mode();
    if (mode == proxy_mode_Unknown) {
        set_connector_no_proxy(proxy_connector);
    } else if (mode == proxy_mode_manual && url != NULL) {
        set_connector_proxy(proxy_connector, &endpoint);
        set_proxy_state(proxy_state_connecting);
    } else if (mode == proxy_mode_system && url == NULL) {
        ZITI_LOG(INFO, "Proxy is set to system, waiting for SetUserProxy");
        set_proxy_state(proxy_state_waiting_for_system_proxy);
        mark_active_identities_not_loaded();
    } else {
        ZITI_LOG(ERROR, "invalid saved proxy in %s mode: manual mode needs a Url, and system mode takes none",
                 proxy_modes.name(mode));
        return -1;
    }
    return 0;
}

static int run_opts(int argc, char *argv[]) {
    int c, option_index, errors = 0;
    optind = 0;
    bool identity_provided = false;

#if __linux__
#define DIVERTER_SHORT_OPTS "D:f:"
#else
#define DIVERTER_SHORT_OPTS ""
#endif
#ifdef ENABLE_PCAP
#define PCAP_SHORT_OPTS "N:"
#else
#define PCAP_SHORT_OPTS ""
#endif
    while ((c = getopt_long(argc, argv, "i:I:v:r:d:u:x:2"PCAP_SHORT_OPTS""DIVERTER_SHORT_OPTS,
                            run_options, &option_index)) != -1) {
        switch (c) {
#if __linux__
            case 'D':
                diverter = true;
                diverter_if = optarg;
                break;
            case 'f':
                diverter = true;
                firewall = true;
                diverter_if = optarg;
                break;
#endif
            case 'i': {
                struct cfg_instance_s *inst = calloc(1, sizeof(struct cfg_instance_s));
                inst->cfg = strdup(optarg);
                LIST_INSERT_HEAD(&load_list, inst, _next);
                identity_provided = true;
                break;
            }
            case 'I': {
                if (config_dir) {
                    fprintf(stderr, "Only one config dir allowed, multiple specified\n");
                    errors++;
                    break;
                }
                int rc = ensure_dir(optarg);
                if (rc != 0) {
                    fprintf(stderr, "Could not create config dir %s: %s\n", optarg, uv_strerror(rc));
                    errors++;
                    break;
                }
                config_dir = resolve_directory(optarg);
                identity_provided = true;
                uses_config_dir = true;
                break;
            }
            case 'v':
                configured_log_level = optarg;
                break;
            case 'r': {
                unsigned long interval = strtoul(optarg, NULL, 10);
                ziti_set_refresh_interval(interval);
                break;
            }
            case 'd': // ip range
                configured_cidr = optarg;
                break;
            case 'u':
                dns_upstream = optarg;
                break;
            case 'x':
                configured_proxy = optarg;
                break;
            case '2':
                l2_tunnel = true;
                break;
#ifdef ENABLE_PCAP
            case 'N':
                pcap_iface = optarg;
                l2_tunnel = true;
                break;
#endif
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    if (!identity_provided) {
        fprintf(stderr, "at least one -i or -I required\n");
        errors++;
    }

    CHECK_COMMAND_ERRORS(errors);

    fprintf(stderr, "About to run tunnel service... %s\n", main_cmd.name);
    ziti_set_app_info("ziti-edge-tunnel", ziti_tunneler_version());

    return optind;
}

static int run_host_opts(int argc, char *argv[]) {
    int c, option_index, errors = 0;
    optind = 0;
    bool identity_provided = false;

    while ((c = getopt_long(argc, argv, "i:I:v:r:x:",
                            run_host_options, &option_index)) != -1) {
        switch (c) {
            case 'i': {
                struct cfg_instance_s *inst = calloc(1, sizeof(struct cfg_instance_s));
                inst->cfg = strdup(optarg);
                LIST_INSERT_HEAD(&load_list, inst, _next);
                identity_provided = true;
                break;
            }
            case 'I': {
                if (config_dir) {
                    fprintf(stderr, "Only one config dir allowed, multiple specified\n");
                    errors++;
                    break;
                }
                int rc = ensure_dir(optarg);
                if (rc != 0) {
                    fprintf(stderr, "Could not create config dir %s: %s\n", optarg, uv_strerror(rc));
                    errors++;
                    break;
                }
                config_dir = resolve_directory(optarg);
                identity_provided = true;
                uses_config_dir = true;
                break;
            }
            case 'v':
                configured_log_level = optarg;
                break;
            case 'r': {
                unsigned long interval = strtoul(optarg, NULL, 10);
                ziti_set_refresh_interval(interval);
                break;
            }
            case 'x':
                configured_proxy = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    if (!identity_provided) {
        fprintf(stderr, "at least one -i or -I required\n");
        errors++;
    }

    CHECK_COMMAND_ERRORS(errors);

    fprintf(stderr, "About to run tunnel service that hosts services... %s\n", main_cmd.name);
    ziti_set_app_info("ziti-edge-tunnel", ziti_tunneler_version());

    run_mode = RUN_MODE_HOST;
    return optind;
}

static int run_intercept_opts(int argc, char *argv[]) {
    int rc = run_opts(argc, argv);
    run_mode = RUN_MODE_INTERCEPT;
    return rc;
}

void dns_set_miss_status(int status) {
    dns_miss_status = status;
}

static int dns_fallback(const char *name, void *ctx, struct in_addr* addr) {
    return dns_miss_status;
}

#if _WIN32
static void interrupt_handler(int sig) {
    ZITI_LOG(WARN,"Received signal to interrupt");
    tunnel_interrupted = true;
    ziti_tunnel_async_send(tunneler, scm_service_stop_event, "interrupted");
}
#endif

size_t find_other_zets(model_list *ipcs, const char *ipc_prefix) {
    uv_fs_t fs;
    int rc = uv_fs_scandir(uv_default_loop(), &fs, SOCKET_PATH, 0, NULL);
    if (rc < 0) {
        ZITI_LOG(DEBUG, "failed to scan for other ziti-edge-tunnels at [%s]: %d/%s", SOCKET_PATH, rc, uv_strerror(rc));
        return 0;
    }
    size_t prefix_len = strlen(ipc_prefix);
    uv_dirent_t file;
    while (uv_fs_scandir_next(&fs, &file) == 0) {
        if (strncmp(file.name, ipc_prefix, prefix_len) != 0) continue;
#if !_WIN32
        // Unix socket files outlive their process; skip names whose socket is
        // no longer accepting connections.
        char probe_path[PATH_MAX];
        snprintf(probe_path, sizeof(probe_path), "%s%s", SOCKET_PATH, file.name);
        struct sockaddr_un addr = { .sun_family = AF_UNIX };
        strncpy(addr.sun_path, probe_path, sizeof(addr.sun_path) - 1);
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        bool live = (s >= 0) && connect(s, (const struct sockaddr *) &addr, sizeof(addr)) == 0;
        if (s >= 0) close(s);
        if (!live) {
            ZITI_LOG(DEBUG, "ignoring stale socket: %s", probe_path);
            continue;
        }
#endif
        model_list_append(ipcs, strdup(file.name));
    }
    uv_fs_req_cleanup(&fs);
    return model_list_size(ipcs);
}

// Decide whether and what IPC discriminator to apply, based on the set of
// already-running ziti-edge-tunnel IPC sockets. Sets/clears the global
// `ipc_discriminator`. Must run before log_init so the log filename can
// embed the discriminator. Returns true when a discriminator is in effect.
static bool apply_ipc_discriminator(model_list *existing_ipcs) {
    bool default_pipe_taken = false;
    const char *sn;
    MODEL_LIST_FOREACH(sn, *existing_ipcs) {
        if (strcmp(sn, sockfilebase) == 0) {
            default_pipe_taken = true;
            break;
        }
    }
    // Auto-apply a PID discriminator only when the default pipe is taken.
    // Another instance running with -P <name> does not collide with the
    // default path, so a fresh default can still use the default pipe.
    bool use_discriminator = !started_by_scm && (default_pipe_taken || ipc_discriminator != NULL);
    if (use_discriminator && ipc_discriminator == NULL) {
        const int pid = getpid();
        ipc_discriminator = calloc(10, sizeof(char));
        snprintf(ipc_discriminator, 10, "%d", pid);
    } else if (!use_discriminator) {
        ipc_discriminator = NULL;
    }
    return use_discriminator;
}

static void configure_ipc(bool automatic_ipc_discriminator, bool use_discriminator) {
    if (ipc_discriminator == NULL && automatic_ipc_discriminator && use_discriminator) {
        const int pid = getpid();
        ipc_discriminator = calloc(10, sizeof(char));
        snprintf(ipc_discriminator, 10, "%d", pid);
    }

    const size_t socket_path_len = strlen(SOCKET_PATH);
    const size_t ipc_discriminator_len = ipc_discriminator != NULL ? strlen(ipc_discriminator) : 0;
    const size_t sockfilebase_len = strlen(sockfilebase);
    const size_t eventsockfilebase_len = strlen(eventsockfilebase);

    sockfile = calloc(socket_path_len + sockfilebase_len + ipc_discriminator_len + 2, sizeof(char));
    eventsockfile = calloc(socket_path_len + eventsockfilebase_len + ipc_discriminator_len + 2, sizeof(char));

    if (use_discriminator) {
        sprintf(sockfile, "%s%s.%s", SOCKET_PATH, sockfilebase, ipc_discriminator);
        sprintf(eventsockfile, "%s%s.%s", SOCKET_PATH, eventsockfilebase, ipc_discriminator);
    } else {
        ipc_discriminator = NULL;
        sprintf(sockfile, "%s%s", SOCKET_PATH, sockfilebase);
        sprintf(eventsockfile, "%s%s", SOCKET_PATH, eventsockfilebase);
    }
    if (automatic_ipc_discriminator) {
        ZITI_LOG(INFO, use_discriminator ?
            "multiple ziti-edge-tunnels are running. applying ipc discriminator" :
            "using default paths for IPC");
        ZITI_LOG(INFO, "ipc command path: %s", sockfile);
        ZITI_LOG(INFO, "ipc events  path: %s", eventsockfile);
    }
}

static void run(int argc, char *argv[]) {
    uv_cond_init(&stop_cond);
    uv_mutex_init(&stop_mutex);

    initialize_instance_config();

    //set log level in precedence: command line flag (-v/--verbose) -> env var (ZITI_LOG) -> config file
    int log_level = get_log_level(configured_log_level);
    log_writer log_fn = NULL;

    // Decide on the IPC discriminator BEFORE log_init so the log filename can
    // include it. find_other_zets only logs at DEBUG on failure, so the pre-log
    // scan is safe.
    model_list ipc_list = {0};
    size_t other_zets = find_other_zets(&ipc_list, sockfilebase);
    bool use_discriminator = apply_ipc_discriminator(&ipc_list);

#if _WIN32
    signal(SIGINT, interrupt_handler);
    log_set_discriminator(ipc_discriminator);
    log_init(global_loop_ref, log_level, ziti_log_writer); // level from config file set below
    log_fn = ziti_log_writer;
#else
    ziti_log_init(global_loop_ref, log_level, log_fn);
#endif

#if _WIN32
    {
        // Remove NRPT rules from dead instances only; preserve rules owned by running instances.
        size_t base_len = strlen(sockfilebase);
        const char **running_ids = calloc(other_zets + 1, sizeof(char *));
        size_t n = 0;
        const char *sock_name;
        MODEL_LIST_FOREACH(sock_name, ipc_list) {
            char *disc = (strlen(sock_name) > base_len && sock_name[base_len] == '.')
                         ? strdup(sock_name + base_len + 1) : NULL;
            if (disc != NULL && !is_valid_discriminator(disc)) {
                ZITI_LOG(WARN, "ignoring pipe with unsupported characters: %s", sock_name);
            } else {
                running_ids[n++] = get_zet_instance_id(disc);
            }
            free(disc);
        }
        if (n > 0) {
            ZITI_LOG(INFO, "preserving NRPT rules for %zd running instance(s); removing orphaned rules", n);
        } else {
            ZITI_LOG(INFO, "no other instances running; removing all orphaned NRPT rules");
        }
        remove_orphaned_nrpt_rules(running_ids, n);
        for (size_t i = 0; i < n; i++) free((char *)running_ids[i]);
        free(running_ids);
    }
#endif

    configure_ipc(true, use_discriminator);
    model_list_clear(&ipc_list, free);

    // generate tunnel status instance and save active state and start time
    if (config_dir != NULL) {
        if (config_file == NULL) {
            config_file = calloc(PATH_MAX + 1, sizeof(char));
        }
        snprintf(config_file, PATH_MAX - 1, "%s%c%s", config_dir, PATH_SEP, "config.json");
        normalize_identifier(config_file);

#if _WIN32
        // must run before the config load or the recovered config is never read
        move_config_from_previous_windows_backup(global_loop_ref);
#endif
        load_tunnel_status_from_file(config_file);
        if (config_dir) {
            set_config_dir(config_dir);
        }
    }

    uint32_t tun_ip;
    uint32_t dns_ip;

    if (!is_host_only()) {
        if (configured_cidr == NULL) {
            //allow the -d flag to override anything in the config
            char *ip_range_temp = get_ip_range_from_config();
            if (ip_range_temp != NULL) {
                configured_cidr = ip_range_temp;
            } else {
                configured_cidr = strdup(DEFAULT_DNS_CIDR);
            }
        }

        uint32_t ip[4];
        int bits;
        int rc = sscanf(configured_cidr, "%d.%d.%d.%d/%d", &ip[0], &ip[1], &ip[2], &ip[3], &bits);
        if (rc != 5) {
            ZITI_LOG(ERROR, "Invalid IP range specification: n.n.n.n/m format is expected");
            exit(EXIT_FAILURE);
        }

        uint32_t mask = 0;
        for (int i = 0; i < 4; i++) {
            mask <<= 8U;
            mask |= (ip[i] & 0xFFU);
        }

        tun_ip = htonl(mask);
        dns_ip = htonl(mask + 1);

        // set ip info into instance
        set_ip_info(dns_ip, tun_ip, bits);
    }
#if __unix__ || __unix
    // prevent termination when running under valgrind
    // client forcefully closing connection results in SIGPIPE
    // which causes valgrind to freak out
    signal(SIGPIPE, SIG_IGN);
#endif

    // set the service version in instance
    set_service_version();
    
    char openssl_conf[PATH_MAX];
    const char *openssl_conf_env = getenv("OPENSSL_CONF");
    char *openssl_conf_found_by = NULL;
    if (openssl_conf_env == NULL) {
        openssl_conf_found_by = "default location";
        size_t size = sizeof(openssl_conf);

        if (uv_exepath(openssl_conf, &size) == 0) {
            openssl_conf[size] = '\0';

            char *last_sep = strrchr(openssl_conf, PATH_SEP);
            if (last_sep) {
                *(last_sep + 1) = '\0';
            }

            const char *ossl_conf_file_name = "openssl.cnf";
            if (strlen(openssl_conf) + strlen(ossl_conf_file_name) < sizeof(openssl_conf)) {
                strcat(openssl_conf, ossl_conf_file_name);
            } else {
                ZITI_LOG(ERROR,"Resolved path to openssl.cnf is too long");
                exit(1);
            }
        }
    } else {
        openssl_conf_found_by = "environment variable";
        strncpy(openssl_conf, openssl_conf_env, sizeof(openssl_conf) - 1);
    }

    char *openssl_conf_resolved = NULL;
    uv_fs_t req;
    if (uv_fs_realpath(NULL, &req, openssl_conf, NULL) == 0) {
        openssl_conf_resolved = strdup(req.ptr);
        tlsuv_set_config_path(openssl_conf_resolved);
    }
    uv_fs_req_cleanup(&req);

#if _WIN32
    uv_timeval64_t dump_time;
    uv_gettimeofday(&dump_time);
    char time_str[32];
    struct tm* start_tm = gmtime(&dump_time.tv_sec);
    strftime(time_str, sizeof(time_str), "%Y-%m-%dT%H:%M:%S", start_tm);

    start_tm = localtime(&dump_time.tv_sec);
    char time_val[32];
    strftime(time_val, sizeof(time_val), "%a %b %d %Y, %X %p", start_tm);
    ZITI_LOG(INFO,"============================ service begins ================================");
    ZITI_LOG(INFO,"Logger initialization");
    if(config_file != NULL) {
        ZITI_LOG(INFO, "	- config file      : %s", config_file);
    }
    ZITI_LOG(INFO,"	- initialized at   : %s (local time), %s (UTC)", time_val, time_str);
    ZITI_LOG(INFO,"	- log file location: %s", get_log_file_name());
    char *csdk_version = "" to_str(ZITI_VERSION) ":" to_str(ZITI_BRANCH) "@" to_str(ZITI_COMMIT);
    ZITI_LOG(INFO,"	- C SDK Version    : %s", csdk_version);
    ZITI_LOG(INFO,"	- Tunneler SDK     : %s", ziti_tunneler_version());
    if(ipc_discriminator != NULL) {
        ZITI_LOG(INFO,"	- IPC socket       : %s", sockfile);
    }
    if(openssl_conf_resolved != NULL) {
        ZITI_LOG(INFO, "	- openssl config   : configured using %s found by %s", openssl_conf_resolved, openssl_conf_found_by);
    }
    ZITI_LOG(INFO,"============================================================================");

    ZITI_LOG(DEBUG, "granting se_debug privilege to current process to allow access to privileged processes during posture checks");
    //ensure this process has the necessary access token to get the full path of privileged processes
    if (!scm_grant_se_debug()){
        ZITI_LOG(WARN, "could not set se debug access token on process. if process posture checks seem inconsistent this may be why");
    }
#endif
    free(openssl_conf_resolved);

    if (configured_log_level == NULL) {
        // set log level from instance/config, if NULL is returned, the default log level will be used
        const char *log_lvl = get_log_level_label();
        if (log_lvl != NULL) {
            ziti_log_set_level_by_label(log_lvl);
        }
    }
    ziti_tunnel_set_log_level(ziti_log_level(NULL, NULL));
    // seed a fresh config with the default level, never the ephemeral -v/ZITI_LOG level
    if (get_log_level_label() == NULL) {
        set_log_level("info");
    }
    ziti_tunnel_set_logger(ziti_logger);

    // prioritize command line flags, but respect config file values.
    if (l2_tunnel) {
        set_l2_enabled(l2_tunnel);
    }
    // run-host and run-intercept fix the mode for the run, and keep the saved choice for a run that shares the
    // config dir
    switch (run_mode) {
        case RUN_MODE_HOST:
            if (get_saved_intercept_only()) {
                ZITI_LOG(WARN, "run-host ignores the saved intercept-only");
            }
            set_intercept_only(false);
            break;
        case RUN_MODE_INTERCEPT:
            set_intercept_only(true);
            break;
        default:
            set_intercept_only(get_saved_intercept_only());
            break;
    }
#ifdef ENABLE_PCAP
    if (pcap_iface) {
        set_pcap_ifname(pcap_iface);
    }
#endif

    const char *proxy_override_source = NULL;
    const char *proxy_override_url = NULL;
    if (configured_proxy != NULL) {
        proxy_override_source = "-x";
        proxy_override_url = configured_proxy;
    } else {
        environment_proxy_setting environment_setting = environment_proxy();
        proxy_override_source = environment_setting.name;
        proxy_override_url = environment_setting.url;
    }
    set_proxy_override(proxy_override_source, proxy_override_url);
    if (proxy_override_source != NULL) {
        if (get_saved_proxy_mode() != proxy_mode_Unknown) {
            ZITI_LOG(WARN, "%s overrides the saved proxy", proxy_override_source);
        }
        if (init_proxy_connector(proxy_override_url) != 0) {
            exit(1);
        }
    } else if (install_saved_proxy_connector() != 0) {
        exit(1);
    }

    int rc;
    if (is_host_only()) {
        rc = run_tunnel_host_mode(global_loop_ref);
    } else {
        rc = run_tunnel(global_loop_ref, tun_ip, dns_ip, configured_cidr, dns_upstream);
    }
    exit(rc);
}

static int verbose_version;
static struct option version_options[] = {
        { "verbose", no_argument, NULL, 'v'},
};
static int version_opts(int argc, char *argv[]) {
    int c, option_index, errors = 0;
    optind = 0;

    while ((c = getopt_long(argc, argv, "v",
                            version_options, &option_index)) != -1) {
        switch (c) {
            case 'v':
                verbose_version = 1;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    return optind;
}

static void version() {
    if (verbose_version) {
        tls_context *tls = default_tls_context();
        printf("ziti-tunneler: %s\n"
               "ziti-sdk:      %s\n"
               "tlsuv:         %s[%s]\n",
               ziti_tunneler_version(), ziti_get_version()->version, tlsuv_version(), tls->version());
        tls->free_ctx(tls);
    } else {
        printf("%s\n", ziti_tunneler_version());
    }
}

static int parse_enroll_opts(int argc, char *argv[]) {
    static struct option opts[] = {
        {"url", required_argument, NULL, 'u'},
        { "jwt", required_argument, NULL, 'j'},
        { "identity", required_argument, NULL, 'i'},
        { "use-keychain", no_argument, NULL, 'K' },
        { "key", required_argument, NULL, 'k'},
        { "cert", required_argument, NULL, 'c'},
        { "name", required_argument, NULL, 'n'},
        { "enroll-to", required_argument, NULL, 'E'},
        { "provider", required_argument, NULL, 'p'},
        { "proxy", required_argument, NULL, 'x' },
    };
    int c, option_index, errors = 0;
    const char *proxy_arg = NULL;
    enroll_mode = ziti_enroll_none;
    enroll_provider = NULL;
    optind = 0;

    while ((c = getopt_long(argc, argv, "j:i:Kk:c:n:p:x:u:E:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'u':
                enroll_opts.url = optarg;
                break;
            case 'j':
                enroll_opts.token = optarg;
                break;
            case 'K':
                enroll_opts.use_keychain = true;
                break;
            case 'k': {
                uv_fs_t req = {};
                if (uv_fs_stat(NULL, &req, optarg, NULL) == 0
#if defined(S_ISREG)
                    && (S_ISREG(req.statbuf.st_mode)
#if defined(S_ISLNK)
                    || S_ISLNK(req.statbuf.st_mode)
#endif
                                           )
#endif
                        ) {
                    enroll_opts.key = realpath(optarg, NULL);
                } else {
                    // may be key ref (keychain/pkcs11)
                    enroll_opts.key = optarg;
                }
                uv_fs_req_cleanup(&req);
                break;
            }
            case 'c':
                enroll_opts.cert = realpath(optarg, NULL);
                break;
            case 'n':
                enroll_opts.name = optarg;
                break;
            case 'E':
                if (strcmp(optarg, "none") == 0) {
                    enroll_mode = ziti_enroll_none;
                } else if (strcmp(optarg, "cert") == 0) {
                    enroll_mode = ziti_enroll_cert;
                } else if (strcmp(optarg, "token") == 0) {
                    enroll_mode = ziti_enroll_token;
                } else {
                    fprintf(stderr, "unknown --enroll-to value: %s (expected none, cert, or token)\n", optarg);
                    errors++;
                }
                break;
            case 'p':
                enroll_provider = optarg;
                break;
            case 'i':
                config_file = optarg;
                break;
            case 'x':
                proxy_arg = optarg;
                break;
            case 'v':
                configured_log_level = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    if (init_proxy_connector(proxy_arg) != 0) {
        errors++;
    }

    if (enroll_opts.token == NULL && enroll_opts.url == NULL) {
        fprintf(stderr, "enrollment token option(-j|--jwt) or controller URL(-u|--url) is required\n");
        errors++;
    }

    if (config_file == NULL) {
        fprintf(stderr, "output file option(-i|--identity) is required\n");
        errors++;
    }

    if (enroll_mode != ziti_enroll_none && enroll_opts.url == NULL && enroll_opts.token == NULL) {
        fprintf(stderr, "--enroll-to requires -u|--url or -j|--jwt\n");
        errors++;
    }

    CHECK_COMMAND_ERRORS(errors);

    return optind;
}

static void enroll_cb(const ziti_config *cfg, int status, const char *err, void *ctx) {
    struct enroll_cb_params *params = ctx;

    *params = (struct enroll_cb_params) { 0 };

    if (status != ZITI_OK) {
        ZITI_LOG(ERROR, "enrollment failed: %s(%d)", err, status);
        return;
    }

    size_t len;
    char *cfg_json = ziti_config_to_json(cfg, 0, &len);

    params->config.base = cfg_json;
    params->config.len = len;
}

// -- URL-based enrollment (async with provider selection) --

struct enroll_url_state {
    struct enroll_cb_params *params;
    ziti_context ztx;
    uv_loop_t *loop;
    const char *provider;
    ziti_enroll_mode mode;
    uv_buf_t bootstrap_config;
};

static void enroll_url_ext_auth_cb(ziti_context ztx, const char *url, void *ctx) {
    fprintf(stderr, "\nOpen the following URL in a browser to authenticate:\n\n"
                    "    %s\n\n", url);

#if defined(_WIN32)
    ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL);
#elif defined(__APPLE__)
    { char _cmd[4096]; snprintf(_cmd, sizeof(_cmd), "open \"%s\"", url); system(_cmd); }
#else
    { char _cmd[4096]; snprintf(_cmd, sizeof(_cmd), "xdg-open \"%s\" &", url); system(_cmd); }
#endif
}

static bool provider_supports_mode(const ziti_jwt_signer *provider, ziti_enroll_mode mode) {
    switch (mode) {
        case ziti_enroll_cert:  return provider->can_cert_enroll;
        case ziti_enroll_token: return provider->can_token_enroll;
        default: return false;
    }
}

static void enroll_url_event_cb(ziti_context ztx, const ziti_event_t *event) {
    struct enroll_url_state *state = ziti_app_ctx(ztx);

    switch (event->type) {
        case ZitiAuthEvent:
            switch (event->auth.action) {
                case ziti_auth_select_external: {
                    const char *selected = NULL;
                    int match_count = 0;

                    for (int i = 0; event->auth.providers && event->auth.providers[i]; i++) {
                        if (!provider_supports_mode(event->auth.providers[i], state->mode)) continue;
                        match_count++;

                        if (state->provider != NULL) {
                            if (strcmp(event->auth.providers[i]->name, state->provider) == 0) {
                                selected = event->auth.providers[i]->name;
                            }
                        } else if (selected == NULL) {
                            selected = event->auth.providers[i]->name;
                        }
                    }

                    if (selected == NULL) {
                        if (state->provider != NULL) {
                            ZITI_LOG(WARN, "provider '%s' not found or incompatible with --enroll-to mode",
                                     state->provider);
                        } else {
                            ZITI_LOG(WARN, "no compatible provider found for --enroll-to mode");
                        }
                        // save bootstrap config so the identity can still be loaded
                        state->params->config = state->bootstrap_config;
                        state->bootstrap_config = (uv_buf_t){0};
                        ziti_shutdown(ztx);
                        break;
                    }

                    if (match_count > 1 && state->provider == NULL) {
                        ZITI_LOG(WARN, "multiple compatible providers available, using '%s'", selected);
                        ZITI_LOG(WARN, "use -p|--provider to select a specific provider:");
                        for (int i = 0; event->auth.providers && event->auth.providers[i]; i++) {
                            if (provider_supports_mode(event->auth.providers[i], state->mode)) {
                                ZITI_LOG(WARN, "  %s", event->auth.providers[i]->name);
                            }
                        }
                    }

                    ZITI_LOG(INFO, "selecting provider: %s", selected);
                    ziti_use_ext_jwt_signer(ztx, selected);
                    ziti_ext_auth(ztx, enroll_url_ext_auth_cb, NULL);
                    return;
                }
                case ziti_auth_cannot_continue:
                    ZITI_LOG(ERROR, "authentication failed: %s", event->auth.detail);
                    free(state->bootstrap_config.base);
                    state->bootstrap_config = (uv_buf_t){0};
                    ziti_shutdown(ztx);
                    break;
                default:
                    break;
            }
            break;

        case ZitiConfigEvent:
            if (event->cfg.config) {
                // cert mode: wait for cert; token mode: any config event
                if (state->mode != ziti_enroll_cert || event->cfg.config->id.cert != NULL) {
                    ZITI_LOG(INFO, "enrollment complete");
                    free(state->bootstrap_config.base);
                    state->bootstrap_config = (uv_buf_t){0};
                    size_t len;
                    char *cfg_json = ziti_config_to_json(event->cfg.config, 0, &len);
                    state->params->config.base = cfg_json;
                    state->params->config.len = len;
                    ziti_shutdown(ztx);
                }
            }
            break;

        default:
            break;
    }
}

static void enroll_url_bootstrap_cb(const ziti_config *cfg, int status, const char *err, void *ctx) {
    struct enroll_url_state *state = ctx;

    if (status != ZITI_OK || cfg == NULL) {
        ZITI_LOG(ERROR, "failed to fetch controller config: %s(%d)", err ? err : "unknown", status);
        return;
    }

    size_t bootstrap_len;
    char *bootstrap_json = ziti_config_to_json(cfg, 0, &bootstrap_len);
    state->bootstrap_config.base = bootstrap_json;
    state->bootstrap_config.len = bootstrap_len;

    // enrollTo=none: just save bootstrap config, no OIDC auth needed
    if (state->mode == ziti_enroll_none) {
        ZITI_LOG(INFO, "bootstrap config saved (--enroll-to none)");
        state->params->config = state->bootstrap_config;
        state->bootstrap_config = (uv_buf_t){0};
        return;
    }

    ZITI_LOG(INFO, "controller config fetched, starting authentication");

    int rc = ziti_context_init(&state->ztx, cfg);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "failed to create identity context: %s", ziti_errorstr(rc));
        free(state->bootstrap_config.base);
        state->bootstrap_config = (uv_buf_t){0};
        return;
    }

    rc = ziti_context_set_options(state->ztx, &(ziti_options){
        .app_ctx = state,
        .event_cb = enroll_url_event_cb,
        .events = ZitiContextEvent | ZitiAuthEvent | ZitiConfigEvent,
        .enroll_mode = state->mode,
    });
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "failed to set context options: %s", ziti_errorstr(rc));
        free(state->bootstrap_config.base);
        state->bootstrap_config = (uv_buf_t){0};
        return;
    }

    rc = ziti_context_run(state->ztx, state->loop);
    if (rc != ZITI_OK) {
        ZITI_LOG(ERROR, "failed to run context: %s", ziti_errorstr(rc));
        free(state->bootstrap_config.base);
        state->bootstrap_config = (uv_buf_t){0};
    }
}

static int write_close(FILE *fp, const uv_buf_t *data)
{
  size_t n;
  int rc = 0;

  /**
   * fwrite signals error by a short count.
   * Cstd does not specify errno, while
   * POSIX specifies that errno is set on error.
   */
  errno = 0;
  n = fwrite(data->base, data->len, 1, fp);
  if (n != 1) {
    rc = -errno;
    if (rc == 0)
      rc = -EIO;
  }

  if (fclose(fp) == EOF) {
    if (rc == 0)
      rc = -errno;
  }

  return rc;
}

static void enroll(int argc, char *argv[]) {
    uv_loop_t *l = uv_loop_new();
    int log_level = get_log_level(configured_log_level);
    ziti_log_init(global_loop_ref, log_level, NULL);
    if (init_proxy_connector(configured_proxy) != 0) {
        exit(EXIT_FAILURE);
    }

    if (config_file == 0) {
        ZITI_LOG(ERROR, "output file option(-i|--identity) is required");
        exit(EXIT_FAILURE);
    }

    if (enroll_opts.token == NULL && enroll_opts.url == NULL) {
        ZITI_LOG(ERROR, "enrollment token option(-j|--jwt) or controller URL(-u|--url) is required");
        exit(EXIT_FAILURE);
    }

    /* open with O_EXCL to fail if the file exists */
    int outfd = open(config_file, O_CREAT | O_WRONLY | O_EXCL, S_IRUSR | S_IWUSR);
    if (outfd < 0) {
        ZITI_LOG(ERROR, "failed to open file %s: %s(%d)", config_file, strerror(errno), errno);
        exit(EXIT_FAILURE);
    }
    FILE *outfile = NULL;
    if ((outfile = fdopen(outfd, "wb")) == NULL) {
        ZITI_LOG(ERROR, "failed to open file %s: %s(%d)", config_file, strerror(errno), errno);
        (void) close(outfd);
        exit(EXIT_FAILURE);
    }

    struct enroll_cb_params params = { 0 };

    if (enroll_opts.url != NULL || enroll_mode != ziti_enroll_none) {
        // URL/enrollTo enrollment: bootstrap config, then OIDC auth if enrollTo mode requires it
        struct enroll_url_state url_state = {
            .params = &params,
            .loop = l,
            .provider = enroll_provider,
            .mode = enroll_mode,
        };
        if (enroll_opts.token != NULL) {
            // JWT provided: SDK extracts controller URL from claims
            ziti_enroll(&enroll_opts, l, enroll_url_bootstrap_cb, &url_state);
        } else {
            // no JWT: controller must be OS-trusted
            ziti_enroll_url(enroll_opts.url, l, enroll_url_bootstrap_cb, &url_state);
        }
    } else {
        // standard enrollment (OTT/OTTCA/CA)
        ziti_enroll(&enroll_opts, l, enroll_cb, &params);
    }

    uv_run(l, UV_RUN_DEFAULT);

    int rc;
    if (params.config.len > 0) {
        rc = write_close(outfile, &params.config);
        free(params.config.base);
        if (rc < 0) {
            ZITI_LOG(ERROR, "failed to write config file %s: %s (%d)",
                config_file, strerror(-rc), -rc);
        }
    } else {
        (void) fclose(outfile);
        rc = -1;
    }

    /* if unsuccessful, delete config_file and exit */
    if (rc < 0) {
        (void) unlink(config_file);
        exit(EXIT_FAILURE);
    }
}

static tunnel_command cmd = {
        .show_result = true, // consistent with old behaviour
};

static int dump_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_ziti_dump *dump_options = calloc(1, sizeof(tunnel_ziti_dump));
    cmd.command = TunnelCommand_ZitiDump;

    while ((c = getopt_long(argc, argv, "i:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                dump_options->identifier = strdup(optarg);
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_ziti_dump_to_json(dump_options, MODEL_JSON_COMPACT, &json_len);
    if (dump_options != NULL) {
        free_tunnel_ziti_dump(dump_options);
        free(dump_options);
    }

    return optind;
}

static int ip_dump_opts(int argc, char *argv[]) {
    optind = 0;

    cmd.command = TunnelCommand_IpDump;

    return optind;
}

static int send_message_to_tunnel(char* message, bool show_result) {
#if _WIN32
    HANDLE cmd_soc = CreateFileA(sockfile,
                                 GENERIC_READ | GENERIC_WRITE,
                                 0, NULL,
                                 OPEN_EXISTING,
                                 FILE_FLAG_OVERLAPPED, NULL);
    if (cmd_soc == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        fprintf(stderr, "failed to connect to pipe: %lu", err);
        exit(1);
    }
#else
    uv_os_sock_t cmd_soc = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = {
            .sun_family = AF_UNIX,
#if __APPLE__
            .sun_len = sizeof(addr),
#endif
    };
    strncpy(addr.sun_path, sockfile, sizeof(addr.sun_path));

    if (connect(cmd_soc, (const struct sockaddr *) &addr, sizeof(addr))) {
        perror("cmd socket connect");
    }

#endif
    size_t msg_size = strlen(message);
    size_t count = 0;
    while (count < strlen(message)) {
#if _WIN32
        DWORD c;
        if (!WriteFile(cmd_soc, message + count, msg_size - count, &c, NULL)) {
            fprintf(stderr, "failed to write to pipe: %lu", GetLastError());
            exit(1);
        }
#else
        ssize_t c;
        c = write(cmd_soc, message + count, msg_size - count);
#endif
        if (c < 0) {
            perror("write command");
            exit(1);
        }
        count += c;
    }

    struct json_tokener *parser = json_tokener_new();
    char buf[8*1024];
    struct json_object *json = NULL;
    while(json == NULL) {
#if _WIN32
        DWORD c;
        if (!ReadFile(cmd_soc, buf, sizeof(buf), &c, NULL)) {
            fprintf(stderr, "failed to read from pipe: %lu", GetLastError());
            exit(1);
        }
#else
        ssize_t c = read(cmd_soc, buf, sizeof(buf));
#endif
        if (c < 0) {
            perror("read resp");
            exit(1);
        }
        json = json_tokener_parse_ex(parser, buf, (int) c);
        if (json == NULL) {
            enum json_tokener_error e = json_tokener_get_error(parser);
            if (e != json_tokener_continue) {
                fprintf(stderr, "JSON parsing error: %s\n in payload: %.*s",
                        json_tokener_error_desc(e), (int)c, buf);
                exit(1);
            }
        }
    }

    if (show_result) {
        printf("%s\n",
               json_object_to_json_string_ext(
                       json, JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE));
    }
    int code = json_object_get_boolean(json_object_object_get(json, "Success")) ?
            0 : json_object_get_int(json_object_object_get(json, "Code"));
    json_object_put(json);
    json_tokener_free(parser);

    return code;
}

typedef struct {
    char tun_name[64];
    char ip[32];
    char dns[32];
} probe_result;

// Connect to a ziti-edge-tunnel and retrieve its TunName, IP, and DNS.
// Fills result fields with "?" on any failure.
static void probe_instance(const char *socket_path, probe_result *result) {
    strncpy(result->tun_name, "?", sizeof(result->tun_name));
    strncpy(result->ip, "?", sizeof(result->ip));
    strncpy(result->dns, "?", sizeof(result->dns));

    const char *status_cmd = "{\"Command\":\"Status\"}";
#if _WIN32
    HANDLE h = CreateFileA(socket_path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written;
    if (!WriteFile(h, status_cmd, (DWORD)strlen(status_cmd), &written, NULL)) {
        CloseHandle(h);
        return;
    }
    char buf[32*1024] = {0};
    DWORD nr;
    if (!ReadFile(h, buf, sizeof(buf) - 1, &nr, NULL)) {
        CloseHandle(h);
        return;
    }
    CloseHandle(h);
#else
    uv_os_sock_t s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);
    if (connect(s, (const struct sockaddr *) &addr, sizeof(addr))) {
        close(s); return;
    }
    if (write(s, status_cmd, strlen(status_cmd)) < 0) {
        close(s); return;
    }
    char buf[32*1024] = {0};
    ssize_t nr = read(s, buf, sizeof(buf) - 1);
    close(s);
    if (nr <= 0) return;
#endif

    struct json_tokener *tok = json_tokener_new();
    struct json_object *resp = json_tokener_parse_ex(tok, buf, (int)nr);
    json_tokener_free(tok);
    if (!resp) return;

    struct json_object *data = json_object_object_get(resp, "Data");
    if (data) {
        struct json_object *tn = json_object_object_get(data, "TunName");
        if (tn) strncpy(result->tun_name, json_object_get_string(tn), sizeof(result->tun_name) - 1);
        struct json_object *ip_info = json_object_object_get(data, "IpInfo");
        if (ip_info) {
            struct json_object *ip = json_object_object_get(ip_info, "Ip");
            if (ip) strncpy(result->ip, json_object_get_string(ip), sizeof(result->ip) - 1);
            struct json_object *dns = json_object_object_get(ip_info, "DNS");
            if (dns) strncpy(result->dns, json_object_get_string(dns), sizeof(result->dns) - 1);
        }
    }
    json_object_put(resp);
}

// If -P was not supplied, scan for running ziti-edge-tunnel IPC sockets.
// If exactly one found, auto-select it. If multiple, probe each for its
// tunnel info and prompt the user to choose before proceeding with the command.
static void select_ipc_instance(void) {
    if (ipc_discriminator != NULL) {
        return; // user already specified -P
    }

    model_list ipc_list = {0};
    size_t count = find_other_zets(&ipc_list, sockfilebase);
    size_t base_len = strlen(sockfilebase);

    if (count == 0) {
        model_list_clear(&ipc_list, free);
        return;
    }

    // probe all candidates and keep only the responsive ones
    char **discriminators = calloc(count, sizeof(char *));
    probe_result *results = calloc(count, sizeof(probe_result));
    int live = 0;
    const char *name;
    MODEL_LIST_FOREACH(name, ipc_list) {
        char *disc = (strlen(name) > base_len && name[base_len] == '.')
                     ? strdup(name + base_len + 1) : NULL;
        char probe_path[PATH_MAX];
        if (disc) {
            snprintf(probe_path, sizeof(probe_path), "%s%s.%s", SOCKET_PATH, sockfilebase, disc);
        } else {
            snprintf(probe_path, sizeof(probe_path), "%s%s", SOCKET_PATH, sockfilebase);
        }
        probe_instance(probe_path, &results[live]);
        if (strcmp(results[live].tun_name, "?") != 0) {
            discriminators[live++] = disc;
        } else {
            ZITI_LOG(DEBUG, "skipping unresponsive socket: %s", probe_path);
            free(disc);
        }
    }
    model_list_clear(&ipc_list, free);

    if (live <= 1) {
        if (live == 1 && discriminators[0] != NULL) {
            ipc_discriminator = discriminators[0];
        } else {
            free(discriminators[0]);
        }
        free(discriminators);
        free(results);
        return;
    }

    fprintf(stderr, "Multiple ziti-edge-tunnel instances found. Select one:\n");
    for (int i = 0; i < live; i++) {
        const char *label = discriminators[i] ? discriminators[i] : "default";
        fprintf(stderr, "  [%d] %-10s  %-10s  IP: %-15s  DNS: %s\n", i, label, results[i].tun_name, results[i].ip, results[i].dns);
    }

    int choice = 0;
    fprintf(stderr, "  (use -P <value> to skip this prompt)\n");
    char input[32];
    for (;;) {
        fprintf(stderr, "Enter number [0-%d] (default 0): ", live - 1);
        if (fgets(input, sizeof(input), stdin) == NULL) break; // EOF -> default 0
        if (input[0] == '\n') break; // empty -> default 0
        int parsed = -1;
        if (sscanf(input, "%d", &parsed) == 1 && parsed >= 0 && parsed < live) {
            choice = parsed;
            break;
        }
        fprintf(stderr, "  Invalid input, please enter a number between 0 and %d\n", live - 1);
    }

    ipc_discriminator = discriminators[choice];
    for (int i = 0; i < live; i++) {
        if (i != choice) free(discriminators[i]);
    }
    free(discriminators);
    free(results);
}

static void send_message_to_tunnel_fn(int argc, char *argv[]) {
    select_ipc_instance();
    configure_ipc(false, ipc_discriminator != NULL);
    char* json = tunnel_command_to_json(&cmd, MODEL_JSON_COMPACT, NULL);
    int result = send_message_to_tunnel(json, cmd.show_result);
    free_tunnel_command(&cmd);
    free(json);
    exit(result);
}

// reusable parsing of a single required `-i` option
static char* get_identity_opt(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
    };
    int c, option_index, errors = 0;
    optind = 0;
    char *id = NULL;
    while ((c = getopt_long(argc, argv, "i:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                id = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    if (id == NULL) {
        fprintf(stderr, "-i option is required");
        errors++;
    }
    CHECK_COMMAND_ERRORS(errors);
    return id;
}

static int ext_auth_opts(int argc, char *argv[]) {
    static struct option opts[] = {
        {"identity", required_argument, NULL, 'i'},
        {"provider", required_argument, NULL, 'p'}
    };
    tunnel_id_ext_auth auth = {};

    int c, option_index, errors = 0;
    optind = 0;

    while ((c = getopt_long(argc, argv, "i:p:",
                            opts, &option_index)) != -1) {
        switch (c) {
        case 'i':
            auth.identifier = optarg;
            break;
        case 'p':
            auth.provider = optarg;
            break;
        default:
            fprintf(stderr, "Unknown option '%c'\n", c);
            errors++;
            break;
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.command = TunnelCommands.ExternalAuth;
    cmd.data = tunnel_id_ext_auth_to_json(&auth, MODEL_JSON_COMPACT, &json_len);
    return optind;
}

static int on_off_identity_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
            {"onoff", required_argument, NULL, 'o'}
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_on_off_identity on_off_identity_options = {0};
    cmd.command = TunnelCommand_IdentityOnOff;

    while ((c = getopt_long(argc, argv, "i:o:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                on_off_identity_options.identifier = optarg;
                break;
            case 'o': {
                if (optarg[0] == 'T' || optarg[0] == 't') {
                    on_off_identity_options.onOff = true;
                } else {
                    on_off_identity_options.onOff = false;
                }
                break;
            }
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_on_off_identity_to_json(&on_off_identity_options, MODEL_JSON_COMPACT, &json_len);
    on_off_identity_options.identifier = NULL; // don't try to free static memory (`optarg`)
    free_tunnel_on_off_identity(&on_off_identity_options);

    return optind;
}

static int enable_identity_opts(int argc, char *argv[]) {

    tunnel_load_identity load_identity_options = {
            .path = realpath(get_identity_opt(argc, argv), NULL),
    };
    cmd.command = TunnelCommand_LoadIdentity;

    size_t json_len;
    cmd.data = tunnel_load_identity_to_json(&load_identity_options, MODEL_JSON_COMPACT, &json_len);
    free_tunnel_load_identity(&load_identity_options);

    return optind;
}

static int enable_mfa_opts(int argc, char *argv[]) {
    tunnel_identity_id id = {
            .identifier = get_identity_opt(argc, argv),
    };
    cmd.command = TunnelCommand_EnableMFA;

    size_t json_len;
    cmd.data = tunnel_identity_id_to_json(&id, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int verify_mfa_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
            {"authcode", required_argument, NULL, 'c'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_verify_mfa *verify_mfa_options = calloc(1, sizeof(tunnel_verify_mfa));
    cmd.command = TunnelCommand_VerifyMFA;

    while ((c = getopt_long(argc, argv, "i:c:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                verify_mfa_options->identifier = optarg;
                break;
            case 'c':
                verify_mfa_options->code = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_verify_mfa_to_json(verify_mfa_options, MODEL_JSON_COMPACT, &json_len);
    free(verify_mfa_options);

    return optind;
}

static int remove_mfa_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
            {"authcode", required_argument, NULL, 'c'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_remove_mfa *remove_mfa_options = calloc(1, sizeof(tunnel_remove_mfa));
    cmd.command = TunnelCommand_RemoveMFA;

    while ((c = getopt_long(argc, argv, "i:c:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                remove_mfa_options->identifier = optarg;
                break;
            case 'c':
                remove_mfa_options->code = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_remove_mfa_to_json(remove_mfa_options, MODEL_JSON_COMPACT, &json_len);
    free(remove_mfa_options);

    return optind;
}

static int submit_mfa_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
            {"authcode", required_argument, NULL, 'c'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_submit_mfa submit_mfa_options = {};
    cmd.command = TunnelCommand_SubmitMFA;

    while ((c = getopt_long(argc, argv, "i:c:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                submit_mfa_options.identifier = optarg;
                break;
            case 'c':
                submit_mfa_options.code = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_submit_mfa_to_json(&submit_mfa_options, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int generate_mfa_codes_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
            {"authcode", required_argument, NULL, 'c'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_generate_mfa_codes *mfa_codes_options = calloc(1, sizeof(tunnel_generate_mfa_codes));
    cmd.command = TunnelCommand_GenerateMFACodes;

    while ((c = getopt_long(argc, argv, "i:c:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                mfa_codes_options->identifier = optarg;
                break;
            case 'c':
                mfa_codes_options->code = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_generate_mfa_codes_to_json(mfa_codes_options, MODEL_JSON_COMPACT, &json_len);
    free(mfa_codes_options);

    return optind;
}

static int get_mfa_codes_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"identity", required_argument, NULL, 'i'},
            {"authcode", required_argument, NULL, 'c'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_get_mfa_codes *get_mfa_codes_options = calloc(1, sizeof(tunnel_get_mfa_codes));
    cmd.command = TunnelCommand_GetMFACodes;

    while ((c = getopt_long(argc, argv, "i:c:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'i':
                get_mfa_codes_options->identifier = optarg;
                break;
            case 'c':
                get_mfa_codes_options->code = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_get_mfa_codes_to_json(get_mfa_codes_options, MODEL_JSON_COMPACT, &json_len);
    free(get_mfa_codes_options);

    return optind;
}

static int set_log_level_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"loglevel", required_argument, NULL, 'l'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_set_log_level log_level_options = {0};
    while ((c = getopt_long(argc, argv, "l:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'l':
                log_level_options.loglevel = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    if (log_level_options.loglevel == NULL) {
        fprintf(stderr, "symbolic level option(-l|--loglevel) is not specified, e.g., INFO, DEBUG\n");
        errors++;
    }

    CHECK_COMMAND_ERRORS(errors);

    cmd.command = TunnelCommand_SetLogLevel;

    size_t json_len;
    cmd.data = tunnel_set_log_level_to_json(&log_level_options, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int set_intercept_only_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {0, 0, 0, 0},
    };
    int c, option_index, errors = 0;
    optind = 0;

    while ((c = getopt_long(argc, argv, "", opts, &option_index)) != -1) {
        fprintf(stderr, "Unknown option '%c'\n", c);
        errors++;
    }

    bool on = false;
    if (optind < argc && strcasecmp(argv[optind], "on") == 0) {
        on = true;
    } else if (optind >= argc || strcasecmp(argv[optind], "off") != 0) {
        fprintf(stderr, "expected on or off\n");
        errors++;
    }

    CHECK_COMMAND_ERRORS(errors);

    cmd.command = TunnelCommand_SetInterceptOnly;
    tunnel_set_intercept_only req = { .intercept_only = &on };
    size_t json_len;
    cmd.data = tunnel_set_intercept_only_to_json(&req, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int set_proxy_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {0, 0, 0, 0},
    };
    int c, option_index, errors = 0;
    optind = 0;

    while ((c = getopt_long(argc, argv, "", opts, &option_index)) != -1) {
        fprintf(stderr, "Unknown option '%c'\n", c);
        errors++;
    }

    tunnel_set_proxy set_proxy_options = {0};
    if (optind >= argc) {
        fprintf(stderr, "expected a proxy url, system or none\n");
        errors++;
    } else if (strcasecmp(argv[optind], "system") == 0) {
        set_proxy_options.mode = proxy_mode_system;
    } else if (strcasecmp(argv[optind], "none") == 0) {
        set_proxy_options.mode = proxy_mode_none;
    } else {
        set_proxy_options.mode = proxy_mode_manual;
        set_proxy_options.url = argv[optind];
    }

    CHECK_COMMAND_ERRORS(errors);

    cmd.command = TunnelCommand_SetProxy;

    size_t json_len;
    cmd.data = tunnel_set_proxy_to_json(&set_proxy_options, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int set_user_proxy_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"proxy", required_argument, NULL, 'x'},
            {"username", required_argument, NULL, 'u'},
            {"password", required_argument, NULL, 'p'},
            {0, 0, 0, 0},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_set_user_proxy set_user_proxy_options = {0};
    while ((c = getopt_long(argc, argv, "x:u:p:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'x':
                set_user_proxy_options.url = optarg;
                break;
            case 'u':
                set_user_proxy_options.username = optarg;
                break;
            case 'p':
                set_user_proxy_options.password = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    cmd.command = TunnelCommand_SetUserProxy;

    size_t json_len;
    cmd.data = tunnel_set_user_proxy_to_json(&set_user_proxy_options, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int update_tun_ip_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"tunip", required_argument, NULL, 't'},
            {"prefixlength", required_argument, NULL, 'p'},
            {"addDNS", required_argument, NULL, 'd'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_tun_ip_v4 *tun_ip_v4_options = calloc(1, sizeof(tunnel_tun_ip_v4));
    cmd.command = TunnelCommand_UpdateTunIpv4;

    while ((c = getopt_long(argc, argv, "t:p:d:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 't':
                tun_ip_v4_options->tunIP = optarg;
                break;
            case 'p':
                tun_ip_v4_options->prefixLength = (int) strtol(optarg, NULL, 10);
                break;
            case 'd':
                if (strcmp(optarg, "true") == 0 || strcmp(optarg, "t") == 0 ) {
                    tun_ip_v4_options->addDns = true;
                } else {
                    tun_ip_v4_options->addDns = false;
                }
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_tun_ip_v4_to_json(tun_ip_v4_options, MODEL_JSON_COMPACT, &json_len);
    free(tun_ip_v4_options);

    return optind;
}

static int update_l2_opts(int argc, char *argv[]) {
#ifdef ENABLE_PCAP
    static struct option opts[] = {
        {"pcap_ifname", required_argument, NULL, 'N'},
    };
#else
    static struct option opts[] = {
        {0, 0, 0, 0},
    };
#endif
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_l2_options *l2_opts = calloc(1, sizeof(tunnel_l2_options));
    cmd.command = TunnelCommand_UpdateL2Options;
#ifdef ENABLE_PCAP
    while ((c = getopt_long(argc, argv, "N:", opts, &option_index)) != -1) {
        switch (c) {
            case 'N':
                l2_opts->pcap_ifname = strdup(optarg);
                l2_opts->enabled = true;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }
#else
    while ((c = getopt_long(argc, argv, "", opts, &option_index)) != -1) {
        fprintf(stderr, "Unknown option '%c'\n", c);
        errors++;
    }
#endif

    // look for positional param if not using pcap
    if (!l2_opts->enabled) {
        if (argv[optind] && strcasecmp(argv[optind], "on") == 0) {
            l2_opts->enabled = true;
        }
    }

    CHECK_COMMAND_ERRORS(errors);
    size_t json_len;
    cmd.data = tunnel_l2_options_to_json(l2_opts, MODEL_JSON_COMPACT, &json_len);
    free_tunnel_l2_options_ptr(l2_opts);
    return optind;
}

static int endpoint_status_change_opts(int argc, char *argv[]) {
    static struct option opts[] = {
            {"wake", optional_argument, NULL, 'w'},
            {"unlock", optional_argument, NULL, 'u'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_status_change *tunnel_status_change_opts = calloc(1, sizeof(tunnel_status_change));
    cmd.command = TunnelCommand_StatusChange;

    while ((c = getopt_long(argc, argv, "w:u:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'w':
                if (strcmp(optarg, "true") == 0 || strcmp(optarg, "t") == 0 ) {
                    tunnel_status_change_opts->woken = true;
                } else {
                    tunnel_status_change_opts->woken = false;
                }
                break;
            case 'u':
                if (strcmp(optarg, "true") == 0 || strcmp(optarg, "t") == 0 ) {
                    tunnel_status_change_opts->unlocked = true;
                } else {
                    tunnel_status_change_opts->unlocked = false;
                }
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_status_change_to_json(tunnel_status_change_opts, MODEL_JSON_COMPACT, &json_len);
    free(tunnel_status_change_opts);

    return optind;
}

#if _WIN32
static void service_control(int argc, char *argv[]) {

    tunnel_service_control *tunnel_service_control_opt = calloc(1, sizeof(tunnel_service_control));
    if (parse_tunnel_service_control(tunnel_service_control_opt, cmd.data, strlen(cmd.data)) < 0) {
        fprintf(stderr, "Could not fetch service control data");
        return;
    }
    if (strcmp(tunnel_service_control_opt->operation, "install") == 0) {
        SvcInstall();
    } else if (strcmp(tunnel_service_control_opt->operation, "uninstall") == 0) {
        SvcDelete();
    } else if (strcmp(tunnel_service_control_opt->operation, "stop") == 0) {
        send_message_to_tunnel_fn(0, NULL);
    } else {
        fprintf(stderr, "Unknown option '%s'\n", tunnel_service_control_opt->operation);
    }

}

static int svc_opts(int argc, char *argv[]) {
    static struct option svc_opts[] = {
            {"operation", required_argument, NULL, 'o'},
    };

    tunnel_service_control *tunnel_service_control_options = calloc(1, sizeof(tunnel_service_control));
    cmd.command = TunnelCommand_ServiceControl;

    int c, option_index, errors = 0;
    optind = 0;

    while ((c = getopt_long(argc, argv, "o:",
                            svc_opts, &option_index)) != -1) {
        switch (c) {
            case 'o': {
                tunnel_service_control_options->operation = optarg;
                break;
            }
            default: {
                ZITI_LOG(ERROR, "Unknown option '%c'", c);
                errors++;
                break;
            }
        }
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_service_control_to_json(tunnel_service_control_options, MODEL_JSON_COMPACT, &json_len);

    return optind;
}
#endif

static int get_status_opts(int argc, char *argv[]) {
    optind = 0;

    cmd.command = TunnelCommand_Status;

    return optind;
}

static int delete_identity_opts(int argc, char *argv[]) {
    tunnel_identity_id id = {
            .identifier = get_identity_opt(argc, argv),
    };
    cmd.command = TunnelCommand_RemoveIdentity;

    size_t json_len;
    cmd.data = tunnel_identity_id_to_json(&id, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int refresh_identity_opts(int argc, char *argv[]) {
    tunnel_identity_id id = {
            .identifier = get_identity_opt(argc, argv),
    };
    cmd.command = TunnelCommand_RefreshIdentity;

    size_t json_len;
    cmd.data = tunnel_identity_id_to_json(&id, MODEL_JSON_COMPACT, &json_len);

    return optind;
}

static int add_identity_opts(int argc, char *argv[]) {
    static struct option opts[] = {
        {"use-keychain", no_argument, NULL, 'K' },
        {"identity", required_argument, NULL, 'i'},
        {"jwt", required_argument, NULL, 'j'},
        {"key", required_argument, NULL, 'k'},
        {"cert", required_argument, NULL, 'c'},
        {"url", required_argument, NULL, 'u'},
        {"enroll-to-mode", required_argument, NULL, 'm'},
        {"provider", required_argument, NULL, 'p'},
    };
    int c, option_index, errors = 0;
    optind = 0;

    tunnel_add_identity *tunnel_add_identity_opt = calloc(1, sizeof(tunnel_add_identity));
    cmd.command = TunnelCommand_AddIdentity;

    while ((c = getopt_long(argc, argv, "Ki:j:k:c:u:m:p:",
                            opts, &option_index)) != -1) {
        switch (c) {
            case 'K':
                tunnel_add_identity_opt->useKeychain = true;
                break;
            case 'i':
                tunnel_add_identity_opt->identityFilename = optarg;
                break;
            case 'j':
                tunnel_add_identity_opt->jwtContent = optarg;
                break;
            case 'k':
                tunnel_add_identity_opt->key = optarg;
                break;
            case 'c':
                tunnel_add_identity_opt->cert = optarg;
                break;
            case 'u':
                tunnel_add_identity_opt->controllerURL = optarg;
                break;
            case 'm': {
                tnl_enroll_mode m = tnl_enroll_modes.value_of(optarg);
                if (m == tnl_enroll_mode_Unknown) {
                    fprintf(stderr, "unknown --enroll-to-mode value: %s (expected none, cert, or token)\n", optarg);
                    errors++;
                } else {
                    tunnel_add_identity_opt->enrollMode = m;
                }
                break;
            }
            case 'p':
                tunnel_add_identity_opt->provider = optarg;
                break;
            default: {
                fprintf(stderr, "Unknown option '%c'\n", c);
                errors++;
                break;
            }
        }
    }

    bool oidc_mode = (tunnel_add_identity_opt->enrollMode == tnl_enroll_mode_enroll_cert
                      || tunnel_add_identity_opt->enrollMode == tnl_enroll_mode_enroll_token);
    if (oidc_mode && tunnel_add_identity_opt->controllerURL == NULL) {
        fprintf(stderr, "warning: -m|--enroll-to-mode requires -u|--url; ignoring\n");
        tunnel_add_identity_opt->enrollMode = tnl_enroll_mode_enroll_none;
        oidc_mode = false;
    }
    if (tunnel_add_identity_opt->provider != NULL && !oidc_mode) {
        fprintf(stderr, "warning: -p|--provider has no effect without -m|--enroll-to-mode cert|token; ignoring\n");
        tunnel_add_identity_opt->provider = NULL;
    }

    CHECK_COMMAND_ERRORS(errors);

    size_t json_len;
    cmd.data = tunnel_add_identity_to_json(tunnel_add_identity_opt, MODEL_JSON_COMPACT, &json_len);
    free(tunnel_add_identity_opt);

    return optind;
}

static CommandLine enroll_cmd = make_command(
    "enroll", "enroll Ziti identity",
    "( -u|--url <controller URL> | -j|--jwt <enrollment token> ) -i|--identity <identity> [-E|--enroll-to none|cert|token] [-p|--provider <name>] [-k|--key <private_key> [-c|--cert <certificate>]] [-n|--name <name>]",
    "\t-u|--url\tcontroller URL for enrollment (requires 3rd party IDP for auth)\n"
    "\t-j|--jwt\tenrollment token file, or network JWT when used with -u\n"
    "\t-E|--enroll-to\tenrollment mode for -u: none (bootstrap only), cert (OIDC + certificate), token (OIDC + token)\n"
    "\t-p|--provider\text JWT signer name (auto-selected if only one is configured)\n"
    "\t-x|--proxy type://[username[:password]@]hostname_or_ip:port\tproxy to use when connecting to OpenZiti controller. 'http' is currently the only supported type.\n"
    "\t-i|--identity\toutput identity file\n"
    "\t-K|--use-keychain\tuse keychain to generate/store private key\n"
    "\t-k|--key\tprivate key for enrollment\n"
    "\t-c|--cert\tcertificate for enrollment\n"
    "\t-n|--name\tidentity name\n"
    "\t-v|--verbose N\tset log level, higher level -- more verbose (default 3)\n",
    parse_enroll_opts, enroll);
#if __linux__
#define DIVERTER_OPTS_SUMMARY "[-D|--diverter <interface list>] [-f|--diverter-fw <interface list>] "
#define DIVERTER_OPTS_DETAIL "\t-D|--diverter <interface list>\tset diverter mode to true on <interface list>\n" \
                             "\t-f|--diverter-fw <interface list>\tset diverter to true in firewall mode on <interface list>)\n"
#else
#define DIVERTER_OPTS_SUMMARY ""
#define DIVERTER_OPTS_DETAIL ""
#endif

#ifdef ENABLE_PCAP
#define PCAP_OPTS_DETAIL "\t-N|--pcap-iface\tnetwork interface to read/write with pcap\n"
#else
#define PCAP_OPTS_DETAIL ""
#endif

#define RUN_OPTS_SUMMARY "-i <id.file> [-r N] [-v N] [-d|--dns-ip-range N.N.N.N/N] " DIVERTER_OPTS_SUMMARY "[-u|--dns-upstream N.N.N.N] [-P|--pipe <name>]\n"
#define RUN_OPTS_DETAIL \
        "\t-i|--identity <identity>\trun with provided identity file (required)\n" \
        "\t-I|--identity-dir <dir>\tload identities from provided directory\n" \
        "\t-x|--proxy type://[username[:password]@]hostname_or_ip:port\tproxy to use when" \
        " connecting to OpenZiti controller and edge routers, takes precedence over HTTP_PROXY, and either one over the proxy saved by set_proxy, which set_proxy and set_user_proxy then refuse to change. 'http' is currently the only supported type.\n" \
        "\t-2|--l2\tenable layer 2 services\n" \
        PCAP_OPTS_DETAIL \
        "\t-v|--verbose N\tset log level, higher level -- more verbose (default 3)\n" \
        "\t-r|--refresh N\tset service polling interval in seconds (default 10)\n" \
        "\t-d|--dns-ip-range <ip range>\tspecify CIDR block in which service DNS names" \
        " are assigned in N.N.N.N/n format (default " DEFAULT_DNS_CIDR ")\n" \
        DIVERTER_OPTS_DETAIL \
        "\t-u|--dns-upstream <ip addr>\tresolver listening on 53/udp for DNS queries that do not match a Ziti service\n" \
        "\t-P|--pipe <name>\tIPC socket discriminator suffix for running multiple ziti-edge-tunnel instances side-by-side. " \
        "When omitted, the PID is used automatically if other instances are detected; otherwise the default socket path is used.\n"

static CommandLine run_cmd = make_command("run", "run Ziti tunnel (required superuser access)",
                                          RUN_OPTS_SUMMARY, RUN_OPTS_DETAIL, run_opts, run);
static CommandLine run_intercept_cmd = make_command("run-intercept",
                                          "run Ziti tunnel to intercept services, but host none (required superuser access)",
                                          RUN_OPTS_SUMMARY, RUN_OPTS_DETAIL, run_intercept_opts, run);
static CommandLine run_host_cmd = make_command("run-host", "run Ziti tunnel to host services",
                                          "-i <id.file> [-r N] [-v N] [-P|--pipe <name>]",
                                          "\t-i|--identity <identity>\trun with provided identity file (required)\n"
                                          "\t-I|--identity-dir <dir>\tload identities from provided directory\n"
                                          "\t-x|--proxy type://[username[:password]@]hostname_or_ip:port\tproxy to use when"
                                          " connecting to OpenZiti controller and edge routers, takes precedence over HTTP_PROXY, and either one over the proxy saved by set_proxy, which set_proxy and set_user_proxy then refuse to change\n"
                                          "\t-v|--verbose N\tset log level, higher level -- more verbose (default 3)\n"
                                          "\t-r|--refresh N\tset service polling interval in seconds (default 10)\n"
                                          "\t-P|--pipe <name>\tIPC socket discriminator suffix for running multiple ziti-edge-tunnel instances side-by-side. "
                                          "When omitted, the PID is used automatically if other instances are detected; otherwise the default socket path is used.\n",
                                          run_host_opts, run);
static CommandLine dump_cmd = make_command("dump", "dump the identities information, on Windows also written into the log directory", "[-i <identity>]",
                                           "\t-i|--identity\tdump only this identity\n", dump_opts, send_message_to_tunnel_fn);
static CommandLine ip_dump_cmd = make_command("ip_dump", "dump ip stack information", "", "", ip_dump_opts, send_message_to_tunnel_fn);
static CommandLine on_off_id_cmd = make_command("on_off_identity", "enable/disable the identities information", "-i <identity> -o t|f",
                                           "\t-i|--identity\tidentity info that needs to be enabled/disabled\n"
                                                "\t-o|--onoff\t't' or 'f' to enable or disable the identity\n", on_off_identity_opts, send_message_to_tunnel_fn);
static CommandLine enable_id_cmd = make_command("enable", "enable the identities information", "[-i <identity>]",
                                                 "\t-i|--identity\tidentity info that needs to be enabled\n", enable_identity_opts, send_message_to_tunnel_fn);
static CommandLine enable_mfa_cmd = make_command("enable_mfa", "Enable MFA function fetches the totp url from the controller", "[-i <identity>]",
                                           "\t-i|--identity\tidentity info for enabling mfa\n", enable_mfa_opts, send_message_to_tunnel_fn);
static CommandLine verify_mfa_cmd = make_command("verify_mfa", "Verify the mfa login using the auth code while enabling mfa", "[-i <identity>] [-c <code>]",
                                                 "\t-i|--identity\tidentity info to verify mfa login\n"
                                                 "\t-c|--authcode\tauth code to verify mfa login\n", verify_mfa_opts, send_message_to_tunnel_fn);
static CommandLine remove_mfa_cmd = make_command("remove_mfa", "Removes MFA registration from the controller", "[-i <identity>] [-c <code>]",
                                                 "\t-i|--identity\tidentity info for removing mfa\n"
                                                 "\t-c|--authcode\tauth code to verify mfa login\n", remove_mfa_opts, send_message_to_tunnel_fn);
static CommandLine submit_mfa_cmd = make_command("submit_mfa", "Submit MFA code to authenticate to the controller", "[-i <identity>] [-c <code>]",
                                                 "\t-i|--identity\tidentity info for submitting mfa\n"
                                                 "\t-c|--authcode\tauth code to authenticate mfa login\n", submit_mfa_opts, send_message_to_tunnel_fn);
static CommandLine generate_mfa_codes_cmd = make_command("generate_mfa_codes", "Generate MFA codes", "[-i <identity>] [-c <code>]",
                                                 "\t-i|--identity\tidentity info for generating mfa codes\n"
                                                 "\t-c|--authcode\tauth code to authenticate the request for generating mfa codes\n", generate_mfa_codes_opts, send_message_to_tunnel_fn);
static CommandLine get_mfa_codes_cmd = make_command("get_mfa_codes", "Get MFA codes", "[-i <identity>] [-c <code>]",
                                                         "\t-i|--identity\tidentity info for fetching mfa codes\n"
                                                         "\t-c|--authcode\tauth code to authenticate the request for fetching mfa codes\n", get_mfa_codes_opts, send_message_to_tunnel_fn);
static CommandLine get_status_cmd = make_command("tunnel_status", "Get Tunnel Status", "", "", get_status_opts, send_message_to_tunnel_fn);
static CommandLine delete_id_cmd = make_command("delete", "delete the identities information", "[-i <identity>]",
                                                 "\t-i|--identity\tidentity info that needs to be deleted\n", delete_identity_opts, send_message_to_tunnel_fn);
static CommandLine add_id_cmd = make_command(
        "add", "enroll and load the identity", "-i <identity_name> ( -j <jwt> | -u <URL> [-m|--enroll-to-mode none|cert|token] [-p|--provider <name>] ) [-K] [-k <key> [-c cert] ]",
        "\t-K|--use-keychain\tuse keychain to generate/store private key\n"
        "\t-u|--url\tenroll with controller (3rd party IDP required for auth). Ignored if --jwt is provided\n"
        "\t-m|--enroll-to-mode\t(requires -u|--url) enrollment mode: none (bootstrap only), cert (OIDC + certificate), token (OIDC + token)\n"
        "\t-p|--provider\t(requires -u|--url) ext JWT signer name (auto-selected if only one is configured)\n"
        "\t-j|--jwt\tenrollment token content\n"
        "\t-k|--key\tprivate key to use (required if --cert option is used)\n"
        "\t-c|--cert\tcertificate to use (required for ca and caott enrollments, otherwise ignored)\n"
        "\t-i|--identity\tfilename to write to the --identity-dir (-I) with \".json\" suffix\n",
        add_identity_opts, send_message_to_tunnel_fn);
static CommandLine set_log_level_cmd = make_command("set_log_level", "Set log level of the tunneler", "-l <level>",
                                                    "\t-l|--loglevel\tlog level of the tunneler\n", set_log_level_opts, send_message_to_tunnel_fn);
static CommandLine set_intercept_only_cmd = make_command("set_intercept_only", "Stop or resume hosting services, and keep intercepting", "on | off",
                                                    "\ton\tintercept services, but host none\n"
                                                    "\toff\thost the services the identities may bind again. refused in run-intercept mode\n"
                                                    "\tthe choice is saved across restarts of run. run-host and run-intercept ignore it\n",
                                                    set_intercept_only_opts, send_message_to_tunnel_fn);
static CommandLine set_proxy_cmd = make_command("set_proxy",
                                                "Save or remove the proxy used to reach the OpenZiti controller and edge routers,"
                                                " applied now",
                                                "<url> | system | none",
                                                "\t<url>\ttype://[username:password@]hostname_or_ip:port, the proxy to save, used when run has no -x"
                                                " and HTTP_PROXY is not set. a login in the url is saved too, and kept when users sign out\n"
                                                "\tsystem\tthe proxy is the signed-in user's system proxy setting,"
                                                " so nothing connects until set_user_proxy\n"
                                                "\tnone\tremove the saved proxy\n",
                                                set_proxy_opts, send_message_to_tunnel_fn);
static CommandLine set_user_proxy_cmd = make_command("set_user_proxy",
                                                     "Give the signed-in user's proxy and login, or nothing to connect with no proxy",
                                                     "[-x <url> [-u <username> [-p <password>]]]",
                                                     "\t-x|--proxy type://hostname_or_ip:port\tthe user's proxy, required with --username."
                                                     " in manual mode it must be the saved proxy."
                                                     " with no option in system mode, the user's identities connect with no proxy\n"
                                                     "\t-u|--username\tproxy username, given with --proxy\n"
                                                     "\t-p|--password\tproxy password, given with --username\n"
                                                     "\tkept in memory until the next start, or on Windows until that user signs out or leaves the console\n",
                                                     set_user_proxy_opts, send_message_to_tunnel_fn);
static CommandLine update_tun_ip_cmd = make_command("update_tun_ip", "Update tun ip of the tunneler", "[-t <tunip>] [-p <prefixlength>] [-d <AddDNS>]",
                                                    "\t-t|--tunip\ttun ipv4 of the tunneler\n"
                                                    "\t-p|--prefixlength\ttun ipv4 prefix length of the tunneler\n"
                                                    "\t-d|--addDNS\tAdd Dns to the tunneler\n", update_tun_ip_opts, send_message_to_tunnel_fn);
static CommandLine update_l2_opts_cmd = make_command("update_l2_opts", "Enable/disable L2 capability", "[ on | off ] [-N <pcap_ifname>]",
                                                    "\t-N|--pcap-iface\tnetwork interface to read/write with pcap\n",
                                                    update_l2_opts, send_message_to_tunnel_fn);
static CommandLine ep_status_change_cmd = make_command("endpoint_sts_change", "send endpoint status change message to the tunneler", "[-w <wake>] [-u <unlock>]",
                                                    "\t-w|--wake\twake the tunneler\n"
                                                    "\t-u|--unlock\tunlock the tunneler\n", endpoint_status_change_opts, send_message_to_tunnel_fn);
static CommandLine ext_auth_login = make_command(
        "ext-jwt-login",
        "login with ext JWT signer", "-i|--identity <identity> [-p|--provider <provider>]",
        "\t-i|--identity\tidentity to authenticate\n"
        "\t-p|--provider\texternal provider to use\n",
        ext_auth_opts, send_message_to_tunnel_fn);

static CommandLine refresh_cmd = make_command(
        "refresh", "refresh identity", "[-i <identity>]",
        "\t-i|--identity\tidentity to be refreshed\n",
        refresh_identity_opts, send_message_to_tunnel_fn);

#if _WIN32
static CommandLine service_control_cmd = make_command("service_control", "execute service control functions for Ziti tunnel (required superuser access)",
                                          "-o|--operation <option>",
                                          "\t-o|--operation <option>\texecute the service control functions eg: install, uninstall and stop (required)\n",
                                          svc_opts, service_control);
#endif
static CommandLine ver_cmd = make_command("version", "show version", "[-v]", "\t-v\tshow verbose version information\n", version_opts, version);
static CommandLine help_cmd = make_command("help", "this message", NULL, NULL, NULL, usage);
static CommandLine *main_cmds[] = {
        &enroll_cmd,
        &run_cmd,
        &run_host_cmd,
        &run_intercept_cmd,
        &on_off_id_cmd,
        &enable_id_cmd,
        &dump_cmd,
        &ip_dump_cmd,
        &enable_mfa_cmd,
        &verify_mfa_cmd,
        &remove_mfa_cmd,
        &submit_mfa_cmd,
        &generate_mfa_codes_cmd,
        &get_mfa_codes_cmd,
        &ext_auth_login,
        &get_status_cmd,
        &refresh_cmd,
        &delete_id_cmd,
        &add_id_cmd,
        &set_log_level_cmd,
        &set_intercept_only_cmd,
        &set_proxy_cmd,
        &set_user_proxy_cmd,
        &update_tun_ip_cmd,
        &update_l2_opts_cmd,
#if _WIN32
        &service_control_cmd,
        &ep_status_change_cmd,
#endif
        &ver_cmd,
        &help_cmd,
        NULL
};

static CommandLine main_cmd = make_command_set(
        NULL,
        "Ziti Tunnel App",
        "<command> [<args>]", "to get help for specific command run 'ziti-edge-tunnel help <command>' "
                              "or 'ziti-edge-tunnel <command> -h'.\n"
                              "\n"
                              "Global flag (accepted by any command): -P|--pipe <name> overrides the IPC socket "
                              "discriminator suffix. When running, this controls the socket this instance listens on; "
                              "when invoking a client subcommand (add, on, off, dump, ...), this selects which "
                              "running instance to talk to.\n",
        NULL, main_cmds);

#if _WIN32

void endpoint_status_change_function(uv_loop_t *loop, void *ctx) {
    ZITI_LOG(VERBOSE, "invoking endpoint status change command");
    tunnel_status_change *status_change = ctx;

    // send status message immediately
    send_tunnel_status("status");

    // send endpoint status to the controller
    tunnel_command *tnl_cmd = calloc(1, sizeof(tunnel_command));
    tnl_cmd->command = TunnelCommand_StatusChange;
    size_t json_len;
    tnl_cmd->data = tunnel_status_change_to_json(status_change, MODEL_JSON_COMPACT, &json_len);
    send_tunnel_command_inline(tnl_cmd, NULL);
    free_tunnel_status_change(status_change);
    free(status_change);

}

void endpoint_status_change(bool woken, bool unlocked) {
    if (woken) {
        ZITI_LOG(INFO,"Received power resume event");
    }
    if (unlocked) {
        ZITI_LOG(INFO,"Received session unlocked event");
    }

    tunnel_status_change *status_change = calloc(1, sizeof(tunnel_status_change));
    status_change->woken = woken;
    status_change->unlocked = unlocked;

    ziti_tunnel_async_send(NULL, endpoint_status_change_function, status_change);
}

void remember_user_proxy_sender(uint32_t session_id) {
    has_user_proxy_sender = true;
    user_proxy_sender_session_id = session_id;
}

static void drop_user_proxy_of_session_function(uv_loop_t *loop, void *ctx) {
    uint32_t session_id = (uint32_t) (uintptr_t) ctx;
    if (!has_user_proxy_sender || user_proxy_sender_session_id != session_id) {
        ZITI_LOG(DEBUG, "Windows session %u ended: it did not send the user's proxy", session_id);
        return;
    }
    ZITI_LOG(INFO, "Windows session %u ended, dropping the proxy login sent with SetUserProxy", session_id);
    has_user_proxy_sender = false;
    if (get_saved_proxy_mode() == proxy_mode_system) {
        wait_for_system_proxy();
    } else {
        connect_through_saved_proxy();
    }
}

void drop_user_proxy_of_session(uint32_t session_id) {
    ziti_tunnel_async_send(NULL, drop_user_proxy_of_session_function, (void *) (uintptr_t) session_id);
}

void scm_service_init(char *config_path) {
    uses_config_dir = true;
    log_init(global_loop_ref, INFO, ziti_log_writer);
    started_by_scm = true;
    if (config_path != NULL) {
        config_dir = calloc(PATH_MAX, sizeof(char));
        strncpy_s(config_dir, PATH_MAX - 1, config_path, PATH_MAX - 1);
    }
}

void scm_service_run(const char *name) {
    ziti_set_app_info(name, installed_app_version());
    run(0, NULL);
}

void stop_tunnel_and_cleanup() {
    ZITI_LOG(INFO, "Control request to stop tunnel service received...");

    ZITI_LOG(INFO,"notifying any clients of impending shutdown");
    send_tunnel_status("shutdown");

    // ziti dump to log file / stdout
    tunnel_command *tnl_cmd = calloc(1, sizeof(tunnel_command));
    tnl_cmd->command = TunnelCommand_ZitiDump;
    send_tunnel_command_inline(tnl_cmd, NULL);

    ZITI_LOG(INFO,"removing nrpt rules");
    char *zet_id = get_zet_instance_id(ipc_discriminator);
    remove_all_nrpt_rules(zet_id, true);
    free(zet_id);

    ZITI_LOG(INFO,"cleaning instance config ");
    cleanup_instance_config();

    ZITI_LOG(INFO,"============================ service ends ==================================");
    uv_cond_signal(&stop_cond); //release the wait condition held in scm_service_stop
}

void scm_service_stop_event(uv_loop_t *loop, void *arg) {
    //function used to get back onto the loop
    stop_tunnel_and_cleanup();
    if (arg != NULL && strcmp(arg, "interrupted") == 0 && loop != NULL) {
        uv_stop(loop);
        uv_loop_close(loop);
    }
}

// called by scm thread, it should not call any uv operations, because all uv operations except uv_async_send are not thread safe
void scm_service_stop() {
    ZITI_LOG(INFO,"stopping via service");
    uv_mutex_lock(&stop_mutex);
    ZITI_LOG(INFO,"unregistering exception filter");
    SetUnhandledExceptionFilter(NULL);
    ZITI_LOG(DEBUG,"mutex established. sending stop event");
    ziti_tunnel_async_send(tunneler, scm_service_stop_event, NULL);
    ZITI_LOG(INFO,"service stop waiting on condition...");
    uv_cond_wait(&stop_cond, &stop_mutex);
    uv_mutex_unlock(&stop_mutex);
}

static void move_config_from_previous_windows_backup(uv_loop_t *loop) {
    char *backup_folders[] = {
        "Windows.old\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\NetFoundry",
        "$Windows.~BT\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\NetFoundry",
        NULL
    };

    char* system_drive = getenv("SystemDrive");

    // the service never sees -I, and a windows upgrade can take the live folder to Windows.old with everything else
    int rc_dir = ensure_dir(config_dir);
    if (rc_dir != 0) {
        ZITI_LOG(ERROR, "failed to create config dir[%s]: %d/%s", config_dir, rc_dir, uv_strerror(rc_dir));
        return;
    }

    for (int i =0; backup_folders[i]; i++) {
        char* config_dir_bkp = calloc(PATH_MAX, sizeof(char));
        sprintf(config_dir_bkp, "%s\\%s", system_drive, backup_folders[i]);
        uv_fs_t fs;
        int rc = uv_fs_access(loop, &fs, config_dir_bkp, 0, NULL);
        if (rc < 0) {
            uv_fs_req_cleanup(&fs);
            continue;
        }
        rc = uv_fs_scandir(loop, &fs, config_dir_bkp, 0, NULL);
        if (rc < 0) {
            ZITI_LOG(ERROR, "failed to scan dir[%s]: %d/%s", config_dir_bkp, rc, uv_strerror(rc));
            uv_fs_req_cleanup(&fs);
            continue;
        } else if (rc == 0) {
            uv_fs_req_cleanup(&fs);
            continue;
        }
        ZITI_LOG(TRACE, "scan dir %s, file count: %d", config_dir_bkp, rc);

        uv_dirent_t file;
        while (uv_fs_scandir_next(&fs, &file) == 0) {
            if (file.type == UV_DIRENT_FILE) {
                char old_file[PATH_MAX];
                snprintf(old_file, PATH_MAX, "%s\\%s", config_dir_bkp, file.name);
                char new_file[PATH_MAX];
                snprintf(new_file, PATH_MAX, "%s\\%s", config_dir, file.name);
                uv_fs_t fs_cpy;
                // EXCL: the upgrade replaces the live dir, so any file already there was written after it and wins
                rc = uv_fs_copyfile(loop, &fs_cpy, old_file, new_file, UV_FS_COPYFILE_EXCL, NULL);
                if (rc == 0) {
                    ZITI_LOG(INFO, "Restored old identity from the backup path - %s to new path - %s", old_file, new_file);
                    if (remove(old_file) != 0) {
                        ZITI_LOG(WARN, "failed to remove backup file[%s]: %d/%s", old_file, errno, strerror(errno));
                    }
                } else if (rc == UV_EEXIST) {
                    // never delete a backup that was not restored, Windows prunes Windows.old on its own
                    ZITI_LOG(WARN, "keeping existing file %s, backup file left at %s", new_file, old_file);
                } else {
                    ZITI_LOG(ERROR, "failed to copy backup identity file[%s]: %d/%s", old_file, rc, uv_strerror(rc));
                }
                uv_fs_req_cleanup(&fs_cpy);
            }
        }
        free(config_dir_bkp);
        config_dir_bkp = NULL;
        uv_fs_req_cleanup(&fs);
    }
}
#endif

static bool is_host_only() {
    return run_mode == RUN_MODE_HOST;
}

static bool is_intercept_only() {
    return get_intercept_only();
}

const char *switch_intercept_only(bool on) {
    // run-host and run-intercept accept what is already in effect, and leave the saved choice for a run that
    // shares the config dir
    switch (run_mode) {
        case RUN_MODE_HOST:
            return on ? "intercept-only is not available in run-host mode" : NULL;
        case RUN_MODE_INTERCEPT:
            return on ? NULL : "hosting is not available in run-intercept mode";
        default:
            break;
    }
    set_saved_intercept_only(on);
    if (on == is_intercept_only()) {
        return NULL;
    }
    ZITI_LOG(INFO, "switching intercept-only %s", on ? "on" : "off");
#if __linux__
    // the diverter's bind routes follow the hosting the switch stops or resumes
    tunnel_identity_array ids = get_tunnel_identities();
    for (int i = 0; ids[i] != NULL; i++) {
        for (int j = 0; ids[i]->Services != NULL && ids[i]->Services[j] != NULL; j++) {
            diverter_set_hosting(ids[i]->Services[j], !on);
        }
    }
    free(ids);
#endif
    set_intercept_only(on);
    ziti_tunnel_set_intercept_only(on);
    send_tunnel_status("status");
    return NULL;
}

int main(int argc, char *argv[]) {
#if _WIN32
    //register a crash handler for Windows
    SetUnhandledExceptionFilter(CrashFilter);
#endif
#if __linux__ || __APPLE__
    install_crash_handlers();
#endif

    const char *name = strrchr(argv[0], '/');
    if (name == NULL) {
        name = argv[0];
    } else {
        name = name + 1;
    }

    global_loop_ref = uv_default_loop();
    if (global_loop_ref == NULL) {
        printf("failed to initialize default uv loop"); //can't use ZITI_LOG here
        exit(EXIT_FAILURE);
    }

    main_cmd.name = name;
#if _WIN32
    SvcStart();

    // if service is started by SCM, SvcStart will return only when it receives the stop request
    // started_by_scm will be set to true only if scm initializes the config value
    // if the service is started from cmd line, SvcStart will return immediately and started_by_scm will be set to false. In this case tunnel can be run normally
    if (started_by_scm) {
        main_cmd.name = "Ziti Desktop Edge for Windows"; // when running as a service - it must have been installed by
                                                         // the ZDEW installer so let's use that name here
        printf("The service is stopped by SCM");
        return 0;
    }
#endif

    // Pre-extract -P/--pipe before subcommand dispatch so all commands support it
    // without each opts function needing to handle it individually.
    for (int i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], "-P") == 0 || strcmp(argv[i], "--pipe") == 0) {
            if (!is_valid_discriminator(argv[i + 1])) {
                fprintf(stderr, "-P '%s' may contain only letters, digits, '-', '.' and '_'\n", argv[i + 1]);
                return 1;
            }
            ipc_discriminator = argv[i + 1];
            for (int j = i; j < argc - 2; j++) {
                argv[j] = argv[j + 2];
            }
            argc -= 2;
            break;
        }
    }

    commandline_run(&main_cmd, argc, argv);
    return 0;
}
