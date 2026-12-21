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

#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
//#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdarg.h>

#include <ziti/ziti_log.h>
#include <ziti/ziti_dns.h>

#include "resolvers.h"
#include "tun.h"
#include "utils.h"

#ifndef DEVTUN
#define DEVTUN "/dev/net/tun"
#endif

/*
 * ip link set tun0 up
 * ip addr add 169.254.1.1 remote 169.254.0.0/16 dev tun0
 */

#if 0
#define IP_ADDR_ARGS "addr add %d.%d.%d.%d/24 dev %s"
#define IP_UP_ARGS "link set %s up"
#define IP_BIN "/sbin/ip "
#endif

#define CHECK_UV(op) do{ int rc = op; if (rc < 0) ZITI_LOG(ERROR, "uv_err: %d/%s", rc, uv_strerror(rc)); } while(0)

#define MAX_FALLBACK_DNS 5 // as many as ziti_dns forwards to

extern void dns_set_miss_status(int code);

static void dns_update_resolvectl(const char* tun, unsigned int ifindex, const char* addr, const char *const *domains);
static void dns_update_systemd_resolve(const char* tun, unsigned int ifindex, const char* addr, const char *const *domains);

static void (*dns_updater)(const char* tun, unsigned int ifindex, const char* addr, const char *const *domains);
static uv_once_t dns_updater_init;

// the system's DNS servers, as resolved has them
struct dns_servers {
    int count;
    char addr[MAX_FALLBACK_DNS][INET6_ADDRSTRLEN];
};

static struct {
    char tun_name[IFNAMSIZ];
    uint32_t dns_ip;

    uv_udp_t nl_udp;
    uv_timer_t update_timer;

    // intercepted names, NULL-terminated. Only the loop uses it: each update takes a copy.
    char **domains;

    // ziti_dns's fallback upstream while there are routing domains
    struct dns_servers fallback;

    // the last update set routing domains on the link, which may be fewer than the names asked for
    bool domains_set;

    // resolved could not take the routing domains, so they are left out until restart
    bool domains_rejected;

    // one update runs at a time, so the last list set is the last one sent; one asked for meanwhile follows it
    bool update_running;
    bool update_pending;
} dns_maintainer;

// one DNS update: what to read, decided on the loop, and the result of set_dns, applied on the loop
struct dns_update {
    char **domains;
    bool want_servers;
    bool read_servers;
    bool domains_rejected;
    bool domains_set;
    struct dns_servers servers;
};

static void do_dns_update(uv_loop_t *loop, int delay);

static void free_strv(char **v) {
    for (char **p = v; p && *p; p++) free(*p);
    free(v);
}

static char **copy_strv(char *const *v) {
    size_t n = 0;
    while (v && v[n]) n++;
    char **c = calloc(n + 1, sizeof(char *));
    for (size_t i = 0; i < n; i++) c[i] = strdup(v[i]);
    return c;
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(const char *const *) a, *(const char *const *) b);
}

// NULL counts as an empty list
static bool same_strv(char *const *a, char *const *b) {
    for (; a && *a && b && *b; a++, b++) {
        if (strcmp(*a, *b) != 0) return false;
    }
    return !(a && *a) && !(b && *b);
}

static int tun_close(struct netif_handle_s *tun) {
    int r = 0;

    if (tun == NULL) {
        return 0;
    }

    if (tun->fd > 0) {
        r = close(tun->fd);
    }

    free(tun);
    return r;
}

ssize_t tun_read(netif_handle tun, void *buf, size_t len) {
    return read(tun->fd, buf, len);
}

ssize_t tun_write(netif_handle tun, const void *buf, size_t len) {
    return write(tun->fd, buf, len);
}

int tun_uv_poll_init(netif_handle tun, uv_loop_t *loop, uv_poll_t *tun_poll_req) {
    return uv_poll_init(loop, tun_poll_req, tun->fd);
}

int tun_add_route(netif_handle tun, const char *dest) {
    if (tun->route_updates == NULL) {
        tun->route_updates = calloc(1, sizeof(*tun->route_updates));
    }
    model_map_set(tun->route_updates, dest, (void*)(uintptr_t)true);
}

int tun_delete_route(netif_handle tun, const char *dest) {
    if (tun->route_updates == NULL) {
        tun->route_updates = calloc(1, sizeof(*tun->route_updates));
    }
    model_map_set(tun->route_updates, dest, (void*)(uintptr_t)false);
}

struct rt_process_cmd {
    model_map *updates;
    netif_handle tun;
};

static void route_updates_done(uv_work_t *wr, int status) {
    struct rt_process_cmd *cmd = wr->data;
    ZITI_LOG(INFO, "route updates[%zd]: %d/%s", model_map_size(cmd->updates), status, status ? uv_strerror(status) : "OK");

    model_map_iter it = model_map_iterator(cmd->updates);
    while(it) {
        it = model_map_it_remove(it);
    }
    free(cmd->updates);
    free(cmd);
    free(wr);
}

static void process_routes_updates(uv_work_t *wr) {
    struct rt_process_cmd *cmd = wr->data;

    uv_fs_t tmp_req = {0};
    uv_file routes_file = uv_fs_mkstemp(wr->loop, &tmp_req, "/tmp/ziti-tunnel-routes.XXXXXX", NULL);
    if (routes_file < 0) {
        ZITI_LOG(ERROR, "failed to create temp file for route updates %d/%s", routes_file, uv_strerror(routes_file));
        uv_fs_req_cleanup(&tmp_req);
        return;
    }

    // get route deletes first
    static const char *const verbs[] = {
        "delete",
        "add",
    };
    char buf[1024];
    for (size_t i = 0; i < sizeof verbs/sizeof verbs[0]; i++) {
        const char *const verb = verbs[i];
        const char *prefix;
        const void *value;

        MODEL_MAP_FOREACH(prefix, value, cmd->updates) {
            // action == 0: delete
            // action == 1: add
            unsigned action = (uintptr_t) value;
            if (action == i) {
                int len = snprintf(buf, sizeof(buf), "route %s %s dev %s\n", verb, prefix, cmd->tun->name);
                if (len < 0 || (size_t) len >= sizeof buf) {
                    if (len > 0) errno = ENOMEM;
                    ZITI_LOG(ERROR, "route updates failed %d/%s", -errno, strerror(errno));
                    goto close_file;
                }

                uv_fs_t write_req;
                uv_buf_t b = uv_buf_init(buf, len);
                int rc = uv_fs_write(wr->loop, &write_req, routes_file, &b, 1, -1, NULL);
                uv_fs_req_cleanup(&write_req);
                /* if an incomplete write is encountered, bail.
                 * Don't want to execute clipped commands
                 */
                if (rc < len) {
                    if (rc > 0) rc = UV_EIO;
                    ZITI_LOG(ERROR, "route updates failed %d/%s", rc, uv_strerror(rc));
                    goto close_file;
                }
            }
        }
    }

    run_command("ip -force -batch %s", uv_fs_get_path(&tmp_req));

close_file: ; /* declaration is not a statement */
    uv_fs_t unlink_req;
    (void) uv_fs_unlink(wr->loop, &unlink_req, uv_fs_get_path(&tmp_req), NULL);
    uv_fs_req_cleanup(&unlink_req);
    uv_fs_req_cleanup(&tmp_req);

    uv_fs_t close_req;
    (void) uv_fs_close(wr->loop, &close_req, routes_file, NULL);
    uv_fs_req_cleanup(&close_req);
}

static void collect_name(const char *name, void *ctx) {
    char domain[256];
    snprintf(domain, sizeof(domain), "%s", name);
    size_t len = strlen(domain);
    if (len > 1 && domain[len - 1] == '.') domain[len - 1] = '\0';
    if (domain[0] == '\0' || strcmp(domain, ".") == 0) {
        return; // the root domain would claim every name
    }
    model_map_set(ctx, domain, (void *) 1); // a hostname and a wildcard over it are one domain
}

// ziti forwards to the system's servers only while there are routing domains, for the names below them.
// Without domains the tun is a default route, and ziti refuses what it does not intercept.
static void apply_fallback_upstream(uv_loop_t *loop) {
    tunnel_upstream_dns dns[MAX_FALLBACK_DNS] = {0};
    tunnel_upstream_dns *list[MAX_FALLBACK_DNS + 1] = {0};
    for (int i = 0; dns_maintainer.domains_set && i < dns_maintainer.fallback.count; i++) {
        dns[i].host = dns_maintainer.fallback.addr[i];
        list[i] = &dns[i];
    }
    ziti_dns_set_fallback_upstream(loop, list);
}

// The routing domains follow the active intercepts, re-read on every commit of service changes and
// applied when they differ.
static void refresh_dns_domains(uv_loop_t *loop) {
    if (dns_maintainer.tun_name[0] == '\0') {
        return; // this tun has no ziti resolver
    }
#ifdef EXCLUDE_LIBSYSTEMD_RESOLVER
    return; // only the systemd-resolved updater uses the names
#else
    // set by the first update; until then an update is due anyway
    if (dns_updater != NULL && dns_updater != dns_update_systemd_resolved) {
        return;
    }
#endif

    model_map names = {0};
    // A routing domain also claims the subdomains of an intercepted hostname. Without an upstream or
    // fallback ziti refuses the ones it does not intercept, so they would stop resolving: no domains then.
    if (!dns_maintainer.domains_rejected && (ziti_dns_has_upstream() || dns_maintainer.fallback.count > 0)) {
        ziti_dns_foreach_intercepted_name(collect_name, &names);
    }
    char **domains = calloc(model_map_size(&names) + 1, sizeof(char *));
    size_t i = 0;
    const char *name;
    const void *v;
    MODEL_MAP_FOREACH(name, v, &names) {
        domains[i++] = strdup(name);
    }
    model_map_clear(&names, NULL);
    qsort(domains, i, sizeof(char *), cmp_str);

    // commits also follow service refreshes that change nothing; an update flushes resolved's caches
    if (same_strv(domains, dns_maintainer.domains)) {
        free_strv(domains);
        return;
    }

    free_strv(dns_maintainer.domains);
    dns_maintainer.domains = domains;
    do_dns_update(loop, 0);
}

int tun_commit_routes(netif_handle tun, uv_loop_t *l) {
    refresh_dns_domains(l);

    if (tun->route_updates && model_map_size(tun->route_updates) > 0) {
        // route_updates_done frees both
        uv_work_t *wr = calloc(1, sizeof(uv_work_t));
        struct rt_process_cmd *cmd = calloc(1, sizeof(struct rt_process_cmd));
        ZITI_LOG(INFO, "starting %zd route updates", model_map_size(tun->route_updates));
        cmd->tun = tun;
        cmd->updates = tun->route_updates;
        wr->data = cmd;
        tun->route_updates = NULL;
        uv_queue_work(l, wr, process_routes_updates, route_updates_done);
    }
    return 0;
}

static void dns_update_resolvectl(const char* tun, unsigned int ifindex, const char* addr, const char *const *domains) {

    run_command(RESOLVECTL " dns %s %s", tun, addr);
    int s = run_command_ex(false, RESOLVECTL " domain | grep -F -v '%s' | grep -F -q '~.'",
                           dns_maintainer.tun_name);
    // set wildcard domain if any other resolvers set it.
    if (s == 0) {
        run_command(RESOLVECTL " domain %s '~.'", dns_maintainer.tun_name);
    } else {
        // Use busctl due to systemd version differences fixed in systemd>=240
        run_command(BUSCTL " call %s %s %s SetLinkDomains 'ia(sb)' %u 0",
                RESOLVED_DBUS_NAME,
                RESOLVED_DBUS_PATH,
                RESOLVED_DBUS_MANAGER_INTERFACE,
                ifindex);
    }
    run_command(RESOLVECTL " dnssec %s no", dns_maintainer.tun_name);
    run_command(RESOLVECTL " reset-server-features");
    run_command(RESOLVECTL " flush-caches");
}

static void dns_update_systemd_resolve(const char* tun, unsigned int ifindex, const char* addr, const char *const *domains) {
    run_command(SYSTEMD_RESOLVE " -i %s --set-dns=%s", tun, addr);
    int s = run_command_ex(false, SYSTEMD_RESOLVE " --status | grep -F 'DNS Domain' | grep -F -q '~.'");
    // set wildcard domain if any other resolvers set it.
    if (s == 0) {
        run_command(SYSTEMD_RESOLVE " -i %s --set-domain='~.'", dns_maintainer.tun_name);
    } else {
        // Use busctl due to systemd version differences fixed in systemd>=240
        run_command(BUSCTL " call %s %s %s SetLinkDomains 'ia(sb)' %u 0",
                RESOLVED_DBUS_NAME,
                RESOLVED_DBUS_PATH,
                RESOLVED_DBUS_MANAGER_INTERFACE,
                ifindex);
    }
    run_command(SYSTEMD_RESOLVE " --set-dnssec=no --interface=%s", dns_maintainer.tun_name);
    run_command(SYSTEMD_RESOLVE " --reset-server-features");
    run_command(SYSTEMD_RESOLVE " --flush-caches");
}

static void find_dns_updater() {
#ifndef EXCLUDE_LIBSYSTEMD_RESOLVER
    if(try_libsystemd_resolver(dns_maintainer.tun_name)) {
        dns_updater = dns_update_systemd_resolved;
        return;
    }
#endif
    if (is_executable(BUSCTL)) {
        if (run_command_ex(false, BUSCTL " status %s > /dev/null 2>&1", RESOLVED_DBUS_NAME) == 0) {
            if (is_executable(RESOLVECTL)) {
                dns_updater = dns_update_resolvectl;
                return;
            } else if (is_executable(SYSTEMD_RESOLVE)) {
                dns_updater = dns_update_systemd_resolve;
                return;
            } else {
                ZITI_LOG(WARN, "systemd-resolved DBus name found, but could not find a way to configure systemd-resolved");
            }
        } else {
            ZITI_LOG(TRACE, "systemd-resolved DBus name is NOT acquired");
        }
    }

    if (!(is_systemd_resolved_primary_resolver())) {
        // On newer systems, RESOLVCONF is a symlink to RESOLVECTL
        // By now, we know systemd-resolved is not available
        if (is_executable(RESOLVCONF) && !(is_resolvconf_systemd_resolved())) {
            dns_updater = dns_update_resolvconf;
            return;
        }

        ZITI_LOG(WARN, "Adding ziti resolver to /etc/resolv.conf. Ziti DNS functionality may be impaired");
        dns_updater = dns_update_etc_resolv;
        dns_set_miss_status(DNS_REFUSE);
    } else {
        ZITI_LOG(ERROR, "Refusing to alter DNS configuration. /etc/resolv.conf is a symlink to systemd-resolved, but no systemd resolver succeeded");
        exit(1);
    }
}

static void set_dns(uv_work_t *wr) {
    uv_once(&dns_updater_init, find_dns_updater);
    struct dns_update *update = wr->data;

    dns_updater(
            dns_maintainer.tun_name,
            if_nametoindex(dns_maintainer.tun_name),
            inet_ntoa(*(struct in_addr*)&dns_maintainer.dns_ip),
            (const char *const *) update->domains
    );

#ifndef EXCLUDE_LIBSYSTEMD_RESOLVER
    // only the systemd-resolved updater sets routing domains. The names below them reach only ziti,
    // which forwards them to the system's DNS servers
    if (dns_updater == dns_update_systemd_resolved) {
        update->domains_rejected = systemd_resolved_routing_domains_rejected();
        update->domains_set = systemd_resolved_routing_domains_set();
        if (update->want_servers && !update->domains_rejected) {
            int n = systemd_resolved_dns_servers(update->servers.addr, MAX_FALLBACK_DNS);
            update->read_servers = n >= 0;
            update->servers.count = n > 0 ? n : 0;
        }
    }
#endif
}

static void set_fallback_dns(uv_loop_t *loop, const struct dns_servers *servers) {
    if (memcmp(servers, &dns_maintainer.fallback, sizeof(*servers)) == 0) {
        return;
    }
    bool had_servers = dns_maintainer.fallback.count > 0;
    dns_maintainer.fallback = *servers;
    apply_fallback_upstream(loop);

    // the routing domains need somewhere to forward the names below them
    if (had_servers != (servers->count > 0)) {
        refresh_dns_domains(loop);
    }
}

static void after_set_dns(uv_work_t *wr, int status) {
    ZITI_LOG(DEBUG, "DNS update: %d", status);
    uv_loop_t *loop = wr->loop;
    struct dns_update *update = wr->data;
    if (status == 0) {
        if (update->domains_set != dns_maintainer.domains_set) {
            dns_maintainer.domains_set = update->domains_set;
            apply_fallback_upstream(loop);
        }
        if (update->domains_rejected && !dns_maintainer.domains_rejected) {
            dns_maintainer.domains_rejected = true; // the names stay out until restart
            refresh_dns_domains(loop);
        } else if (update->read_servers) {
            set_fallback_dns(loop, &update->servers);
        }
    }

    free_strv(update->domains);
    free(update);
    free(wr);
    dns_maintainer.update_running = false;
    if (dns_maintainer.update_pending) {
        dns_maintainer.update_pending = false;
        do_dns_update(loop, 0);
    }
}

static void on_dns_update_time(uv_timer_t *t) {
    if (dns_maintainer.update_running) {
        dns_maintainer.update_pending = true; // it reads the state as it is when it starts
        return;
    }
    ZITI_LOG(DEBUG, "queuing DNS update");
    uv_work_t *wr = calloc(1, sizeof(uv_work_t));
    struct dns_update *update = calloc(1, sizeof(struct dns_update));
    update->domains = copy_strv(dns_maintainer.domains);
    update->want_servers = !dns_maintainer.domains_rejected && !ziti_dns_has_upstream();
    wr->data = update;
    int rc = uv_queue_work(t->loop, wr, set_dns, after_set_dns);
    if (rc != 0) {
        ZITI_LOG(WARN, "could not queue DNS update: %s", uv_strerror(rc));
        free_strv(update->domains);
        free(update);
        free(wr);
        return;
    }
    dns_maintainer.update_running = true;
}
static void do_dns_update(uv_loop_t *loop, int delay) {
    uv_timer_t *timer = &dns_maintainer.update_timer;
    bool later_update_due = uv_is_active((uv_handle_t *) timer) && uv_timer_get_due_in(timer) > (uint64_t) delay;
    if (later_update_due) {
        // as after a link event: that one still runs then, to read the settled state, and this one runs now
        on_dns_update_time(timer);
    } else {
        uv_timer_start(timer, on_dns_update_time, delay, 0);
    }
}

void nl_alloc(uv_handle_t *h, size_t req, uv_buf_t *b) {
    b->base = malloc(req);
    b->len = req;
}

void on_nl_message(uv_udp_t *nl, ssize_t len, const uv_buf_t *buf, const struct sockaddr * addr, unsigned int i) {
    // delay to make sure systemd-resolved finished its own updates
    do_dns_update(nl->loop, 3000);
    if (buf->base) free(buf->base);
}

static void init_dns_maintainer(uv_loop_t *loop, const char *tun_name, uint32_t dns_ip) {
    strncpy(dns_maintainer.tun_name, tun_name, sizeof(dns_maintainer.tun_name));
    dns_maintainer.dns_ip = dns_ip;

    ZITI_LOG(DEBUG, "setting up NETLINK listener");
    struct sockaddr_nl local = {0};
    local.nl_family = AF_NETLINK;
    local.nl_groups = RTMGRP_LINK;// | RTMGRP_IPV4_ROUTE;

    int s = socket(AF_NETLINK, SOCK_DGRAM|SOCK_CLOEXEC, NETLINK_ROUTE);
    if ( s < 0) {
        ZITI_LOG(ERROR, "failed to open netlink socket: %d/%s", errno, strerror(errno));
    }
    if (bind(s, (struct sockaddr *)&local, sizeof(local)) < 0) {
        ZITI_LOG(ERROR, "failed to bind %d/%s", errno, strerror(errno));
    }

    CHECK_UV(uv_udp_init(loop, &dns_maintainer.nl_udp));
    uv_unref((uv_handle_t *) &dns_maintainer.nl_udp);
    CHECK_UV(uv_udp_open(&dns_maintainer.nl_udp, s));

    struct sockaddr_nl kern = {0};
    kern.nl_family = AF_NETLINK;
    kern.nl_groups = 0;

    CHECK_UV(uv_udp_recv_start(&dns_maintainer.nl_udp, nl_alloc, on_nl_message));

    uv_timer_init(loop, &dns_maintainer.update_timer);
    uv_unref((uv_handle_t *) &dns_maintainer.update_timer);
    do_dns_update(loop, 0);
}

static int tun_exclude_rt(netif_handle dev, uv_loop_t *l, const char *addr) {
    char cmd[1024];
    char route[128];
    FILE *cmdpipe = NULL;
    int n;

    n = snprintf(cmd, sizeof cmd,
        "ip -o route show match %s table all | "
        "awk '/dev %s/ { next; } { if (match($0, / metric ([^ ]+)/)) { metric = substr($0, RSTART, RLENGTH); } printf \"%%s %%s%%s\\n\", $2, $3, metric; }'",
        addr, dev->name);
    if (n > 0 && (size_t) n < sizeof cmd) {
        ZITI_LOG(DEBUG, "popen(%s)", cmd);
        cmdpipe = popen(cmd, "r");
    } else {
        errno = ENOMEM;
    }

    if (cmdpipe == NULL) {
        ZITI_LOG(WARN, "ip route cmd popen(%s) failed [%d:%s]", cmd, errno, strerror(errno));
        return -1;
    }

    errno = 0;
    size_t size = fread(route, 1, sizeof route, cmdpipe);
    int saved_errno = errno;
    int ferr = ferror(cmdpipe);
    (void) pclose(cmdpipe);
    if (ferr) {
        errno = saved_errno ? saved_errno : EIO;
        ZITI_LOG(WARN, "ip route cmd I/O failed [%d:%s]", errno, strerror(errno));
        return -1;
    }

    // only look at first line
    char *p = memchr(route, '\n', size);
    // was a full line read?
    if (p == NULL || p == route) {
        ZITI_LOG(WARN, "failed to retrieve destination route");
        return -1;
    }
    *p = 0;

    ZITI_LOG(DEBUG, "route is %s %s", addr, route);

    return run_command("ip route replace %s %s", addr, route);
}

static void cleanup_sock(const int *fd) {
    if (fd && *fd != -1) {
        close(*fd);
    }
}

static const char *get_tun_name(netif_handle tun) {
    return tun->name;
}

netif_driver tun_open(uv_loop_t *loop, uint32_t tun_ip, uint32_t dns_ip, const char *dns_block, char *error, size_t error_len) {
    if (error != NULL) {
        memset(error, 0, error_len * sizeof(char));
    }

    struct netif_handle_s *tun = calloc(1, sizeof(struct netif_handle_s));
    if (tun == NULL) {
        if (error != NULL) {
            snprintf(error, error_len, "failed to allocate tun");
        }
        return NULL;
    }

    if ((tun->fd = open(DEVTUN, O_RDWR|O_CLOEXEC)) < 0) {
        if (error != NULL) {
            snprintf(error, error_len,"open %s failed", DEVTUN);
        }
        free(tun);
        return NULL;
    }

    struct ifreq ifr = { .ifr_name = "ziti%d", .ifr_flags = IFF_TUN | IFF_NO_PI };

    if (ioctl(tun->fd, TUNSETIFF, &ifr) < 0) {
        if (error != NULL) {
            snprintf(error, error_len, "failed to open tun device:%s", strerror(errno));
        }
        tun_close(tun);
        return NULL;
    }

    strncpy(tun->name, ifr.ifr_name, sizeof(tun->name));

    struct netif_driver_s *driver = calloc(1, sizeof(struct netif_driver_s));
    if (driver == NULL) {
        if (error != NULL) {
            snprintf(error, error_len, "failed to allocate netif_device_s");
        }
        tun_close(tun);
        return NULL;
    }

    driver->handle       = tun;
    driver->read         = tun_read;
    driver->write        = tun_write;
    driver->uv_poll_init = tun_uv_poll_init;
    driver->add_route    = tun_add_route;
    driver->delete_route = tun_delete_route;
    driver->close        = tun_close;
    driver->exclude_rt   = tun_exclude_rt;
    driver->commit_routes = tun_commit_routes;
    driver->get_name = get_tun_name;

    __attribute__((cleanup(cleanup_sock))) int netdev = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (netdev == -1) {
        snprintf(error, error_len, "failed to create netdevice socket: %s", strerror(errno));
        tun_close(tun);
        return NULL;
    }

    struct sockaddr_in *ifr_addrp = (struct sockaddr_in* ) &ifr.ifr_addr;
    memset(ifr_addrp, 0, sizeof(struct sockaddr));
    ifr_addrp->sin_family = AF_INET;
    ifr_addrp->sin_addr.s_addr = tun_ip;

    if (ioctl(netdev, SIOCSIFADDR, &ifr) == -1) {
        snprintf(error, error_len, "failed to set interface address: %s", strerror(errno));
        tun_close(tun);
        return NULL;
    }
    memcpy(&driver->ip4addr, &ifr_addrp->sin_addr, sizeof(ifr_addrp->sin_addr));

    if (ioctl(netdev,SIOCGIFMTU, &ifr) == -1) {
        snprintf(error, error_len, "failed to get interface MTU: %s", strerror(errno));
        return NULL;
    }
    driver->mtu = ifr.ifr_mtu;

    ifr.ifr_flags = IFF_UP | IFF_RUNNING | IFF_NOARP | IFF_MULTICAST;
    if (ioctl(netdev, SIOCSIFFLAGS, &ifr) == -1) {
        snprintf(error, error_len, "failed to set tun up/running: %s", strerror(errno));
        tun_close(tun);
        return NULL;
    }

    if (dns_ip) {
        init_dns_maintainer(loop, tun->name, dns_ip);
    }

    if (dns_block) {
        run_command("ip route add %s dev %s", dns_block, tun->name);
    }

    return driver;
}

netif_driver tap_open(uv_loop_t *loop, char *error, size_t error_len) {
    if (error != NULL) {
        memset(error, 0, error_len * sizeof(char));
    }

    struct netif_handle_s *tap = calloc(1, sizeof(struct netif_handle_s));
    if (tap == NULL) {
        if (error != NULL) {
            snprintf(error, error_len, "failed to allocate tap");
        }
        return NULL;
    }

    if ((tap->fd = open(DEVTUN, O_RDWR|O_CLOEXEC)) < 0) {
        if (error != NULL) {
            snprintf(error, error_len,"open %s failed", DEVTUN);
        }
        free(tap);
        return NULL;
    }

    struct ifreq ifr = { .ifr_name = "ziti-tap%d", .ifr_flags = IFF_TAP | IFF_NO_PI };

    if (ioctl(tap->fd, TUNSETIFF, &ifr) < 0) {
        if (error != NULL) {
            snprintf(error, error_len, "failed to open tap device:%s", strerror(errno));
        }
        tun_close(tap);
        return NULL;
    }

    strncpy(tap->name, ifr.ifr_name, sizeof(tap->name));

    struct netif_driver_s *driver = calloc(1, sizeof(struct netif_driver_s));
    if (driver == NULL) {
        if (error != NULL) {
            snprintf(error, error_len, "failed to allocate netif_device_s");
        }
        tun_close(tap);
        return NULL;
    }

    driver->handle       = tap;
    driver->read         = tun_read;
    driver->write        = tun_write;
    driver->uv_poll_init = tun_uv_poll_init;
    driver->add_route    = tun_add_route;
    driver->delete_route = tun_delete_route;
    driver->close        = tun_close;
    driver->exclude_rt   = tun_exclude_rt;
    driver->commit_routes = tun_commit_routes;
    driver->get_name = get_tun_name;

    __attribute__((cleanup(cleanup_sock))) int netdev = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (netdev == -1) {
        snprintf(error, error_len, "failed to create netdevice socket: %s", strerror(errno));
        tun_close(tap);
        return NULL;
    }

    if (ioctl(netdev,SIOCGIFMTU, &ifr) == -1) {
        snprintf(error, error_len, "failed to get interface MTU: %s", strerror(errno));
        return NULL;
    }
    driver->mtu = ifr.ifr_mtu;

    /* the kernel should have given our interface a link-local hardware address.
     * configure the lwip netif with the actual interface address.
     *
     * wait for kernel to configure the interface. without this we get an uninitialized (an nonzero) value.
     * todo tried checking ifr_hwaddr.sa_family == ARPHRD_ETHER, maybe look for another way to validate hwaddr is ready.
     */
    uv_sleep(100);
    if (ioctl(netdev, SIOCGIFHWADDR, &ifr) < 0) {
        snprintf(error, error_len, "failed to set hardware address: %s", strerror(errno));
        tun_close(tap);
        return NULL;
    }
    memcpy(driver->hwaddr, ifr.ifr_hwaddr.sa_data, 6);
    driver->hwaddr_len = 6;
    ifr.ifr_flags = IFF_UP | IFF_RUNNING | IFF_NOARP | IFF_MULTICAST;

    if (ioctl(netdev, SIOCSIFFLAGS, &ifr) == -1) {
        snprintf(error, error_len, "failed to set tap up/running: %s", strerror(errno));
        tun_close(tap);
        return NULL;
    }

    return driver;
}