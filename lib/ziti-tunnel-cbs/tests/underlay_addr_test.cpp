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

#include "catch2/catch.hpp"
#include <string>
#include <uv.h>
#include "../underlay_addr.h"

// "ip:port" of a parsed address, "<none>" when parsing failed
static std::string parse(const char *tunnel_addr) {
    struct sockaddr_storage ss{};
    if (underlay_sockaddr_from_tunnel_addr(tunnel_addr, &ss) != 0) {
        CHECK(ss.ss_family == AF_UNSPEC);
        return "<none>";
    }
    char ip[64] = "";
    unsigned port = 0;
    if (ss.ss_family == AF_INET) {
        auto in4 = (const struct sockaddr_in *) &ss;
        uv_ip4_name(in4, ip, sizeof(ip));
        port = ntohs(in4->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        auto in6 = (const struct sockaddr_in6 *) &ss;
        uv_ip6_name(in6, ip, sizeof(ip));
        port = ntohs(in6->sin6_port);
    }
    return std::string(ip) + ":" + std::to_string(port);
}

TEST_CASE("underlay sockaddr from a tunnel address", "[underlay]") {
    CHECK(parse("tcp:10.0.0.5:80") == "10.0.0.5:80");
    CHECK(parse("udp:fd00::1:53") == "fd00::1:53");
    CHECK(parse("tcp:10.0.0.5") == "<none>");
    CHECK(parse("tcp:example.com:80") == "<none>");
    CHECK(parse("tcp:10.0.0.5:http") == "<none>");
    CHECK(parse("tcp:10.0.0.5:70000") == "<none>");
    CHECK(parse("0x0800") == "<none>");
    CHECK(parse(nullptr) == "<none>");
}
