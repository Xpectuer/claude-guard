#!/usr/bin/env python3
"""Stub-based tests for the 0.2.11 start/stop scripts.

Nothing here touches the real routing table, the real interfaces or the real
system proxy: the scripts are copied into a temp dir with their absolute tool
paths rewritten to stubs (`route`, `ifconfig`, `dscacheutil`, `dig`, `mihomo`)
that keep a small JSON route/interface table.

Coverage: the XNU `route change -host` longest-prefix disaster and the 0.2.9
exact delete+add fix; on-link gateway reuse or explicit pinning; ordinary and bound DNS/proxy
lookups including IFSCOPE; every foreign /1 and /2 (0/1, 64/2, 128/1, 192/2);
key-prefix escape rollback; TUN fake-ip DNS vs upstream fallback; auto-route
full/half/off; DNS session save/restore; old service/Tailscale preflight.

Run: python3 mvp/tests/route_cleanup_test.py
Exit 0 only when every scenario passes.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MVP = os.path.dirname(HERE)
START = os.path.join(MVP, "app", "Resources", "start-mihomo.sh")
STOP = os.path.join(MVP, "app", "Resources", "stop-mihomo.sh")
CLI_BODIES_DIR = None

ROUTE_STUB = r"""#!/usr/bin/env python3
import json, os, sys
state_path = os.path.join(os.environ["MVP_TEST_STATE"], "state.json")
def load():
    with open(state_path) as f: return json.load(f)
def save(s):
    with open(state_path, "w") as f: json.dump(s, f)
with open(os.path.join(os.environ["MVP_TEST_STATE"], "route.log"), "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
s = load()
args = sys.argv[1:]
if args and args[0] == "-n":
    args = args[1:]

if args[1:2] == ["-inet6"]:
    if args[0] == "delete":
        s["interfaces"][args[4]]["reject"].remove(args[2])
        save(s); sys.exit(0)
    if args[0] == "add":
        if args[2] == s.get("v6_conflict"): sys.exit(1)
        iface = s["interfaces"][args[4]]
        assert iface.get("inet6") and args[3:] == ["-interface", args[4], "-reject"]
        iface.setdefault("reject", []).append(args[2])
        save(s); sys.exit(0)
    if args[0] == "get":
        prefix = "8000::/1" if args[2].startswith("8") else "::/1"
        for name, iface in s["interfaces"].items():
            if prefix in iface.get("reject", []):
                print("interface:", "en0" if args[2] == s.get("v6_escape") else name)
                print("flags:", "<UP,STATIC>" if s.get("v6_open") else "<UP,REJECT,STATIC>")
                sys.exit(0)
    sys.exit(1)

def ip_to_int(ip):
    o = [int(x) for x in ip.split(".")]
    return (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]

def default_flags(key, r):
    if r.get("flags"):
        return list(r["flags"])
    if key == "default":
        fl = ["UP", "DONE", "STATIC", "PRCLONING", "GLOBAL"]
        if r.get("gateway"): fl.insert(1, "GATEWAY")
        return fl
    if key.startswith("host:"):
        fl = ["UP", "HOST", "DONE", "STATIC"]
        if r.get("gateway"): fl.insert(1, "GATEWAY")
        if r.get("ifscope"): fl.extend(["IFSCOPE", "IFREF"])
        return fl
    fl = ["UP", "DONE", "STATIC", "PRCLONING"]
    if r.get("gateway"): fl.insert(1, "GATEWAY")
    if r.get("ifscope"): fl.extend(["IFSCOPE", "IFREF"])
    return fl

def dest_label(key):
    if key == "default": return "default"
    if key.startswith("host:"): return key[5:]
    net, _, _ = key.partition("/")
    return net

def lpm_find(dest, ifscope=None):
    routes = s["routes"]
    if dest == "default":
        r = routes.get("default")
        return ("default", r) if r else (None, None)
    try:
        val = ip_to_int(dest)
    except Exception:
        val = None

    def match_pool(pool):
        if "scoped:" + dest in pool: return ("host:" + dest, pool["scoped:" + dest])
        hk = "host:" + dest
        if hk in pool:
            return (hk, pool[hk])
        best_k, best_r, bestlen = None, None, -1
        for k, v in pool.items():
            if k.startswith("host:") or k == "default": continue
            net, _, plen = k.partition("/")
            try:
                nval = ip_to_int(net)
                plen = int(plen)
            except Exception:
                continue
            mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen else 0
            if val is not None and (val & mask) == (nval & mask) and plen > bestlen:
                best_k, best_r, bestlen = k, v, plen
        if best_r is not None:
            return (best_k, best_r)
        if "default" in pool:
            return ("default", pool["default"])
        return (None, None)

    if ifscope is not None:
        scoped_pool = {k: v for k, v in routes.items() if v.get("ifscope") == ifscope}
        k, r = match_pool(scoped_pool)
        if r is not None:
            return (k, r)
        # XNU scoped lookup falls back to unscoped routes on the same interface.
        unscoped_same_if = {k: v for k, v in routes.items() if not v.get("ifscope") and v.get("iface") == ifscope}
        return match_pool(unscoped_same_if)

    if s.get("air_scope") and "scoped:" + dest in routes:
        return ("host:" + dest, routes["scoped:" + dest])
    unscoped_pool = {k: v for k, v in routes.items() if not v.get("ifscope")}
    return match_pool(unscoped_pool)

if args and args[0] == "get":
    rest = args[1:]
    q_scope = None
    if len(rest) >= 3 and rest[0] == "-ifscope":
        q_scope = rest[1]
        dest = rest[2]
    elif len(rest) >= 1:
        dest = rest[0]
    else:
        sys.exit(2)
    if s.get("lose_after_check") == dest and q_scope and "host:" + dest in s["routes"]:
        # Scoped lookup still succeeds. The following unscoped lookup must fail.
        del s["routes"]["host:" + dest]
        save(s)
    k, r = lpm_find(dest, ifscope=q_scope)
    if not r:
        sys.exit(1)
    if s.get("air_scope") == "on-link" and r.get("ifscope"):
        # Air returns an on-link (-interface en0) reply even for ordinary get.
        r = dict(r, gateway=None)
    flags = default_flags(k, r)
    dlabel = dest_label(k)
    if s.get("scoped_gateway") == dest and k.startswith("host:"):
        flags = ["UP", "HOST", "DONE", "LLINFO", "WASCLONED", "IFSCOPE", "IFREF", "ROUTER"]
    if s.get("fake_wascloned_host") and k.startswith("host:"):
        flags = ["UP", "HOST", "DONE", "WASCLONED"]
        if r.get("ifscope"): flags.extend(["IFSCOPE", "IFREF"])
    if s.get("fake_subnet_dest") and k.startswith("host:"):
        dlabel = "128.0.0.0"
        flags = ["UP", "GATEWAY", "DONE", "STATIC", "PRCLONING"]
    print("   route to: %s" % dest)
    print("destination: %s" % dlabel)
    if r.get("gateway"): print("    gateway: %s" % r["gateway"])
    print("  interface: %s" % r["iface"])
    print("      flags: <%s>" % ",".join(flags))
    sys.exit(0)

if not args:
    sys.exit(2)
op = args[0]
if op not in ("change", "add", "delete"): sys.exit(2)

if "-host" in args:
    ip = args[args.index("-host") + 1]
    key = "host:" + ip
    ifscope = args[args.index("-ifscope") + 1] if "-ifscope" in args else None
    if ifscope: key = "scoped:" + ip
    if op == "delete":
        # XNU RTM_DELETE uses rnh_deladdr (exact host match, never deletes parent subnets).
        cur = s["routes"].get(key)
        if cur is not None and cur.get("ifscope") == ifscope:
            del s["routes"][key]
            save(s)
            sys.exit(0)
        sys.exit(1)
    # The gateway /32 is a direct -interface route; dropping it would abort in
    # ensure_gateway_route before the DNS/proxy target is exercised. Keep the
    # gateway and drop only the via-gateway targets.
    if s.get("drop_host_routes") and "-interface" not in args: sys.exit(0)
    if s.get("reject_unscoped_host") and ifscope is None and "-interface" not in args: sys.exit(1)
    if s.get("reject_ifscope") and ifscope is not None: sys.exit(1)
    if "-interface" in args:
        iface = args[args.index("-interface") + 1]; gw = None
    else:
        gw = args[args.index("-host") + 2]
        if ifscope is not None:
            iface = ifscope
        else:
            # Resolve gateway interface through gateways map or routing table.
            iface = s["gateways"].get(gw)
            if not iface:
                _, gr = lpm_find(gw, ifscope=None)
                iface = gr["iface"] if gr else "unknown"
    if op == "change":
        # Simulate REAL XNU RTM_CHANGE: route.c omits RTA_NETMASK, rtsock.c uses
        # rt_lookup -> radix longest-prefix match, and overwrites the matched
        # entry (even a parent subnet like 64.0.0.0/2 or 128.0.0.0/1!) in place
        # without checking RTF_HOST.
        mk, mr = lpm_find(ip, ifscope=ifscope)
        if mr is None:
            sys.exit(1)
        new_entry = {"iface": iface, "gateway": gw}
        if mr.get("ifscope"):
            new_entry["ifscope"] = mr["ifscope"]
        s["routes"][mk] = new_entry
        save(s)
        sys.exit(0)
    # op == "add"
    if key in s["routes"] and s["routes"][key].get("ifscope") == ifscope:
        sys.exit(1)
    if s.get("ifscope_hidden") and ifscope is not None:
        # Worst case: -ifscope is accepted silently, but no valid scoped entry
        # appears in the routing table.
        s.setdefault("hidden_routes", {})[key] = {"iface": ifscope}
        save(s); sys.exit(0)
    entry = {"iface": iface, "gateway": gw}
    if ifscope is not None:
        entry["ifscope"] = ifscope
    s["routes"][key] = entry
    corrupt = s.get("corrupt_prefix_on_host_add")
    if corrupt:
        for ck, cv in corrupt.items():
            s["routes"][ck] = dict(cv)
    save(s); sys.exit(0)

if "-net" in args:
    key = args[args.index("-net") + 1]
    if op == "delete":
        s["routes"].pop(key, None); save(s); sys.exit(0)
    if s.get("reject_net_routes"):
        sys.stderr.write("route: writing to routing socket: Network is down\n")
        sys.exit(1)
    if s.get("drop_net_routes"):
        # Accept silently, install nothing: the Air's 0.2.5 0/1 path failed
        # without a command error, so the script must verify, not trust rc.
        sys.exit(0)
    if op == "change" and key not in s["routes"]: sys.exit(1)
    if op == "add" and key in s["routes"]: sys.exit(1)
    iface = args[args.index("-interface") + 1] if "-interface" in args else "unknown"
    s["routes"][key] = {"iface": iface, "gateway": None}
    if s.get("drop_host_on_tun_takeover"):
        for k in list(s["routes"]):
            if k.startswith("host:"): del s["routes"][k]
    save(s); sys.exit(0)
sys.exit(2)
"""

NETSTAT_STUB = r"""#!/usr/bin/env python3
import json, os, sys
with open(os.path.join(os.environ["MVP_TEST_STATE"], "state.json")) as f: s = json.load(f)
if sys.argv[1:] == ["-rn", "-f", "inet6"]:
    for name, iface in s["interfaces"].items():
        for prefix in iface.get("reject", []):
            print(prefix, "link#17", "URS", name)
    sys.exit(0)
if sys.argv[1:] != ["-rn", "-f", "inet"]: sys.exit(2)
print("Routing tables")
print("")
print("Internet:")
print("Destination        Gateway            Flags               Netif Expire")
default = s["routes"].get("default")
if default:
    print("%-18s %-18s %-19s %s" % ("default", default.get("gateway") or "link#0", "UGScg", default["iface"]))
for key, r in s["routes"].items():
    if key == "default": continue
    if key.startswith(("host:", "scoped:")):
        dest = key.split(":")[1] + "/32"
        flags = "UGHSI" if r.get("ifscope") else "UGHS"
    elif key == "0.0.0.0/1":
        dest = "0/1"
        flags = "UGSc" if r.get("gateway") else "USc"
    elif key == "64.0.0.0/2":
        dest = "64.0/2"
        flags = "UGSc" if r.get("gateway") else "USc"
    elif key == "128.0.0.0/1":
        dest = "128.0/1"
        flags = "UGSc" if r.get("gateway") else "USc"
    else:
        dest = key
        flags = "UGSc" if r.get("gateway") else "USc"
    gw = r.get("gateway") or "link#17"
    print("%-18s %-18s %-19s %s" % (dest, gw, flags, r["iface"]))
sys.exit(0)
"""

NETWORKSETUP_STUB = r"""#!/usr/bin/env python3
import json, os, sys
state_path = os.path.join(os.environ["MVP_TEST_STATE"], "state.json")
with open(state_path) as f: s = json.load(f)
args = sys.argv[1:]
with open(os.path.join(os.environ["MVP_TEST_STATE"], "networksetup.log"), "a") as f:
    f.write(" ".join(args) + "\n")
def save():
    with open(state_path, "w") as f: json.dump(s, f)
if not args: sys.exit(2)
cmd = args[0]
if cmd == "-listnetworkserviceorder":
    print("An asterisk (*) denotes that a network service is disabled.")
    for i, pair in enumerate(s["services"]):
        svc, dev = pair
        print("(%d) %s" % (i + 1, svc))
        print("(Hardware Port: %s, Device: %s)" % (svc, dev))
        print("")
    sys.exit(0)
if cmd == "-listallnetworkservices":
    print("An asterisk (*) denotes that a network service is disabled.")
    for pair in s["services"]: print(pair[0])
    sys.exit(0)
if cmd == "-getdnsservers":
    svc = args[1]
    ips = s["service_dns"].get(svc, [])
    if not ips:
        print("There aren't any DNS Servers set on %s." % svc)
    else:
        for ip in ips: print(ip)
    sys.exit(0)
if cmd == "-setdnsservers":
    svc = args[1]
    rest = args[2:]
    s["service_dns"][svc] = [] if rest == ["Empty"] or not rest else rest
    save(); sys.exit(0)
sys.exit(2)
"""

SCUTIL_STUB = r"""#!/usr/bin/env python3
import json, os, sys
with open(os.path.join(os.environ["MVP_TEST_STATE"], "state.json")) as f: s = json.load(f)
if sys.argv[1:] != ["--dns"]:
    sys.exit(2)
print("DNS configuration")
print("")
for i, r in enumerate(s.get("dns_resolvers", [])):
    print("resolver #%d" % (i + 1))
    if r.get("domain"): print("  domain   : %s." % r["domain"])
    for j, ns in enumerate(r["nameservers"]):
        print("  nameserver[%d] : %s" % (j, ns))
    if r.get("if_index"): print("  if_index : %s" % r["if_index"])
    print("  flags    : %s" % ", ".join(r.get("flags", ["Request A records"])))
    print("")
"""

KILLALL_STUB = r"""#!/usr/bin/env python3
import os, sys
with open(os.path.join(os.environ["MVP_TEST_STATE"], "flush.log"), "a") as f:
    f.write("killall " + " ".join(sys.argv[1:]) + "\n")
sys.exit(0)
"""

LAUNCHCTL_STUB = r"""#!/usr/bin/env python3
import json, os, sys
with open(os.path.join(os.environ["MVP_TEST_STATE"], "state.json")) as f: s = json.load(f)
args = sys.argv[1:]
# 0.2.6: the script/preflight ask launchd's system domain. A booted-out
# service keeps its plist but is not loaded, so `print` must fail.
if args == ["print", "system/com.claudeguard.service"]:
    if s.get("legacy_launchd"):
        print("com.claudeguard.service = {")
        print("\tactive count = 1")
        print("}")
        sys.exit(0)
    sys.stderr.write("Could not find service \"com.claudeguard.service\" in domain for system\n")
    sys.exit(113)
if args == ["list"]:
    print("PID\tStatus\tLabel")
    print("-\t0\tcom.apple.example")
    if s.get("legacy_launchd"):
        print("-\t0\tcom.claudeguard.service")
    sys.exit(0)
sys.exit(2)
"""

PGREP_STUB = r"""#!/usr/bin/env python3
import json, os, sys
with open(os.path.join(os.environ["MVP_TEST_STATE"], "state.json")) as f: s = json.load(f)
if s.get("legacy_process"):
    print(s.get("legacy_pid", 549))
    sys.exit(0)
sys.exit(1)
"""

IFCONFIG_STUB = r"""#!/usr/bin/env python3
import json, os, sys
state_path = os.path.join(os.environ["MVP_TEST_STATE"], "state.json")
def load():
    with open(state_path) as f: return json.load(f)
def save(s):
    with open(state_path, "w") as f: json.dump(s, f)
def render(name, i):
    flags = "UP,POINTOPOINT,RUNNING,MULTICAST" if i.get("up", True) else "POINTOPOINT,MULTICAST"
    print("%s: flags=8051<%s> mtu 1500" % (name, flags))
    if i.get("inet6"):
        print(" inet6", i["inet6"], "prefixlen 128")
    if i.get("inet"):
        print("\tinet %s netmask 0xffffffff" % i["inet"])
s = load(); args = sys.argv[1:]
if not args: sys.exit(2)
if args[0] == "-a":
    for name, i in s["interfaces"].items(): render(name, i)
    sys.exit(0)
name = args[0]
if name not in s["interfaces"]:
    sys.stderr.write("ifconfig: interface %s does not exist\n" % name); sys.exit(1)
if len(args) == 1:
    render(name, s["interfaces"][name]); sys.exit(0)
cmd = args[1]
if cmd == "inet6":
    if args[-1] == "-alias":
        del s["interfaces"][name]["inet6"]; save(s); sys.exit(0)
    s["interfaces"][name]["inet6"] = args[2]; save(s); sys.exit(0)
if cmd == "down":
    s["interfaces"][name]["up"] = False; save(s); sys.exit(0)
if cmd == "destroy":
    if not s.get("destroy_supported", True):
        sys.stderr.write("ifconfig: SIOCIFDESTROY: Invalid argument\n"); sys.exit(1)
    del s["interfaces"][name]
    for k in list(s["routes"]):
        if s["routes"][k].get("iface") == name:
            del s["routes"][k]
    fb = s.get("fallback_default")
    if fb and "default" not in s["routes"]:
        s["routes"]["default"] = fb
    save(s); sys.exit(0)
sys.exit(2)
"""

DSCACHEUTIL_STUB = r"""#!/usr/bin/env python3
import json, os, sys
state_path = os.path.join(os.environ["MVP_TEST_STATE"], "state.json")
with open(state_path) as f: s = json.load(f)
args = sys.argv[1:]
if args == ["-flushcache"]:
    with open(os.path.join(os.environ["MVP_TEST_STATE"], "flush.log"), "a") as f:
        f.write("dscacheutil -flushcache\n")
    sys.exit(0)
name = args[args.index("-a") + 2] if "-a" in args and args.index("-a") + 2 < len(args) else ""
ips = s.get("dns", {}).get(name, [])
if not ips: sys.exit(1)
for ip in ips: print("ip_address: %s" % ip)
sys.exit(0)
"""

DIG_STUB = r"""#!/usr/bin/env python3
import json, os, sys
state_path = os.path.join(os.environ["MVP_TEST_STATE"], "state.json")
with open(state_path) as f: s = json.load(f)
name = sys.argv[-1]
for ip in s.get("dns", {}).get(name, []): print(ip)
sys.exit(0)
"""

MIHOMO_STUB = r"""#!/usr/bin/env python3
import json, os, signal, sys, time
state_path = os.path.join(os.environ["MVP_TEST_STATE"], "state.json")
def load():
    with open(state_path) as f: return json.load(f)
def save(s):
    with open(state_path, "w") as f: json.dump(s, f)
def note(line):
    with open(os.path.join(os.environ["MVP_TEST_STATE"], "route.log"), "a") as f:
        f.write(line + "\n")
if "-t" in sys.argv: sys.exit(0)
s = load()
tun = s.get("tun_on_start")
if tun:
    s["interfaces"][tun] = {"inet": "198.18.0.1", "up": True}
    # 0.2.6: tun.auto-route is true, so the core installs both halves. Modes:
    #   full -> both (the Air 0.2.3/0.2.4 behaviour), half -> only 128/1,
    #   off  -> neither (the 0.2.5 silent failure the script must catch).
    mode = s.get("auto_route", "full")
    halves = ["0.0.0.0/1", "128.0.0.0/1"]
    if mode == "macos_8prefix":
        # Real macOS mihomo auto-route installs 8 prefixes covering 1.0.0.0-255.255.255.255.
        halves = [
            "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
            "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1",
        ]
    if mode == "half": halves = ["128.0.0.0/1"]
    if mode == "off": halves = []
    if mode == "foreign":
        # 0.2.7 race: the core's upper half is immediately replaced by an en0
        # route (old killswitch / FlClash). The script must not delete it.
        halves = []
        s["routes"]["128.0.0.0/1"] = {"iface": "en0", "gateway": s["routes"]["default"]["gateway"]}
        note("auto-route left 128.0.0.0/1 on en0 (foreign)")
    for key in halves:
        s["routes"][key] = {"iface": tun, "gateway": None}
        note("auto-route add -net %s -interface %s" % (key, tun))
    if s.get("drop_host_on_tun_takeover"):
        for k in list(s["routes"]):
            if k.startswith("host:"): del s["routes"][k]
    save(s)
def on_term(signum, frame):
    s = load()
    tun = s.get("tun_on_start")
    if tun and not s.get("leave_tun_on_exit"):
        s["interfaces"].pop(tun, None)
        for k in list(s["routes"]):
            if s["routes"][k].get("iface") == tun:
                del s["routes"][k]
        save(s)
    sys.exit(0)
signal.signal(signal.SIGTERM, on_term)
while True: time.sleep(0.2)
"""

CONFIG = """# Claude Guard MVP test runtime config
mode: rule
dns:
  enable: true
  interface-name: "en0"
  auto-detect-interface: false
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - 223.5.5.5
proxies:
  - name: PROXY
    type: vless
    server: "{proxy}"
    port: 443
tun:
  enable: true
rules:
  - MATCH,DIRECT
"""


_UNSET = object()


class Env:
    def __init__(self, name, tun="utun11", proxy="140.235.96.213", default_iface="en0",
                 gateway="192.168.5.1", tun_on_start=_UNSET):
        self.name = name
        self.dir = tempfile.mkdtemp(prefix="cg-mvp-test-")
        self.runtime = os.path.join(self.dir, "runtime")
        self.res = os.path.join(self.dir, "res")
        self.bin = os.path.join(self.dir, "bin")
        self.state_path = os.path.join(self.dir, "state.json")
        self.log_path = os.path.join(self.dir, "route.log")
        for d in (self.runtime, self.res, self.bin):
            os.makedirs(d)

        stubs = {
            "route": ROUTE_STUB,
            "ifconfig": IFCONFIG_STUB,
            "dscacheutil": DSCACHEUTIL_STUB,
            "dig": DIG_STUB,
            "netstat": NETSTAT_STUB,
            "networksetup": NETWORKSETUP_STUB,
            "scutil": SCUTIL_STUB,
            "killall": KILLALL_STUB,
            "launchctl": LAUNCHCTL_STUB,
            "pgrep": PGREP_STUB,
        }
        for name_, body in stubs.items():
            self._write(os.path.join(self.bin, name_), body)
        self._write(os.path.join(self.res, "mihomo"), MIHOMO_STUB)

        self.state = {
            "interfaces": {
                "en0": {"inet": "192.168.5.9", "up": True},
                "lo0": {"inet": "127.0.0.1", "up": True},
            },
            "routes": {"default": {"iface": default_iface, "gateway": gateway}},
            "gateways": {gateway: default_iface},
            "dns": {},
            "destroy_supported": True,
            "tun_on_start": tun if tun_on_start is _UNSET else tun_on_start,
            "leave_tun_on_exit": False,
            "fallback_default": {"iface": default_iface, "gateway": gateway} if default_iface == "en0" else None,
            # 0.2.5: one Wi-Fi service on en0 with a pre-session DNS, no Tailscale
            # override, no legacy daemon, unless a scenario changes these.
            "services": [["Wi-Fi", default_iface]],
            "service_dns": {"Wi-Fi": ["9.9.9.9"]},
            "dns_resolvers": [{"nameservers": ["9.9.9.9"]}],
            "legacy_process": False,
            "legacy_pid": 549,
            "legacy_launchd": False,
            # 0.2.6: a booted-out service leaves this plist behind; the script
            # must not warn on the file alone.
            "legacy_plist": True,
            "reject_ifscope": False,
            "ifscope_hidden": False,
            # 0.2.6: how the core's auto-route behaves on start.
            "auto_route": "full",
            "drop_net_routes": False,
        }
        self.save()
        self._prepare_script(START, "start-mihomo.sh")
        self._prepare_script(STOP, "stop-mihomo.sh")
        self.write_config(proxy)

    def _write(self, path, body):
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, 0o755)

    def _prepare_script(self, src, name):
        if CLI_BODIES_DIR:
            body_name = "start-body" if name == "start-mihomo.sh" else "stop-body"
            with open(os.path.join(CLI_BODIES_DIR, body_name)) as f:
                body = f.read()
            if body_name == "start-body":
                assert 'if [ "$CFG_OWNER" != root ]' in body, "start-body must require root-owned runtime.yaml"
                body = body.replace('if [ "$CFG_OWNER" != root ]', 'if [ "$CFG_OWNER" != "$CONSOLE_USER" ]', 1)
            assert "chown " not in body, f"{body_name} must not chown"
            assert "route change -host" not in body and "route -n change -host" not in body, f"{body_name} must not call route change -host"
            text = (
                "#!/bin/bash -p\n"
                "set -u\n"
                'CONSOLE_USER="$(id -un)"\n'
                'RES="%s"\n'
                'RUNTIME_DIR="%s"\n'
                % (self.res, self.runtime)
            ) + body
        else:
            with open(src) as f:
                text = f.read()
            text = text.replace(
                'RUNTIME_DIR="$CONSOLE_HOME/Library/Application Support/ClaudeGuardMVP"',
                'RUNTIME_DIR="%s"' % self.runtime,
            )
        for tool in ("/sbin/route", "/sbin/ifconfig", "/usr/bin/dscacheutil", "/usr/bin/dig",
                     "/usr/sbin/netstat", "/usr/sbin/networksetup", "/usr/sbin/scutil",
                     "/usr/bin/killall", "/bin/launchctl", "/usr/bin/pgrep"):
            text = text.replace(tool, os.path.basename(tool))
        self._write(os.path.join(self.res, name), text)

    def write_config(self, proxy):
        with open(os.path.join(self.runtime, "runtime.yaml"), "w") as f:
            f.write(CONFIG.format(proxy=proxy))

    def save(self):
        with open(self.state_path, "w") as f:
            json.dump(self.state, f)

    def load(self):
        with open(self.state_path) as f:
            self.state = json.load(f)
        return self.state

    def route_log(self):
        if not os.path.exists(self.log_path):
            return []
        with open(self.log_path) as f:
            return f.read().splitlines()

    def networksetup_log(self):
        path = os.path.join(self.dir, "networksetup.log")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return f.read().splitlines()

    def flush_log(self):
        path = os.path.join(self.dir, "flush.log")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return f.read().splitlines()

    def dns_session_path(self):
        return os.path.join(self.runtime, "dns-session")

    def service_dns(self, service="Wi-Fi"):
        return self.load().get("service_dns", {}).get(service, [])

    def run(self, script, timeout=60):
        env = dict(os.environ)
        env["MVP_TEST_STATE"] = self.dir
        env["PATH"] = self.bin + os.pathsep + env.get("PATH", "")
        return subprocess.run(
            ["/bin/sh", os.path.join(self.res, script)],
            capture_output=True, text=True, env=env, timeout=timeout,
        )

    def iface(self, name):
        return self.load()["interfaces"].get(name)

    def route(self, key):
        return self.load()["routes"].get(key)

    def kill_mihomo(self):
        pidf = os.path.join(self.runtime, "mihomo.pid")
        if not os.path.exists(pidf):
            return
        with open(pidf) as f:
            raw = f.read().strip()
        if raw.isdigit():
            try:
                os.kill(int(raw), 9)
            except OSError:
                pass

    def cleanup(self):
        self.kill_mihomo()
        shutil.rmtree(self.dir, ignore_errors=True)


class Test:
    def __init__(self, quiet=False):
        self.passed = 0
        self.failed = 0
        self.quiet = quiet
        self.lines = []

    def check(self, name, ok, detail=""):
        if ok:
            self.passed += 1
            line = "  PASS  %s" % name
        else:
            self.failed += 1
            line = "  FAIL  %s%s" % (name, (" — %s" % detail) if detail else "")
        if self.quiet:
            self.lines.append(line)
        else:
            print(line)

    def summary(self):
        print("summary: %d passed, %d failed" % (self.passed, self.failed))
        return self.failed == 0


def scenario_happy(t, e, proxy="140.235.96.213"):
    print("\n== happy path: auto-route takes 0/1, then host routes keep en0")
    r = e.run("start-mihomo.sh")
    e.load()
    t.check("start rc=0", r.returncode == 0, "rc=%s out=%s" % (r.returncode, r.stderr[-500:]))
    for ip in ("223.5.5.5", "119.29.29.29", proxy):
        route = e.route("host:" + ip)
        t.check("host route %s -> en0" % ip, route is not None and route.get("iface") == "en0", str(route))
    for key, probe in (("0.0.0.0/1", "1.1.1.1"), ("128.0.0.0/1", "128.1.1.1")):
        route = e.route(key)
        t.check("%s -> utun11" % key, route is not None and route.get("iface") == "utun11", str(route))
    log = e.route_log()
    auto_lines = [i for i, line in enumerate(log) if line.startswith("auto-route add -net")]
    host_lines = [i for i, line in enumerate(log) if "-host" in line]
    t.check("core auto-route installed both halves", len(auto_lines) == 2, "\n".join(log))
    t.check("host routes installed after auto-route",
            host_lines and auto_lines and min(host_lines) > max(auto_lines),
            "auto=%s host=%s" % (auto_lines, host_lines))
    t.check("gateway is pinned with an unscoped /32 on en0",
            any("-host 192.168.5.1 -interface en0" in line for line in log),
            "\n".join(log[i] for i in host_lines[:6]))
    t.check("host routes are unscoped /32 via the pinned gateway",
            any("-host 223.5.5.5 192.168.5.1" in line and "-ifscope" not in line for line in log),
            "\n".join(log[i] for i in host_lines[:6]))
    t.check("unscoped lookup for 223.5.5.5 is en0 via the gateway",
            e.route("host:223.5.5.5") == {"iface": "en0", "gateway": "192.168.5.1"},
            str(e.route("host:223.5.5.5")))
    t.check("tun.name records utun11", os.path.exists(os.path.join(e.runtime, "tun.name"))
            and open(os.path.join(e.runtime, "tun.name")).read().strip() == "utun11")
    t.check("output says auto-route took both halves", "auto-route took 0.0.0.0/1 + 128.0.0.0/1 -> utun11" in r.stderr,
            r.stderr[-600:])
    t.check("output says host routes survived", "host routes survived TUN takeover" in r.stderr)
    # 0.2.7: the final lookup check and the ownership record.
    t.check("final lookup check passed before success",
            "final lookup check: 1.1.1.1 + 128.1.1.1 -> utun11" in r.stderr, r.stderr[-700:])
    owned = os.path.join(e.runtime, "routes-owned")
    body = open(owned).read() if os.path.exists(owned) else ""
    t.check("start writes routes-owned", os.path.exists(owned))
    t.check("routes-owned is mode 600", os.path.exists(owned) and (os.stat(owned).st_mode & 0o777) == 0o600)
    t.check("routes-owned records the TUN and both halves",
            "tun: utun11" in body and "half: 0.0.0.0/1" in body and "half: 128.0.0.0/1" in body, body)
    t.check("routes-owned records the gateway /32 it added",
            "gateway: 192.168.5.1" in body, body)
    for ip in ("223.5.5.5", "119.29.29.29", proxy):
        t.check("routes-owned records host %s" % ip, "host: %s" % ip in body, body)
    t.check("output says the owned routes were recorded",
            "owned routes recorded: 0.0.0.0/1 + 128.0.0.0/1 + host routes -> en0" in r.stderr,
            r.stderr[-700:])
    # 0.2.5 system DNS session.
    session = e.dns_session_path()
    body = open(session).read() if os.path.exists(session) else ""
    t.check("start writes a DNS session file", os.path.exists(session))
    t.check("DNS session records the service and the original server",
            "service: Wi-Fi" in body and "dns: 9.9.9.9" in body, body)
    t.check("session file is mode 600", os.path.exists(session) and (os.stat(session).st_mode & 0o777) == 0o600)
    t.check("Wi-Fi DNS is 223.5.5.5 + 119.29.29.29 for the session",
            e.service_dns() == ["223.5.5.5", "119.29.29.29"], str(e.service_dns()))
    t.check("start flushes the DNS cache and mDNSResponder",
            "dscacheutil -flushcache" in e.flush_log() and "killall -HUP mDNSResponder" in e.flush_log())
    return r


def scenario_stop_destroy(t):
    print("\n== stop destroys the recorded TUN and restores this session's DNS")
    e = Env("happy")
    try:
        start = scenario_happy(t, e)
        t.check("IPv6 both halves rejected", (e.iface("utun11") or {}).get("reject") == ["::/1", "8000::/1"])
        t.check("Claude IPv6 checked twice", e.route_log().count("-n get -inet6 2607:6bc0::10") == 2)
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", stop.returncode == 0, "rc=%s out=%s" % (stop.returncode, stop.stderr[-300:]))
        t.check("utun11 gone", e.iface("utun11") is None)
        t.check("tun.name removed", not os.path.exists(os.path.join(e.runtime, "tun.name")))
        t.check("0/1 routes gone", e.route("0.0.0.0/1") is None and e.route("128.0.0.0/1") is None)
        t.check("runtime.yaml removed", not os.path.exists(os.path.join(e.runtime, "runtime.yaml")))
        t.check("start reported pid", "started pid" in start.stdout)
        t.check("stop restores the pre-session DNS", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("stop deletes the DNS session file", not os.path.exists(e.dns_session_path()))
        t.check("stop flushed the DNS cache again",
                e.flush_log().count("dscacheutil -flushcache") >= 2
                and e.flush_log().count("killall -HUP mDNSResponder") >= 2)
        t.check("stop log names the restore", "system DNS restored on Wi-Fi: 9.9.9.9" in stop.stderr, stop.stderr[-400:])
        # 0.2.7: the /32 host routes and the ownership record are this session's.
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            t.check("owned host route %s removed by stop" % ip, e.route("host:" + ip) is None,
                    str(e.route("host:" + ip)))
        t.check("routes-owned removed", not os.path.exists(os.path.join(e.runtime, "routes-owned")))
        t.check("stop log reports the removed host routes",
                "removed owned host routes:" in stop.stderr, stop.stderr[-500:])
        t.check("stop reports both halves were already gone with the TUN",
                "MVP route 0.0.0.0/1 already gone (TUN teardown)" in stop.stderr
                and "MVP route 128.0.0.0/1 already gone (TUN teardown)" in stop.stderr,
                stop.stderr[-600:])
    finally:
        e.cleanup()


def scenario_domain_proxy(t):
    print("\n== proxy server given as a name is resolved before the TUN")
    e = Env("domain", proxy="relay.example.test")
    e.state["dns"]["relay.example.test"] = ["203.0.113.7"]
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=0", r.returncode == 0, r.stderr[-400:])
        route = e.route("host:203.0.113.7")
        t.check("resolved proxy IP has an en0 host route", route is not None and route.get("iface") == "en0", str(route))
        t.check("log records the resolution", "resolved to 203.0.113.7" in r.stderr)
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()


def scenario_unresolvable_proxy(t):
    print("\n== unresolvable proxy name refuses to start")
    e = Env("noresolve", proxy="missing.example.test")
    try:
        r = e.run("start-mihomo.sh")
        t.check("start rc=16", r.returncode == 16, "rc=%s" % r.returncode)
        t.check("error names the proxy", "cannot resolve proxy server missing.example.test" in r.stderr, r.stderr[-300:])
        t.check("no TUN left behind", e.iface("utun11") is None)
    finally:
        e.cleanup()


def scenario_no_physical_default(t):
    print("\n== default route on a tunnel: exit 16 before mihomo starts")
    e = Env("tun-default", default_iface="utun11", gateway=None, tun_on_start="utun11")
    e.state["interfaces"]["utun11"] = {"inet": "198.18.0.1", "up": True}
    e.state["gateways"] = {}
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        t.check("start rc=16", r.returncode == 16, "rc=%s" % r.returncode)
        t.check("error says tunnel, not physical", "not a physical interface" in r.stderr, r.stderr[-300:])
        t.check("no pid file", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
    finally:
        e.cleanup()


def scenario_host_route_lost(t):
    print("\n== host route lost after the /1 takeover: re-install fails, abort 16, destroy the TUN")
    e = Env("host-lost")
    # 0.2.6: auto-route took 0/1, but a /32 that cannot be (re)installed must
    # still fail the start rather than leave DNS going into the tunnel.
    e.state["drop_host_on_tun_takeover"] = True
    e.state["drop_host_routes"] = True
    e.state["leave_tun_on_exit"] = True
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=16", r.returncode == 16, "rc=%s" % r.returncode)
        t.check("error names the DNS target and actual interface",
                "DNS/proxy host route for 223.5.5.5 uses utun11 after TUN takeover, expected en0" in r.stderr,
                r.stderr[-500:])
        t.check("abort destroyed utun11", e.iface("utun11") is None)
        t.check("abort removed tun.name", not os.path.exists(os.path.join(e.runtime, "tun.name")))
        t.check("abort removed pid", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
        t.check("abort never touched system DNS", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("DNS unchanged until physical routes pass",
                not any("-setdnsservers" in line for line in e.networksetup_log()))
        t.check("abort left no DNS session file", not os.path.exists(e.dns_session_path()))
        t.check("abort flushed the DNS cache",
                "dscacheutil -flushcache" in e.flush_log() and "killall -HUP mDNSResponder" in e.flush_log())
    finally:
        e.cleanup()


def scenario_no_tun(t):
    print("\n== no TUN at all: exit 16, no pid left")
    e = Env("no-tun", tun_on_start=None)
    try:
        r = e.run("start-mihomo.sh")
        t.check("start rc=16", r.returncode == 16, "rc=%s" % r.returncode)
        t.check("error names the TUN wait", "MVP TUN interface" in r.stderr, r.stderr[-300:])
        t.check("pid removed", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
    finally:
        e.cleanup()


def scenario_foreign_mvp_range_tun(t):
    print("\n== a 198.18.0.1 utun that existed before launch is never destroyed")
    e = Env("foreign-tun", tun_on_start=None)
    e.state["interfaces"]["utun9"] = {"inet": "198.18.0.1", "up": True}
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=16", r.returncode == 16, "rc=%s" % r.returncode)
        t.check("error says it pre-existed", "existed before this launch" in r.stderr, r.stderr[-400:])
        t.check("foreign utun9 still present", e.iface("utun9") is not None)
        t.check("foreign utun9 still up", e.iface("utun9").get("up") is True)
        t.check("pid removed", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
    finally:
        e.cleanup()


def scenario_destroy_unsupported(t):
    print("\n== Air: destroy returns SIOCIFDESTROY, stop still succeeds via down")
    e = Env("destroy-einval")
    e.state["leave_tun_on_exit"] = True
    e.save()
    try:
        start = e.run("start-mihomo.sh")
        t.check("start rc=0", start.returncode == 0, start.stderr[-300:])
        e.load()
        e.state["destroy_supported"] = False
        e.save()
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0 despite destroy failure", stop.returncode == 0,
                "rc=%s out=%s" % (stop.returncode, stop.stderr[-400:]))
        t.check("WARN mentions SIOCIFDESTROY/down", "SIOCIFDESTROY" in stop.stderr and "left down" in stop.stderr,
                stop.stderr[-400:])
        tun = e.iface("utun11")
        t.check("surviving utun has no IPv6 alias or reject routes", tun and not tun.get("reject") and not tun.get("inet6"))
        t.check("utun11 is down (not destroyed)", tun is not None and tun.get("up") is False, str(tun))
        t.check("tun.name removed", not os.path.exists(os.path.join(e.runtime, "tun.name")))
        t.check("MVP 0/1 routes removed", e.route("0.0.0.0/1") is None and e.route("128.0.0.0/1") is None)
        t.check("pid removed", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
        t.check("stop restored DNS even though destroy failed", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("DNS session removed", not os.path.exists(e.dns_session_path()))
    finally:
        e.cleanup()


def scenario_stale_tun_cleanup(t):
    print("\n== leftover tun.name + default on utun11 is destroyed before PHYS detection")
    e = Env("stale", default_iface="utun11", gateway=None, tun_on_start="utun11")
    e.state["interfaces"]["utun11"] = {"inet": "198.18.0.1", "up": True}
    e.state["gateways"] = {"192.168.5.1": "en0"}
    e.state["fallback_default"] = {"iface": "en0", "gateway": "192.168.5.1"}
    e.save()
    with open(os.path.join(e.runtime, "tun.name"), "w") as f:
        f.write("utun11\n")
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=0 after stale cleanup", r.returncode == 0, r.stderr[-500:])
        t.check("stale utun was destroyed then recreated as the new TUN",
                "leftover tun.name: utun11" in r.stderr and e.iface("utun11") is not None)
        t.check("new default lookup uses the new TUN", "routes: 0.0.0.0/1 + 128.0.0.0/1 -> utun11" in r.stdout)
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()


def scenario_tailscale_safe(t):
    print("\n== Tailscale utun10 (100.x) is never destroyed or rerouted")
    e = Env("tailscale", tun_on_start=None)
    e.state["interfaces"]["utun10"] = {"inet": "100.83.234.1", "up": True}
    e.state["routes"]["100.64.0.0/10"] = {"iface": "utun10", "gateway": None}
    e.state["routes"]["0.0.0.0/1"] = {"iface": "utun10", "gateway": None}
    e.save()
    with open(os.path.join(e.runtime, "tun.name"), "w") as f:
        f.write("utun10\n")
    try:
        r = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", r.returncode == 0, r.stderr[-300:])
        t.check("utun10 still present", e.iface("utun10") is not None)
        t.check("utun10 still up", e.iface("utun10").get("up") is True)
        t.check("100.64/10 route untouched", e.route("100.64.0.0/10") is not None)
        t.check("foreign 0/1 route untouched", e.route("0.0.0.0/1") is not None)
        t.check("tun.name removed", not os.path.exists(os.path.join(e.runtime, "tun.name")))
    finally:
        e.cleanup()


def scenario_ifscope_fallback(t):
    print("\n== unscoped /32 rejected: scoped success alone fails closed")
    e = Env("no-unscoped")
    e.state["reject_unscoped_host"] = True
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("scoped alone fails closed", r.returncode == 16, r.stderr[-700:])
        log = e.route_log()
        t.check("gateway pinned with -interface en0",
                any("-host 192.168.5.1 -interface en0" in line for line in log), "\n".join(log[:8]))
        t.check("unscoped add was attempted and rejected",
                any("-host 223.5.5.5 192.168.5.1" in line and "-ifscope" not in line for line in log),
                "\n".join(log[:12]))
        t.check("target route falls back to -ifscope en0",
                any("-host 223.5.5.5 192.168.5.1 -ifscope en0" in line for line in log),
                "\n".join(log[:12]))
        route = e.route("host:223.5.5.5")
        t.check("scoped route rolled back", e.route("scoped:223.5.5.5") is None)
        t.check("unscoped error reported", "unscoped" in r.stderr, r.stderr[-600:])
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()


def scenario_ifscope_hidden(t):
    print("\n== unscoped rejected and -ifscope hidden: fail closed, no silent leak")
    e = Env("ifscope-hidden")
    e.state["reject_unscoped_host"] = True
    e.state["ifscope_hidden"] = True
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start fails closed with rc=16", r.returncode == 16, r.stderr[-900:])
        log = e.route_log()
        t.check("scoped route was attempted", any("-ifscope en0" in line for line in log),
                "\n".join(log[:12]))
        t.check("error names the interface-bound lookup",
                "interface-bound lookup" in r.stderr or "DNS/proxy host route" in r.stderr, r.stderr[-900:])
        t.check("no DNS/proxy /32 was left behind",
                all(e.route("host:" + ip) is None for ip in ("223.5.5.5", "119.29.29.29")),
                str(e.route("host:223.5.5.5")))
        t.check("gateway /32 rolled back", e.route("host:192.168.5.1") is None,
                str(e.route("host:192.168.5.1")))
        t.check("DNS restored", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()


def scenario_air_scoped_targets(t):
    gw = "10.26.0.1"
    for mode in ("on-link", "via"):
        print("\n== Air: ordinary lookup selects IFSCOPE " + mode)
        e = Env("air-" + mode, tun="utun13", proxy="140.235.96.213", gateway=gw)
        e.state.update(auto_route="macos_8prefix", scoped_gateway=gw, air_scope=mode)
        e.save()
        try:
            start = e.run("start-mihomo.sh")
            t.check("passed immediate and delayed checks", start.returncode == 0, start.stderr[-700:])
            targets = ("223.5.5.5", "119.29.29.29", "140.235.96.213")
            for ip in targets:
                for args in ([], ["-ifscope", "en0"]):
                    out = subprocess.run([os.path.join(e.bin, "route"), "-n", "get", *args, ip],
                                         env=dict(os.environ, MVP_TEST_STATE=e.dir),
                                         capture_output=True, text=True).stdout
                    t.check(ip + " " + mode + " " + str(args),
                            "interface: en0" in out and "IFSCOPE" in out and
                            ("gateway: " + gw in out if mode == "via" else "gateway:" not in out), out)
                t.check("no redundant ordinary /32 for " + ip, e.route("host:" + ip) is None)
            stop = e.run("stop-mihomo.sh")
            t.check("stop succeeded", stop.returncode == 0, stop.stderr[-500:])
            t.check("owned scoped routes removed", all(e.route("scoped:" + ip) is None for ip in targets))
        finally:
            e.cleanup()


def scenario_on_link_gateway(t):
    gw = "10.26.0.1"
    for mode in ("subnet", "existing", "added"):
        print("\n== 0.2.10: gateway via en0 (%s)" % mode)
        e = Env("gateway-" + mode, tun="utun13", proxy="140.235.96.213", gateway=gw)
        e.state["auto_route"] = "macos_8prefix"
        e.state["scoped_gateway"] = gw
        key = "10.26.0.0/24" if mode == "subnet" else "host:" + gw
        link = {"iface": "en0", "gateway": None}
        if mode != "added":
            e.state["routes"][key] = link
        e.save()
        try:
            r = e.run("start-mihomo.sh")
            t.check("gateway accepted through delayed verification", r.returncode == 0, r.stderr[-800:])
            added = any("add -host " + gw in line for line in e.route_log())
            t.check("only add when gateway would enter TUN", added == (mode == "added"))
            for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
                for prefix in ("host:", "scoped:"):
                    route = e.route(prefix + ip) or {}
                    t.check(prefix + ip + " remains physical",
                            route.get("iface") == "en0" and route.get("gateway") == gw, str(route))
            stop = e.run("stop-mihomo.sh")
            t.check("stop succeeded", stop.returncode == 0, stop.stderr[-500:])
            t.check("stop only removes owned gateway", e.route(key) == (None if mode == "added" else link))
        finally:
            e.cleanup()


def scenario_scoped_gateway_reuse(t):
    print("\n== 0.2.9: a scoped gateway /32 from an earlier session is upgraded to unscoped")
    e = Env("scoped-gw")
    e.state["routes"]["scoped:192.168.5.1"] = {"iface": "en0", "gateway": None, "ifscope": "en0"}
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=0", r.returncode == 0, r.stderr[-700:])
        t.check("log says the unscoped gateway entry was added",
                "exists but the unscoped lookup is utun11; adding the unscoped /32" in r.stderr,
                r.stderr[-900:])
        t.check("unscoped gateway lookup is en0",
                (e.route("host:192.168.5.1") or {}).get("ifscope") is None
                and (e.route("host:192.168.5.1") or {}).get("iface") == "en0",
                str(e.route("host:192.168.5.1")))
        t.check("DNS /32 still resolves via the pinned gateway",
                e.route("host:223.5.5.5") == {"iface": "en0", "gateway": "192.168.5.1"},
                str(e.route("host:223.5.5.5")))
        stop = e.run("stop-mihomo.sh")
        t.check("stop rc=0", stop.returncode == 0, stop.stderr[-500:])
        t.check("stop removed the session's unscoped gateway /32",
                e.route("host:192.168.5.1") is None, str(e.route("host:192.168.5.1")))
    finally:
        e.cleanup()


def scenario_dns_empty_restore(t):
    print("\n== a service with no explicit DNS is restored to Empty")
    e = Env("dns-empty")
    e.state["service_dns"]["Wi-Fi"] = []
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        t.check("start rc=0", r.returncode == 0, r.stderr[-400:])
        t.check("session DNS set", e.service_dns() == ["223.5.5.5", "119.29.29.29"], str(e.service_dns()))
        body = open(e.dns_session_path()).read()
        t.check("session records empty: 1", "empty: 1" in body, body)
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", stop.returncode == 0, stop.stderr[-300:])
        t.check("DNS restored to Empty", e.service_dns() == [], str(e.service_dns()))
        t.check("networksetup got Empty",
                any("-setdnsservers Wi-Fi Empty" in line for line in e.networksetup_log()),
                "\n".join(e.networksetup_log()))
        t.check("stop log names Empty", "system DNS restored on Wi-Fi: Empty" in stop.stderr, stop.stderr[-300:])
    finally:
        e.cleanup()


def scenario_stale_dns_session(t):
    print("\n== a stale DNS session file is never applied")
    e = Env("dns-stale")
    e.state["service_dns"]["Wi-Fi"] = ["9.9.9.9"]
    e.save()
    with open(e.dns_session_path(), "w") as f:
        f.write("protocol: 1\nsession: old\ncreated: 1000\nservice: Wi-Fi\niface: en0\ndns: 8.8.8.8\n")
    try:
        r = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", r.returncode == 0, r.stderr[-300:])
        t.check("stale session renamed", os.path.exists(e.dns_session_path() + ".stale"))
        t.check("stale session not applied", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("no -setdnsservers call", not any("-setdnsservers" in line for line in e.networksetup_log()),
                "\n".join(e.networksetup_log()))
        t.check("warning names the stale session", "ignored stale DNS session" in r.stderr, r.stderr[-400:])
    finally:
        e.cleanup()


def scenario_leftover_session_at_start(t):
    print("\n== a leftover DNS session is not applied by a new start")
    e = Env("dns-leftover")
    e.state["service_dns"]["Wi-Fi"] = ["9.9.9.9"]
    e.save()
    with open(e.dns_session_path(), "w") as f:
        f.write("protocol: 1\nsession: old\ncreated: %d\nservice: Wi-Fi\niface: en0\ndns: 8.8.8.8\n" % int(time.time()))
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=0", r.returncode == 0, r.stderr[-400:])
        t.check("leftover renamed to .stale", os.path.exists(e.dns_session_path() + ".stale"))
        t.check("start warns about the leftover", "leftover DNS session" in r.stderr, r.stderr[-500:])
        body = open(e.dns_session_path()).read()
        t.check("new session records the real original (9.9.9.9)",
                "dns: 9.9.9.9" in body and "dns: 8.8.8.8" not in body, body)
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", stop.returncode == 0, stop.stderr[-300:])
        t.check("restored 9.9.9.9, not the leftover 8.8.8.8", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("networksetup never saw the leftover 8.8.8.8",
                not any("-setdnsservers Wi-Fi 8.8.8.8" in line for line in e.networksetup_log()),
                "\n".join(e.networksetup_log()))
    finally:
        e.cleanup()


def scenario_tailscale_precheck(t):
    print("\n== Tailscale DNS override is warned, never changed")
    e = Env("tailscale-default")
    e.state["dns_resolvers"] = [
        {"nameservers": ["100.100.100.100", "fd7a:115c:a1e0::53"]},
        {"nameservers": ["223.5.5.5"]},
    ]
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        t.check("start rc=0 (warning, not a block)", r.returncode == 0, r.stderr[-500:])
        t.check("warns that Tailscale DNS bypasses the TUN",
                "Tailscale DNS 100.100.100.100 is still the default resolver" in r.stderr, r.stderr[-700:])
        t.check("tells the owner to turn it off without touching it",
                "0.2.5 does not change Tailscale" in r.stderr)
        t.check("session DNS is still set", e.service_dns() == ["223.5.5.5", "119.29.29.29"])
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()

    e2 = Env("tailscale-supplemental")
    e2.state["dns_resolvers"] = [
        {"nameservers": ["100.100.100.100"], "flags": ["Supplemental", "Request A records"],
         "domain": "taild8267c.ts.net"},
        {"nameservers": ["223.5.5.5"]},
        {"nameservers": ["100.100.100.100"], "flags": ["Scoped", "Request A records"],
         "if_index": "32 (utun7)"},
    ]
    e2.save()
    try:
        r = e2.run("start-mihomo.sh")
        t.check("supplemental/scoped Tailscale does not warn",
                "Tailscale DNS 100.100.100.100" not in r.stderr, r.stderr[-500:])
    finally:
        e2.run("stop-mihomo.sh")
        e2.cleanup()


def scenario_legacy_service_precheck(t):
    print("\n== old ClaudeGuard service: warn only when launchd/pid says so, never kill")
    e = Env("legacy")
    e.state["legacy_process"] = True
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        t.check("start rc=0", r.returncode == 0, r.stderr[-400:])
        t.check("warning names the old service and pid",
                "old ClaudeGuard service is still loaded/running (pids: 549" in r.stderr, r.stderr[-700:])
        t.check("warning says it will not be killed", "0.2.6 does not kill it" in r.stderr)
        t.check("mihomo still started (warning is not a block)", "started pid" in r.stdout)
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()

    e2 = Env("legacy-launchd")
    e2.state["legacy_launchd"] = True
    e2.save()
    try:
        r = e2.run("start-mihomo.sh")
        t.check("system-domain launchd label is detected",
                "launchd: com.claudeguard.service" in r.stderr, r.stderr[-600:])
    finally:
        e2.run("stop-mihomo.sh")
        e2.cleanup()

    # The Air retest shape: `launchctl bootout` removed the service but left
    # /Library/LaunchDaemons/com.claudeguard.service.plist on disk. The file is
    # not evidence; only launchd's system domain and a pid may warn.
    e3 = Env("legacy-plist-only")
    e3.state["legacy_plist"] = True
    e3.save()
    try:
        r = e3.run("start-mihomo.sh")
        t.check("booted-out service with a leftover plist does not warn",
                "old ClaudeGuard service" not in r.stderr, r.stderr[-600:])
        t.check("start still succeeds", r.returncode == 0, r.stderr[-600:])
    finally:
        e3.run("stop-mihomo.sh")
        e3.cleanup()


def scenario_auto_route_missing(t):
    print("\n== core installs no 0/1: wait, fall back with route add, start succeeds")
    e = Env("auto-route-off")
    e.state["auto_route"] = "off"
    e.save()
    try:
        started = time.time()
        r = e.run("start-mihomo.sh", timeout=90)
        elapsed = time.time() - started
        e.load()
        t.check("start rc=0", r.returncode == 0, r.stderr[-700:])
        t.check("script polled the full 10s auto-route window", elapsed >= 9.5, "%.1fs" % elapsed)
        t.check("warning says auto-route did not take both halves",
                "auto-route did not take both halves after 10s" in r.stderr, r.stderr[-900:])
        for key in ("0.0.0.0/1", "128.0.0.0/1"):
            route = e.route(key)
            t.check("%s installed by the fallback" % key,
                    route is not None and route.get("iface") == "utun11", str(route))
        log = e.route_log()
        t.check("fallback used route add -net -interface utun11",
                any(line.startswith("add -net 0.0.0.0/1 -interface utun11") for line in log),
                "\n".join(log[-8:]))
        t.check("script logged the installed fallback",
                "fallback route installed: 0.0.0.0/1 -> utun11" in r.stderr, r.stderr[-900:])
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            route = e.route("host:" + ip)
            t.check("host route %s still en0" % ip, route is not None and route.get("iface") == "en0", str(route))
        t.check("host routes survived the fallback", "host routes survived TUN takeover" in r.stderr)
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()


def scenario_auto_route_half(t):
    print("\n== core installs only 128/1: fallback adds the missing 0/1 only")
    e = Env("auto-route-half")
    e.state["auto_route"] = "half"
    e.save()
    try:
        r = e.run("start-mihomo.sh", timeout=90)
        e.load()
        t.check("start rc=0", r.returncode == 0, r.stderr[-700:])
        for key in ("0.0.0.0/1", "128.0.0.0/1"):
            t.check("%s -> utun11" % key,
                    (e.route(key) or {}).get("iface") == "utun11", str(e.route(key)))
        log = e.route_log()
        t.check("only the missing half was added by the fallback",
                any(line.startswith("add -net 0.0.0.0/1") for line in log)
                and not any(line.startswith("add -net 128.0.0.0/1") for line in log),
                "\n".join(log[-8:]))
        t.check("warning names the half still on en0",
                "1.1.1.1 -> en0, 128.1.1.1 -> utun11" in r.stderr, r.stderr[-900:])
    finally:
        e.run("stop-mihomo.sh")
        e.cleanup()


def scenario_auto_route_silent_failure(t):
    print("\n== auto-route missing and route add silently does nothing: exit 16")
    e = Env("auto-route-silent")
    e.state["auto_route"] = "off"
    e.state["drop_net_routes"] = True
    e.save()
    try:
        r = e.run("start-mihomo.sh", timeout=90)
        e.load()
        t.check("start rc=16", r.returncode == 16, "rc=%s out=%s" % (r.returncode, r.stderr[-900:]))
        t.check("ERROR names both probes and the expected TUN",
                "IPv4 takeover failed after the auto-route fallback: 1.1.1.1 -> en0, 128.1.1.1 -> en0, expected utun11" in r.stderr,
                r.stderr[-1000:])
        t.check("fallback command line is in the log",
                "fallback route installed: 0.0.0.0/1 -> utun11" in r.stderr, r.stderr[-1000:])
        t.check("TUN destroyed", e.iface("utun11") is None)
        t.check("pid removed", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
        t.check("DNS restored after the abort", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("DNS session removed", not os.path.exists(e.dns_session_path()))
    finally:
        e.cleanup()


def scenario_auto_route_command_error(t):
    print("\n== auto-route missing and route add fails: ERROR prints the command output, exit 16")
    e = Env("auto-route-error")
    e.state["auto_route"] = "off"
    e.state["reject_net_routes"] = True
    e.save()
    try:
        r = e.run("start-mihomo.sh", timeout=90)
        e.load()
        t.check("start rc=16", r.returncode == 16, "rc=%s out=%s" % (r.returncode, r.stderr[-900:]))
        t.check("ERROR carries route's own output",
                "ERROR: route add -net 0.0.0.0/1 -interface utun11 failed (exit 1): route: writing to routing socket: Network is down" in r.stderr,
                r.stderr[-1200:])
        t.check("failed add never deletes an unowned route",
                not any("delete -net" in line for line in e.route_log()), str(e.route_log()[-10:]))
        t.check("TUN destroyed", e.iface("utun11") is None)
        t.check("DNS restored", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
    finally:
        e.cleanup()




def scenario_foreign_upper_half(t):
    print("\n== 0.2.7: a stale 128/1 -> en0 route fails closed before mihomo starts")
    e = Env("foreign-upper", tun_on_start=None)
    e.state["routes"]["128.0.0.0/1"] = {"iface": "en0", "gateway": "192.168.5.1"}
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=17", r.returncode == 17, "rc=%s out=%s" % (r.returncode, r.stderr[-700:]))
        t.check("error names 128/1, en0 and the upper half",
                "128/1 已被 en0 路由占用" in r.stderr and "upper-half 会泄漏" in r.stderr,
                r.stderr[-900:])
        t.check("error says the foreign route is not deleted", "not deleting it" in r.stderr)
        t.check("foreign 128/1 untouched",
                e.route("128.0.0.0/1") == {"iface": "en0", "gateway": "192.168.5.1"},
                str(e.route("128.0.0.0/1")))
        t.check("mihomo never started", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
        t.check("no DNS change", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("no networksetup DNS call",
                not any("-setdnsservers" in line for line in e.networksetup_log()))
        t.check("no route add/delete attempted",
                not any(tok in ("add", "delete", "change")
                        for line in e.route_log() if line.strip()
                        for tok in line.split()[:2]),
                "\n".join(e.route_log()))
    finally:
        e.cleanup()


def scenario_foreign_lower_half(t):
    print("\n== 0.2.7: a stale 0/1 -> en0 route also fails closed")
    e = Env("foreign-lower", tun_on_start=None)
    e.state["routes"]["0.0.0.0/1"] = {"iface": "en0", "gateway": "192.168.5.1"}
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=17", r.returncode == 17, "rc=%s out=%s" % (r.returncode, r.stderr[-700:]))
        t.check("error names 0/1 and the incomplete takeover",
                "0/1 已被 en0 路由占用" in r.stderr, r.stderr[-900:])
        t.check("foreign 0/1 untouched",
                e.route("0.0.0.0/1") == {"iface": "en0", "gateway": "192.168.5.1"},
                str(e.route("0.0.0.0/1")))
        t.check("mihomo never started", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
        t.check("no DNS change", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
    finally:
        e.cleanup()


def scenario_foreign_mid_quarter(t):
    print("\n== 0.2.9: a stale 64/2 -> en0 route fails closed (64-127 would leak)")
    e = Env("foreign-mid", tun_on_start=None)
    e.state["routes"]["64.0.0.0/2"] = {"iface": "en0", "gateway": "192.168.5.1"}
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=17", r.returncode == 17, "rc=%s out=%s" % (r.returncode, r.stderr[-700:]))
        t.check("error names 64/2, en0 and the 64-127 range",
                "64/2 已被 en0 路由占用" in r.stderr and "64–127" in r.stderr,
                r.stderr[-900:])
        t.check("error says the foreign route is not deleted", "not deleting it" in r.stderr)
        t.check("foreign 64/2 untouched",
                e.route("64.0.0.0/2") == {"iface": "en0", "gateway": "192.168.5.1"},
                str(e.route("64.0.0.0/2")))
        t.check("mihomo never started", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
        t.check("no DNS change", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("no networksetup DNS call",
                not any("-setdnsservers" in line for line in e.networksetup_log()))
        t.check("no route add/delete attempted",
                not any(tok in ("add", "delete", "change")
                        for line in e.route_log() if line.strip()
                        for tok in line.split()[:2]),
                "\n".join(e.route_log()))
    finally:
        e.cleanup()


def scenario_foreign_other_slash2(t):
    print("\n== 0.2.9: any foreign /1 or /2 is refused, even outside mihomo's 8 prefixes")
    e = Env("foreign-192", tun_on_start=None)
    e.state["routes"]["192.0.0.0/2"] = {"iface": "en0", "gateway": "192.168.5.1"}
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rc=17", r.returncode == 17, "rc=%s out=%s" % (r.returncode, r.stderr[-700:]))
        t.check("error names the generic short prefix",
                "192.0.0.0/2 已被 en0 路由占用" in r.stderr and "192–255" in r.stderr,
                r.stderr[-900:])
        t.check("foreign 192/2 untouched",
                e.route("192.0.0.0/2") == {"iface": "en0", "gateway": "192.168.5.1"},
                str(e.route("192.0.0.0/2")))
        t.check("mihomo never started", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
    finally:
        e.cleanup()


def scenario_tun_dns_fakeip(t):
    print("\n== 0.2.9: a working TUN fake-ip DNS becomes the session resolver")
    e = Env("tun-dns")
    e.state["dns"]["claude.ai"] = ["198.18.0.4"]
    e.save()
    try:
        r = e.run("start-mihomo.sh", timeout=90)
        e.load()
        t.check("start rc=0", r.returncode == 0, "rc=%s out=%s" % (r.returncode, r.stderr[-900:]))
        t.check("Wi-Fi DNS is the MVP TUN (198.18.0.1)",
                e.service_dns() == ["198.18.0.1"], str(e.service_dns()))
        t.check("log says the session uses fake-ip",
                "system DNS: Wi-Fi -> 198.18.0.1 (tun-fakeip" in r.stderr, r.stderr[-1200:])
        t.check("system resolver proof records the fake-ip answer",
                "system resolver: claude.ai -> 198.18.0.4" in r.stderr, r.stderr[-1200:])
        body = open(e.dns_session_path()).read()
        t.check("session still records the original resolver",
                "service: Wi-Fi" in body and "dns: 9.9.9.9" in body, body)
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", stop.returncode == 0, stop.stderr[-700:])
        t.check("stop restores the pre-session DNS", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("stop deletes the DNS session file", not os.path.exists(e.dns_session_path()))
    finally:
        e.cleanup()


def scenario_tun_dns_fallback(t):
    print("\n== 0.2.9: no fake-ip answer -> upstream resolvers, sniffer-only path")
    e = Env("tun-dns-fallback")
    try:
        r = e.run("start-mihomo.sh", timeout=90)
        e.load()
        t.check("start rc=0", r.returncode == 0, "rc=%s out=%s" % (r.returncode, r.stderr[-900:]))
        t.check("Wi-Fi DNS falls back to 223.5.5.5 + 119.29.29.29",
                e.service_dns() == ["223.5.5.5", "119.29.29.29"], str(e.service_dns()))
        t.check("log warns the TUN DNS did not answer",
                "MVP TUN DNS (198.18.0.1 198.18.0.2) 未在探测窗口内返回" in r.stderr and "sniffer" in r.stderr,
                r.stderr[-1200:])
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop restores the pre-session DNS", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))

    finally:
        e.cleanup()


def scenario_foreign_race_in_fallback(t):
    print("\n== 0.2.7: a 128/1 replaced during startup is never deleted, abort 16")
    e = Env("foreign-race")
    e.state["auto_route"] = "foreign"
    e.save()
    try:
        r = e.run("start-mihomo.sh", timeout=90)
        e.load()
        t.check("start rc=16", r.returncode == 16, "rc=%s out=%s" % (r.returncode, r.stderr[-1100:]))
        t.check("ERROR names the foreign interface",
                "128/1 被 en0 重新占用" in r.stderr and "未删除外来路由" in r.stderr,
                r.stderr[-1200:])
        t.check("foreign 128/1 is still en0",
                (e.route("128.0.0.0/1") or {}).get("iface") == "en0", str(e.route("128.0.0.0/1")))
        log = e.route_log()
        t.check("no delete was issued for 128/1",
                not any("delete -net 128.0.0.0/1" in line for line in log), "\n".join(log[-10:]))
        t.check("TUN destroyed after the abort", e.iface("utun11") is None)
        t.check("pid removed", not os.path.exists(os.path.join(e.runtime, "mihomo.pid")))
        t.check("DNS restored", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("no routes-owned record for an aborted start",
                not os.path.exists(os.path.join(e.runtime, "routes-owned")))
    finally:
        e.cleanup()


def scenario_stop_foreign_half(t):
    print("\n== 0.2.7: stop removes its own 0/1, leaves and reports a foreign 128/1")
    e = Env("stop-foreign")
    try:
        start = e.run("start-mihomo.sh")
        t.check("start rc=0", start.returncode == 0, start.stderr[-400:])
        e.load()
        # The Air shape after connecting: the upper half is replaced by en0.
        e.state["routes"]["128.0.0.0/1"] = {"iface": "en0", "gateway": "192.168.5.1"}
        e.save()
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", stop.returncode == 0, stop.stderr[-700:])
        t.check("foreign 128/1 left in place",
                (e.route("128.0.0.0/1") or {}).get("iface") == "en0",
                str(e.route("128.0.0.0/1")))
        t.check("stop reports the foreign residual as a leak",
                "残留外来 128.0.0.0/1 -> en0" in stop.stderr and "可能泄漏" in stop.stderr,
                stop.stderr[-900:])
        t.check("stop says it did not delete the foreign route", "未删除" in stop.stderr)
        t.check("MVP 0/1 removed", e.route("0.0.0.0/1") is None, str(e.route("0.0.0.0/1")))
        t.check("stop says the 0/1 went with the TUN",
                "MVP route 0.0.0.0/1 already gone (TUN teardown)" in stop.stderr,
                stop.stderr[-700:])
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            t.check("owned host route %s removed" % ip, e.route("host:" + ip) is None,
                    str(e.route("host:" + ip)))
        t.check("routes-owned removed", not os.path.exists(os.path.join(e.runtime, "routes-owned")))
        t.check("stop did not issue a delete for 128/1",
                not any("delete -net 128.0.0.0/1" in line for line in e.route_log()),
                "\n".join(e.route_log()[-10:]))
        t.check("stderr carries the foreign warning after the TUN is gone",
                "foreign 0/1 or 128/1 route left in place" in stop.stderr, stop.stderr[-500:])
    finally:
        e.cleanup()

def scenario_static_no_route_change_host(t):
    print("\n== 0.2.9 (static): no shell script in the repo uses `route change -host`")
    import re
    repo_root = MVP
    # Match any shell invocation of `route` with `change` and `-host` (with or without -n).
    pattern = re.compile(r"\broute\b[^\n#|;&]*\bchange\b[^\n#|;&]*-host\b")
    hits = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in (".git", ".build", "target", "node_modules")]
        for fn in sorted(filenames):
            if not fn.endswith(".sh"):
                continue
            path = os.path.join(dirpath, fn)
            scanned += 1
            with open(path, encoding="utf-8", errors="replace") as f:
                for lineno, line in enumerate(f, 1):
                    stripped = line.lstrip()
                    if stripped.startswith("#"):
                        continue
                    if pattern.search(line):
                        hits.append("%s:%d: %s" % (os.path.relpath(path, repo_root), lineno, line.strip()))
    t.check("scanned repository shell scripts", scanned >= 2, "scanned=%d" % scanned)
    t.check("zero shell scripts contain `route change -host`", not hits, "\n".join(hits))


def scenario_xnu_lpm_disaster_and_fix(t):
    print("\n== 0.2.9 (XNU LPM): reproduce 0.2.6/0.2.7 disaster vs verify 0.2.9 fix on 8-prefix table")
    # Part A: Prove our XNU LPM stub reproduces the exact Air 0.2.6/0.2.7 disaster
    # when the old `route change -host` sequence runs against mihomo's 8 prefixes.
    e_old = Env("xnu-lpm-old", tun="utun13", proxy="140.235.96.213", gateway="10.26.0.1")
    prefixes_8 = [
        "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
        "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1",
    ]
    e_old.state["interfaces"]["utun13"] = {"inet": "198.18.0.1", "up": True}
    for pfx in prefixes_8:
        e_old.state["routes"][pfx] = {"iface": "utun13", "gateway": None}
    e_old.save()
    try:
        env_old = dict(os.environ)
        env_old["MVP_TEST_STATE"] = e_old.dir
        route_bin = os.path.join(e_old.bin, "route")
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            subprocess.run([route_bin, "change", "-host", ip, "10.26.0.1"],
                           env=env_old, capture_output=True, text=True)
        e_old.load()
        t.check("[repro] old `route change -host` overwrote 64.0.0.0/2 -> en0",
                (e_old.route("64.0.0.0/2") or {}).get("iface") == "en0", str(e_old.route("64.0.0.0/2")))
        t.check("[repro] old `route change -host` overwrote 128.0.0.0/1 -> en0",
                (e_old.route("128.0.0.0/1") or {}).get("iface") == "en0", str(e_old.route("128.0.0.0/1")))
        t.check("[repro] old `route change -host` left 32.0.0.0/3 (ipinfo) on utun13",
                (e_old.route("32.0.0.0/3") or {}).get("iface") == "utun13", str(e_old.route("32.0.0.0/3")))
        claude_get = subprocess.run([route_bin, "-n", "get", "160.79.104.10"],
                                    env=env_old, capture_output=True, text=True).stdout
        ipinfo_get = subprocess.run([route_bin, "-n", "get", "34.117.59.81"],
                                    env=env_old, capture_output=True, text=True).stdout
        t.check("[repro] claude.ai (160.79.104.10) leaked to en0 while ipinfo (34.117.59.81) stayed on utun13",
                "interface: en0" in claude_get and "interface: utun13" in ipinfo_get,
                "claude=%s ipinfo=%s" % (claude_get.strip(), ipinfo_get.strip()))
        t.check("[repro] no /32 host routes were created by `route change -host`",
                e_old.route("host:223.5.5.5") is None and e_old.route("host:119.29.29.29") is None)
    finally:
        e_old.cleanup()

    # Part B: Run the fixed 0.2.9 start/stop scripts on the exact same 8-prefix XNU env.
    e = Env("xnu-lpm-new", tun="utun13", proxy="140.235.96.213", gateway="10.26.0.1")
    e.state["auto_route"] = "macos_8prefix"
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("[0.2.9] start rc=0 on 8-prefix XNU table", r.returncode == 0,
                "rc=%s err=%s" % (r.returncode, r.stderr[-700:]))
        for pfx in prefixes_8:
            t.check("[0.2.9] parent prefix %s stayed on utun13" % pfx,
                    (e.route(pfx) or {}).get("iface") == "utun13", str(e.route(pfx)))
        env_new = dict(os.environ)
        env_new["MVP_TEST_STATE"] = e.dir
        route_bin = os.path.join(e.bin, "route")
        for probe in ("1.1.1.1", "34.117.59.81", "64.1.1.1", "128.1.1.1", "160.79.104.10"):
            out = subprocess.run([route_bin, "-n", "get", probe],
                                 env=env_new, capture_output=True, text=True).stdout
            t.check("[0.2.9] %s resolves to utun13" % probe, "interface: utun13" in out, out.strip())
        gw_out = subprocess.run([route_bin, "-n", "get", "10.26.0.1"],
                                env=env_new, capture_output=True, text=True).stdout
        t.check("[0.2.9] gateway 10.26.0.1 is pinned as an unscoped /32 on en0",
                "destination: 10.26.0.1" in gw_out and "interface: en0" in gw_out
                and "HOST" in gw_out and "STATIC" in gw_out, gw_out.strip())
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            out = subprocess.run([route_bin, "-n", "get", ip],
                                 env=env_new, capture_output=True, text=True).stdout
            t.check("[0.2.9] unscoped lookup for %s is en0 via 10.26.0.1" % ip,
                    ("destination: %s" % ip) in out and "interface: en0" in out
                    and "gateway: 10.26.0.1" in out and "HOST" in out and "STATIC" in out, out.strip())
            sout = subprocess.run([route_bin, "-n", "get", "-ifscope", "en0", ip],
                                  env=env_new, capture_output=True, text=True).stdout
            t.check("[0.2.9] interface-bound lookup for %s also stays on en0" % ip,
                    ("destination: %s" % ip) in sout and "interface: en0" in sout, sout.strip())
        log = e.route_log()
        t.check("[0.2.9] zero `route change` calls in route.log",
                not any("change" in line.split()[:2] for line in log if line.strip()),
                "\n".join(log))
        t.check("[0.2.9] verification used `route -n get -ifscope en0`",
                any("-n get -ifscope en0 223.5.5.5" in line for line in log), "\n".join(log))
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("[0.2.9] stop rc=0", stop.returncode == 0, stop.stderr[-600:])
        t.check("[0.2.9] stop verified 64/2 + 128/1 were intact before teardown",
                "pre-stop check: 64/2 (64.1.1.1) + 128/1 (128.1.1.1) -> utun13 (intact)" in stop.stderr,
                stop.stderr[-700:])
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            t.check("[0.2.9] stop explicitly deleted /32 %s" % ip,
                    e.route("host:" + ip) is None, str(e.route("host:" + ip)))
        t.check("[0.2.9] stop deleted the unscoped DNS /32 via exact -host delete",
                any("-n delete -host 223.5.5.5" in line for line in e.route_log()),
                "\n".join(e.route_log()[-15:]))
        t.check("[0.2.9] stop removed the owned gateway /32 last",
                e.route("host:10.26.0.1") is None and "removed owned gateway host route: 10.26.0.1" in stop.stderr,
                stop.stderr[-900:])
    finally:
        e.cleanup()


def scenario_prefix_escape_rollback(t):
    print("\n== 0.2.9: prefix escapes TUN after host-route install -> fail-closed & rollback /32")
    e = Env("prefix-escape", tun="utun13", proxy="140.235.96.213", gateway="10.26.0.1")
    e.state["auto_route"] = "macos_8prefix"
    e.state["leave_tun_on_exit"] = True
    # Simulate 64.0.0.0/2 being corrupted to en0 at host-route install time.
    e.state["corrupt_prefix_on_host_add"] = {
        "64.0.0.0/2": {"iface": "en0", "gateway": "10.26.0.1"},
    }
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start fails closed with rc=16", r.returncode == 16,
                "rc=%s err=%s" % (r.returncode, r.stderr[-700:]))
        t.check("error names escaped 64.1.1.1 -> en0",
                "key IPv4 prefixes left TUN utun13" in r.stderr and "64.1.1.1 -> en0" in r.stderr,
                r.stderr[-700:])
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            t.check("rollback removed added /32 host route %s" % ip,
                    e.route("host:" + ip) is None, str(e.route("host:" + ip)))
        t.check("TUN destroyed on rollback", e.iface("utun13") is None)
        t.check("DNS restored on rollback", e.service_dns() == ["9.9.9.9"], str(e.service_dns()))
        t.check("no routes-owned written on failed start",
                not os.path.exists(os.path.join(e.runtime, "routes-owned")))
    finally:
        e.cleanup()


def scenario_reject_wascloned_host_route(t):
    print("\n== 0.2.9: host route without STATIC (WASCLONED) is rejected even when interface=en0")
    e = Env("wascloned", tun="utun13", proxy="140.235.96.213", gateway="10.26.0.1")
    e.state["auto_route"] = "macos_8prefix"
    e.state["fake_wascloned_host"] = True
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("start rejects WASCLONED host route (rc=16)", r.returncode == 16,
                "rc=%s err=%s" % (r.returncode, r.stderr[-700:]))
        t.check("error explains missing STATIC flag",
                "flags missing STATIC" in r.stderr, r.stderr[-700:])
        t.check("rollback cleaned up TUN", e.iface("utun13") is None)
    finally:
        e.cleanup()


def scenario_stop_reports_corrupted_64_2(t):
    print("\n== 0.2.9: stop reports corrupted 64.0.0.0/2 -> en0 (never silent) and cleans /32")
    e = Env("stop-corrupt-64", tun="utun13", proxy="140.235.96.213", gateway="10.26.0.1")
    e.state["auto_route"] = "macos_8prefix"
    e.save()
    try:
        start = e.run("start-mihomo.sh")
        t.check("start rc=0", start.returncode == 0, start.stderr[-500:])
        e.load()
        # Simulate 64.0.0.0/2 getting overwritten to en0 mid-session.
        e.state["routes"]["64.0.0.0/2"] = {"iface": "en0", "gateway": "10.26.0.1"}
        e.save()
        stop = e.run("stop-mihomo.sh")
        e.load()
        t.check("stop rc=0", stop.returncode == 0, stop.stderr[-700:])
        t.check("stop pre-check warns 64/2 was not on TUN",
                "pre-stop check: 64.0.0.0/2 (64.1.1.1) pointed to en0 instead of TUN utun13" in stop.stderr,
                stop.stderr[-900:])
        t.check("stop post-check warns residual foreign 64.0.0.0/2 -> en0",
                "残留外来 64.0.0.0/2 -> en0" in stop.stderr, stop.stderr[-900:])
        for ip in ("223.5.5.5", "119.29.29.29", "140.235.96.213"):
            t.check("owned scoped /32 %s still removed" % ip,
                    e.route("host:" + ip) is None, str(e.route("host:" + ip)))
    finally:
        e.cleanup()


def scenario_delayed_loss(t):
    e = Env("delayed-loss")
    e.state["lose_after_check"] = "223.5.5.5"
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        e.load()
        t.check("late unscoped loss aborts", r.returncode == 16 and
                "223.5.5.5 uses utun11 2s after TUN takeover" in r.stderr, r.stderr[-700:])
        t.check("no scoped residue", e.route("scoped:223.5.5.5") is None)
        t.check("late loss restores DNS", e.service_dns() == ["9.9.9.9"])
    finally:
        e.cleanup()


def scenario_foreign_host(t):
    e = Env("foreign-host")
    prior = {"iface": "en0", "gateway": "192.168.5.1"}
    e.state["routes"]["host:223.5.5.5"] = prior
    e.state["routes"]["scoped:119.29.29.29"] = dict(prior, ifscope="en0")
    e.save()
    try:
        r = e.run("start-mihomo.sh")
        t.check("reuse existing host", r.returncode == 0, r.stderr[-600:])
        e.load()
        other = {"iface": "en0", "gateway": "192.168.5.7"}
        e.state["routes"]["host:119.29.29.29"] = other
        e.save()
        e.run("stop-mihomo.sh")
        e.load()
        t.check("existing host survived", e.route("host:223.5.5.5") == prior)
        t.check("foreign scoped route survived", e.route("scoped:119.29.29.29") == dict(prior, ifscope="en0"))
        t.check("changed next hop survived", e.route("host:119.29.29.29") == other)
        t.check("owned scoped host removed", e.route("scoped:223.5.5.5") is None)
    finally:
        e.cleanup()


def scenario_ipv6(t):
    for key, value in [("v6_conflict", "8000::/1"), ("v6_escape", "2607:6bc0::10"), ("v6_open", True)]:
        e = Env(key)
        try:
            e.state[key] = value
            e.save()
            result = e.run("start-mihomo.sh")
            t.check(key + " refuses connect", result.returncode != 0 and "IPv6" in result.stderr)
            t.check(key + " rollback", not e.iface("utun11") and not e.route("0.0.0.0/1"))
            t.check(key + " preserves foreign routes", not any("delete -inet6" in row for row in e.route_log()))
        finally:
            e.cleanup()


SCENARIOS = [
    scenario_ipv6,
    scenario_delayed_loss,
    scenario_foreign_host,
    scenario_static_no_route_change_host,
    scenario_xnu_lpm_disaster_and_fix,
    scenario_prefix_escape_rollback,
    scenario_reject_wascloned_host_route,
    scenario_stop_reports_corrupted_64_2,
    scenario_stop_destroy,
    scenario_domain_proxy,
    scenario_unresolvable_proxy,
    scenario_no_physical_default,
    scenario_host_route_lost,
    scenario_no_tun,
    scenario_foreign_mvp_range_tun,
    scenario_destroy_unsupported,
    scenario_stale_tun_cleanup,
    scenario_tailscale_safe,
    scenario_ifscope_fallback,
    scenario_ifscope_hidden,
    scenario_air_scoped_targets,
    scenario_on_link_gateway,
    scenario_scoped_gateway_reuse,
    scenario_dns_empty_restore,
    scenario_stale_dns_session,
    scenario_leftover_session_at_start,
    scenario_tailscale_precheck,
    scenario_legacy_service_precheck,
    scenario_auto_route_missing,
    scenario_auto_route_half,
    scenario_auto_route_silent_failure,
    scenario_auto_route_command_error,
    scenario_foreign_upper_half,
    scenario_foreign_lower_half,
    scenario_foreign_mid_quarter,
    scenario_foreign_other_slash2,
    scenario_tun_dns_fakeip,
    scenario_tun_dns_fallback,
    scenario_foreign_race_in_fallback,
    scenario_stop_foreign_half,
]


def main():
    global CLI_BODIES_DIR
    parser = argparse.ArgumentParser(description="Stub-based route/DNS/IPv6 tests for Claude Guard MVP")
    parser.add_argument("--cli-bodies", default=os.environ.get("MVP_CLI_BODIES_DIR"),
                        help="Run against packaged 3.x CLI start-body/stop-body in this directory")
    parser.add_argument("--scenario", action="append", default=[],
                        help="Only run scenario(s) matching exact name (repeatable or comma-separated)")
    parser.add_argument("--workers", type=int, default=1,
                        help="Parallel worker count across isolated scenario temp dirs (default 1)")
    args = parser.parse_args()
    CLI_BODIES_DIR = args.cli_bodies

    selected = SCENARIOS
    if args.scenario:
        wanted = set()
        for item in args.scenario:
            wanted.update(part.strip() for part in item.split(",") if part.strip())
        selected = [fn for fn in SCENARIOS if fn.__name__ in wanted]
        missing = wanted - {fn.__name__ for fn in selected}
        if missing:
            print("unknown scenario(s): %s" % ", ".join(sorted(missing)), file=sys.stderr)
            return 2

    if args.workers <= 1:
        t = Test()
        for fn in selected:
            fn(t)
        return 0 if t.summary() else 1

    def run_one(fn):
        sub = Test(quiet=True)
        fn(sub)
        return fn.__name__, sub

    total = Test()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for name, sub in pool.map(run_one, selected):
            print("\n== [%s]" % name)
            for line in sub.lines:
                print(line)
            total.passed += sub.passed
            total.failed += sub.failed
    return 0 if total.summary() else 1


if __name__ == "__main__":
    sys.exit(main())
