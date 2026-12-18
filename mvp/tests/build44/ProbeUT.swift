
private var checks = 0
private func tun(_ raw: String, _ state: Probe44.State, _ name: String? = nil,
                 expected: String? = "utun7", status: Int32 = 0, line: UInt = #line) {
    let value = Probe44.tun(CommandResult(status: status, output: raw), expected: expected)
    precondition(value.state == state && value.name == name, "tun line \(line)")
    checks += 1
}

private let other = """
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
    options=1203<RXCSUM,TXCSUM>
    inet 127.0.0.1 netmask 0xff000000
    inet6 ::1 prefixlen 128
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280
stf0: flags=0<> mtu 1280
en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500
    eflags=1000000<ECN_ENABLE>
    inet 192.0.2.4 netmask 0xffffff00 broadcast 192.0.2.255
bridge0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500
    Configuration:
        id 0:0:0:0:0:0 priority 0 hellotime 0 fwddelay 0
        maxage 0 holdcnt 0 proto stp maxaddr 100 timeout 1200
        root id 0:0:0:0:0:0 priority 0 ifcost 0 port 0
        ipfilter disabled flags 0x0
    member: en1 flags=3<LEARNING,DISCOVER>
        ifmaxaddr 0 port 4 priority 0 path cost 0
    media: <unknown type>
    status: inactive
awdl0: flags=8943<UP,RUNNING,MULTICAST> mtu 1500
    ether 02:00:00:00:00:01
    inet6 fe80::1%awdl0 prefixlen 64 scopeid 0x1
    nd6 options=201<PERFORMNUD,DAD>
""" + "\n"
private let header = "utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n"
private let v6 = "\tinet6 fe80::1%utun7 prefixlen 64 scopeid 0x7\n"
private let addr = "\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffffffff\n"
private let sample = other + header + addr
for status: Int32 in [-1, 1] { tun(sample, .exec, status: status) }
tun(other, .missing)
tun(other + header + v6, .noAddress, "utun7")
tun(other + header + v6, .missing, expected: nil)
tun(sample, .match, "utun7", expected: nil)
tun(header + " inet 198.18.0.1: netmask 0xffff0000\n", .match, "utun7")
tun(header + " inet 198.18.0.10 netmask 0xffff0000\n", .noAddress, "utun7")
private let moved = header.replacingOccurrences(of: "utun7", with: "utun8") + addr
tun(header + v6 + moved, .match, "utun8")
for bad in ["", "\n", "  \n", addr, header, String(sample.dropLast()), sample + moved,
            sample + header + v6, sample + addr, sample + "ifconfig: error\n",
            header + " inet 198.18.0.1 netmask 0xfffff\n", header + " inet 198.18.0.1\n", header + " inet\t198.18.0.1 netmask 0xffffffff\n",
            header + " inet 999.0.0.1 netmask 0xff000000\n", header + " ipv4 198.18.0.1\n",
            "utun7:\n" + addr, sample + " unknown\n", sample + "\n"] {
    tun(bad, .parse)
}

for detail in ["inet6 : prefixlen 64", "flags=???", "inet6 fe80::1 prefixlen 64 inet6???",
               "inet6 fe80::1 prefixlen 129", "inet6 ::1 prefixlen +1", "inet6 ::1 prefixlen 64 scopeid",
               "inet6 fe80::% prefixlen 64", "inet6 fe80::1 prefixlen 64 scopeid 0xZZ",
               "options=bad?", "options=42<UP,?>", "nd6 options=???", "flags=1<UP> junk", "member: en1 flags=???"] {
    tun(sample + " " + detail + "\n", .parse)
}
tun(sample + " inet6 2001:db8::1 prefixlen 64 autoconf secured\n", .match, "utun7")
tun(sample + " inet6 fe80::1%utun7 prefixlen 64 secured scopeid 0x12\n", .match, "utun7")
private let path = "/test/Application Support/session/runtime.yaml"
private let ps = "    0 kernel_task\n    1 /sbin/launchd\n  123 unrelated\n"
private let hit = "  321 /bin/core -f " + path + " -d /test\n"
private func core(_ raw: String, _ state: Probe44.State, _ pids: [Int32] = [],
                  status: Int32 = 0, line: UInt = #line) {
    let value = Probe44.core(CommandResult(status: status, output: raw), path: path)
    precondition(value.state == state && value.pids == pids, "core line \(line)")
    checks += 1
}
for status: Int32 in [-1, 2] { core(ps + hit, .exec, status: status) }
core(ps, .missing)
core(ps + "  456 core -f /other/runtime.yaml\n", .missing)
core(ps + hit, .match, [321])
core(ps + "  321 core -f " + path + "\n", .match, [321])
for bad in ["", "\n", "   \n", "PID COMMAND\n", "2\tcore\n", "12   \n", "x core\n",
            "-1 core\n", "2147483648 core\n", String(hit.dropLast()), hit + hit, "321 core -f " + String(path.dropLast(3)) + "\n",
            hit + "322 core -f " + path + "\n", hit + "ps: warning\n", ps + "123 other\n",
            "1 " + path + "\n", "12 core -f " + path + ".bak\n", "12 core -f /prefix" + path + "\n",
            hit + "45 \u{fffd}\n", hit + "45 bad\u{0}\n"] {
    core(bad, .parse)
}
print("Probe44 passed \(checks) checks")
