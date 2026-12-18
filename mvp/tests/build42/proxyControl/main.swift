import Foundation

// A strict transcript. Any extra call (including an attempt to restore or probe)
// fails before it can do anything. There is no process or filesystem adapter.
struct Step {
    let args: [String]
    var output: String
    var status: Int32 = 0
}
enum Shell {
    static var steps = [Step]()
    static var calls = 0, writes = 0, peak = 0
    static var label = ""
    static func run(_ path: String, _ args: [String]) -> CommandResult {
        check(!steps.isEmpty, "extra call")
        let next = steps.removeFirst()
        let expected = next.args == ["--proxy"] ? "/usr/sbin/scutil" : "/usr/sbin/networksetup"
        check(path == expected && args == next.args, "unexpected command or order")
        if args[0].hasPrefix("-set") { writes += 1 }
        calls += 1
        return CommandResult(status: next.status, output: next.output)
    }
}
func check(_ ok: Bool, _ why: String, line: Int = #line) {
    if !ok { fatalError("\(Shell.label) line \(line) \(why), call \(Shell.calls)") }
}
var cases = 0
func run(_ label: String, _ steps: [Step], _ body: () -> Void) {
    Shell.label = label
    Shell.steps = steps
    Shell.peak = max(Shell.peak, steps.count)
    body()
    check(Shell.steps.isEmpty, "missing calls")
    cases += 1
}

let header = "An asterisk (*) denotes that a network service is disabled.\n"
let names = ["Wi-Fi", "Other Service", "USB"]
let list = ["-listallnetworkservices"]
let pac = "https://private.invalid/test.pac"
func dictionary(_ text: String) -> String { "<dictionary> {\n  \(text)\n}\n" }
let quiet = dictionary("ExceptionsList : <array> {\n    0 : *.invalid\n  }\n  ExcludeSimpleHostnames : 0")
let getters = ["-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy", "-getautoproxyurl", "-getproxyautodiscovery"]
let setters = ["-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate", "-setautoproxystate", "-setproxyautodiscovery"]
func scan(_ active: [Set<Int>] = [[], [], []], services: [String] = names, dynamic: String = quiet) -> [Step] {
    let inventory = Step(args: list, output: header + services.joined(separator: "\n") + "\n*Inactive\n")
    var steps = [inventory]
    for (i, service) in services.enumerated() {
        for (k, getter) in getters.enumerated() {
            let on = active[i].contains(k)
            let flag = on ? "Yes" : "No"
            let output: String
            switch k {
            case 3: output = "URL: \(pac)\nEnabled: \(flag)"
            case 4: output = "Auto Proxy Discovery: " + (on ? "On" : "Off")
            default:
                let address = i == 1 ? "private.invalid\nPort: 8123" : "127.0.0.1\nPort: 7890"
                output = "Enabled: \(flag)\nServer: \(address)\nAuthenticated Proxy Enabled: 0"
            }
            steps.append(Step(args: [getter, service], output: output))
        }
    }
    return steps + [Step(args: ["--proxy"], output: dynamic), inventory]
}
func write(_ service: Int, _ key: Int, _ status: Int32 = 0) -> Step {
    Step(args: [setters[key], names[service], "off"], output: "private.invalid", status: status)
}
func inspect(_ label: String, _ steps: [Step], _ state: SystemProxyControl.State) {
    run(label, steps) { check(SystemProxyControl.inspect() == state, "state") }
}
func disable(_ label: String, _ steps: [Step], _ success: Bool) {
    run(label, steps) {
        let error = SystemProxyControl.disable()
        check((error == nil) == success, "disable")
        if let error { check(["无法核实系统代理，请检查系统设置", "未能确认系统代理已关闭，请检查系统设置"].contains(error), "privacy") }
    }
}
func reject(_ label: String, _ steps: [Step]) {
    inspect(label, steps, .unknown)
    disable(label, steps, false)
}
let off = scan()
let on = scan([[0], [], []])
let close = on + [write(0, 0)] + off
let old = SystemProxyState(http: "private.invalid", https: nil, socks: nil, pac: pac)
check(old.summary == "HTTP · PAC" && SystemProxyState().isValid, "compatibility")
func window(_ time: String, _ tag: String) {
    if time == "15:14" {
        for phase in ["14:21 same PID stale-on", "15:12 reconnect", "timeout", "cleanup"] {
            inspect("S1 \(tag) \(phase)", off, .off)
        }
    } else {
        inspect("S2 \(tag) reject", on, .on)
        disable("S2 \(tag) explicit", close, true)
        for phase in ["retry", "disconnect", "stale-on", "failed cleanup"] {
            inspect("S2 \(tag) \(phase)", off, .off)
        }
        disable("S2 \(tag) next day", close, true)
    }
}
for time in ["15:14", "15:19"] {
    window(time, "baseline")
    for listener in ["none", "expected", "other", "unknown"] {
        for bind in ["127.0.0.1", "::1", "0.0.0.0", "::"] {
            window(time, "S6 \(listener) \(bind) 7890")
        }
    }
}
disable("S3 already off", off, true)
for k in 0..<5 {
    let single = scan([[], [k], []])
    inspect("S3 non-primary \(k)", single, .on)
    disable("S3 only \(k)", single + [write(1, k)] + off, true)
}
let mixed = scan([[0, 2], [1, 3], [4]])
let batch = [write(0, 0), write(0, 2), write(1, 1), write(1, 3), write(2, 4)]
disable("S3 mixed", mixed + batch + off, true)
disable("S3 partial", mixed + [write(0, 0, 1)] + Array(batch.dropFirst()) + on, false)
disable("S3 cancelled but read off", on + [write(0, 0, -1)] + off, false)
disable("S3 silent failure", on + [write(0, 0)] + on, false)
disable("S3 user re-enabled discovery", on + [write(0, 0)] + scan([[], [], [4]]), false)
var reordered = off
reordered[17].output = header + names.reversed().joined(separator: "\n")
disable("S3 reorder", on + [write(0, 0)] + reordered, true)
disable("S3 service changed between scans", on + [write(0, 0)] + scan(services: ["A"]), false)

var printed = [String]()
func command(_ arg: String, _ expected: Int32, _ lines: [String], _ steps: [Step]) {
    run("S4 \(arg)", steps) {
        printed = []
        check(proxyCommand(arg) == expected && printed == lines, "CLI output")
    }
}
command("--proxy-restore", 1, ["不支持恢复系统代理。如需开启，请前往系统设置或对应软件"], [])
command("--proxy-status", 0, ["off"], off)
command("--proxy-status", 0, ["on"], on)
command("--proxy-status", 1, ["unknown"], [Step(args: list, output: "")])
let warning = "关闭后不会自动恢复。如需开启，请前往系统设置或对应软件"
command("--proxy-off", 0, [warning, "off"], close)
command("--proxy-off", 1, [warning, "FAIL: 无法核实系统代理，请检查系统设置"], [Step(args: list, output: "")])

for tag in ["missing", "broken", "expired", "same", "all off", "link", "stale"] {
    inspect("S5 \(tag)", off, .off)
    disable("S5 \(tag)", close, true)
}
for text in ["", header, header + "*Disabled", header + "A\nA", "bad\nA", header + "A\u{fffd}", header + header + "A"] {
    reject("S5 inventory", [Step(args: list, output: text)])
}
for index in off.indices {
    var failed = on
    failed[index].status = 7
    if index == 0 { failed = [failed[0]] }
    reject("S5 status \(index)", failed)
    disable("S5 after status \(index)", on + [write(0, 0)] + failed, false)
}
func replace(_ index: Int, _ text: String) -> [Step] {
    var steps = off
    steps[index].output = text
    return steps
}
for index in 1...5 {
    for text in ["", "Enabled: No", off[index].output + "\n" + off[index].output, off[index].output + "\nEnabled: Yes"] {
        reject("S5 malformed \(index)", replace(index, text))
    }
}
for index in 1...3 {
    for text in ["Enabled: NotYes\nServer: a\nPort: 1", "Enabled: Yes\nServer: \nPort: 0",
                 "Enabled: No\nServer: a", "Enabled: Yes\nServer: a\nPort: 65536"] {
        reject("S5 endpoint \(index)", replace(index, text))
    }
    inspect("S5 unset \(index)", replace(index, "Enabled: No\nServer: \nPort: 0"), .off)
}
for url in ["", "(null)", "relative", "https://", "http://bad host/a", "https://x:99999/a"] {
    reject("S5 PAC", replace(4, "URL: \(url)\nEnabled: Yes"))
}
inspect("S5 unset PAC", replace(4, "URL: (null)\nEnabled: No"), .off)
inspect("S5 file PAC", replace(4, "URL: file:///tmp/synthetic.pac\nEnabled: Yes"), .on)
reject("S5 wrong discovery", replace(5, "Enabled: Yes"))
reject("S5 drift", replace(17, header + "A"))
disable("S5 drift during readback", on + [write(0, 0)] + replace(17, header + "A"), false)
reject("S5 invalid dynamic despite service on", scan([[0], [], []], dynamic: "invalid"))
for entry in ["<dictionary> {", "<array> {", "<unknown> {", "{", "}", "<dictionary> {\n  }"] {
    // A single closing brace after an open container leaves the outer dictionary truncated.
    let nested = dictionary("ExceptionsList : <array> {\n  0 : \(entry)\n  }")
    reject("S5 nested off \(entry)", scan(dynamic: nested))
    reject("S5 nested on \(entry)", scan([[0], [], []], dynamic: nested))
}
for active: [Set<Int>] in [[[], [], []], [[0], [], []]] {
    let broken = dictionary("HTTPEnable : 0\nHTTPProxy : {\nHTTPPort : 80")
    reject("S5 broken scalar", scan(active, dynamic: broken))
    var changed = scan(active, services: ["é", "Other Service", "USB"])
    changed[17].output = changed[17].output.replacingOccurrences(of: "é", with: "e\u{301}")
    reject("S5 changed service bytes", changed)
}
let exceptions = dictionary("ExceptionsList : <array> {\n  0 : *.invalid\n  1 : 169.254/16\n  2 : ::1\n  }")
let exceptionsOff = scan(dynamic: exceptions)
let exceptionsOn = scan([[0], [], []], dynamic: exceptions)
inspect("S5 scalar exceptions off", exceptionsOff, .off)
disable("S5 scalar exceptions off", exceptionsOff, true)
inspect("S5 scalar exceptions on", exceptionsOn, .on)
disable("S5 scalar exceptions on", exceptionsOn + [write(0, 0)] + exceptionsOff, true)
let activeDynamic = ["HTTPEnable : 1\nHTTPProxy : private.invalid\nHTTPPort : 7890",
                     "HTTPSEnable : 1\nHTTPSProxy : private.invalid\nHTTPSPort : 7890",
                     "SOCKSEnable : 1\nSOCKSProxy : private.invalid\nSOCKSPort : 7890",
                     "ProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : \(pac)", "ProxyAutoDiscoveryEnable : 1"]
for (i, text) in activeDynamic.enumerated() {
    let value = dictionary(text)
    reject("S5 dynamic conflict \(i)", replace(16, value))
    inspect("S5 dynamic on \(i)", scan([[i], [], []], dynamic: value), .on)
    disable("S5 dynamic after \(i)", on + [write(0, 0)] + replace(16, value), false)
}
run("S5 dynamic privacy", [Step(args: ["--proxy"], output: dictionary(activeDynamic.joined(separator: "\n")))]) {
    let state = SystemProxyState.current()
    check(state.http == "private.invalid:7890" && state.pac == pac && state.autoDiscovery &&
          state.summary == "HTTP · HTTPS · SOCKS · PAC · 自动代理发现", "dynamic fields")
}
for text in ["", "garbage", "<dictionary> {\nHTTPEnable : 0", dictionary(""), dictionary("HTTPEnable : 10"),
             dictionary("HTTPEnable : 1"), dictionary("HTTPEnable : 0\nHTTPEnable : 0"),
             dictionary("ProxyAutoDiscoveryEnable : 0\nProxyAutoDiscoveryEnable : 1"),
             dictionary("ProxyAutoConfigEnable : 1"), dictionary("ProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : (null)"),
             dictionary("ExceptionsList : <array> {\n0 : local"), dictionary("NotHTTPEnable : 1"),
             dictionary("FTPEnable : 1"), dictionary("HTTPPort : 7890"), dictionary("ProxyAutoDiscoveryEnable : ?")] {
    reject("S5 invalid dynamic", replace(16, text))
    run("S5 unknown legacy", [Step(args: ["--proxy"], output: text)]) {
        let state = SystemProxyState.current()
        check(!state.isValid && state.summary == "unknown" && state.isEnabled, "false off")
    }
}
for bit in ["0", "1"] {
    let passive = "FTPPassive : \(bit)"
    let passiveOff = scan(dynamic: dictionary(passive))
    inspect("S5 \(passive) alone", passiveOff, .off)
    disable("S5 \(passive) alone", passiveOff, true)
    let ftpOff = scan(dynamic: dictionary("FTPEnable : 0\n\(passive)"))
    inspect("S5 \(passive) FTP disabled", ftpOff, .off)
    for (i, text) in activeDynamic.enumerated() {
        let label = "S5 \(passive) item \(i)"
        let value = dictionary("\(passive)\n\(text)")
        let enabled = scan([[i], [], []], dynamic: value)
        inspect(label, enabled, .on)
        disable(label, enabled + [write(0, i)] + ftpOff, true)
        reject("\(label) conflict", scan(dynamic: value))
        reject("\(label) FTP enabled", scan([[i], [], []], dynamic: dictionary("\(text)\nFTPEnable : 1\n\(passive)")))
    }
    for extra in ["FTPEnable : 1", "FTPEnable : 2", "FTPPassive : 0", "FTPPassive : 1",
                  "Unknown : 0", "HTTPEnable : 1", "ExceptionsList : <array> {\n0 : <dictionary> {\n}\n}"] {
        reject("S5 \(passive) with \(extra)", scan(dynamic: dictionary("\(passive)\n\(extra)")))
    }
}
for value in ["", "2", "-1", "01", "1.0", "true", "0 1", "1 : 0", "<array> {\n0 : 1\n}", "<dictionary> {\nFTPEnable : 0\n}"] {
    let invalid = dictionary("FTPPassive : \(value)")
    reject("S5 invalid passive off \(value)", scan(dynamic: invalid))
    reject("S5 invalid passive on \(value)", scan([[0], [], []], dynamic: invalid))
    disable("S5 invalid passive readback \(value)", on + [write(0, 0)] + scan(dynamic: invalid), false)
}
reject("S5 nested passive", scan(dynamic: dictionary("ExceptionsList : <array> {\nFTPPassive : 1\n}")))
print("PASS cases=\(cases) calls=\(Shell.calls) setters=\(Shell.writes) peakSteps=\(Shell.peak)")
