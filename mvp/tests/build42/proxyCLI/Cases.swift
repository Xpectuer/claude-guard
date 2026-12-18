    static var checks = 0
    static func expect(_ pass: Bool, line: Int = #line) {
        checks += 1
        if !pass { fatalError("line \(line) fault=\(fault) events=\(events) output=\(output)") }
    }
    static func reset(_ issue: String = "", _ values: [State] = [.off]) {
        fault = issue
        events = []; files = []; states = values; output = [:]
        running = nil; sessionID = nil; startCode = 0; stopCode = 0
    }
    static let write = ["off","+input","+runtime.yaml","start"]
    static let clear = ["-input","-runtime.yaml"]
    static let cleanup = ["stop","-monitor"] + clear + ["retire"]
    static var ok: Bool { output["ok"] as? Bool == true }
    static func checkState(_ s: State, _ result: Object) {
        let data = try! JSONSerialization.data(withJSONObject: result)
        let decoded = try! JSONSerialization.jsonObject(with: data) as! Object
        expect(decoded["proxyState"] as? String == s.rawValue)
        expect(s == .unknown ? decoded["systemProxy"] is NSNull :
               decoded["systemProxy"] as? Bool == (s == .on))
    }
    static func runCases() async {
        // S1/S2/S6. Listener and legacy metadata are deliberately outside inspect().
        for window in [14,19] {
            for listener in ["none","expected","other","unknown"] {
                for address in ["127.0.0.1","::1","0.0.0.0","::"] {
                    reset(window == 14 ? "timeout" : "", window == 14 ? [.off] : [.on])
                    let tags: Set = ["14:21-samePID-three-7890", "\(address)-7890-\(listener)"]
                    files = tags
                    await start(base)
                    if window == 14 {
                        expect(events == write + ["-input","diag"] + cleanup + ["off","fail"])
                        expect((output["error"] as? String)?.contains("超时") == true)
                        expect(!ok && output["coreClean"] as? Bool == true)
                    } else {
                        expect(events == ["on","fail"] && files == tags)
                        expect((output["error"] as? String)?.contains("--proxy-off") == true)
                        states = [.off]; events = [] // independent explicit-off result
                        await start(base)
                        expect(events == write + ["-input","launch","off","ok"])
                        events = []; stop()
                        expect(events == cleanup + ["off","ok"] && ok)
                        states = [.on]; events = []; await start(base)
                        expect(events == ["on","fail"])
                        states = [.off]; events = []; await start(base)
                        expect(ok); stop()
                    }
                    expect(files == tags && states == [.off])
                }
            }
        }
        // S3/S5. The shared module owns service parsing and partial setter failures.
        for label in ["local","remote","otherPort","mixed","PAC","discovery","partial-on"] {
            reset(label, [.on]); await start(base)
            expect(events == ["on","fail"] && files.isEmpty)
        }
        for label in ["HTTP","HTTPS","SOCKS","PAC","discovery","service-drift","cancelled-unknown"] {
            reset(label, [.unknown]); await start(base)
            expect(events == ["unknown","fail"] && files.isEmpty)
            expect(!(output["error"] as! String).contains("--proxy-off"))
        }
        for s in [State.off,.on,.unknown] {
            reset("", [s]); checkState(s, status()); expect(events == [s.rawValue])
            files.insert("log")
            let log = logs(1)
            expect(Set(log.keys) == ["runtime","mihomo.log","tun.name","diagnosticsSaved"])
            expect(log["mihomo.log"] as? [String] == ["WARN"] && events == [s.rawValue])
            events = []; stop()
            expect(ok == (s == .off) && output["proxyRestored"] as? Bool == false)
            expect(events == ["stop","-monitor"] + clear + [s.rawValue,ok ? "ok" : "fail"])
            checkState(s, output)
            if s != .off {
                reset("", [.off,s,.off]); await start(base)
                expect(events == write + ["-input","launch",s.rawValue] + cleanup + ["off","fail"])
                expect(!ok && files.isEmpty)
                reset("", [.off,.off,s]); await start(base); stop()
                expect(!ok && output["coreClean"] as? Bool == true && states == [s])
                checkState(s, output)
            }
        }
        for old in ["absent","broken","expired","same","allOff","link","stale"] {
            reset()
            if old != "absent" { files = ["cli-proxy.json", "cli-proxy.json.stale", old] }
            let original = files
            await start(base); expect(ok); stop()
            expect(ok && files == original && output["proxyRestored"] as? Bool == false)
        }
        // S4. Gate order, existing session, helper identity, route and config checks.
        for n in 0...5 {
            reset()
            func gate(_ i: Int) -> Bool { events.append(String(i)); return i != n }
            let rejected = rejection(uid: {gate(0)}, console: {gate(1)}, helper: {gate(2)},
                runtime: {if !gate(3) { throw Fault.write }}, lock: {gate(4)})
            expect((rejected == nil) == (n == 5) && events == (0...min(n,4)).map(String.init))
        }
        for reason in ["active","GUI","version","foreign","conflict","physical","key"] {
            reset(reason); if reason == "active" { running = 42 }
            await start(base); expect(events == ["fail"] && files.isEmpty)
        }
        for reason in ["+input","+runtime.yaml"] {
            reset(reason); await start(base)
            expect(events == Array(write.prefix(reason == "+input" ? 2 : 3)) + clear + ["off","fail"])
            expect(files.isEmpty && output["configRemoved"] as? Bool == true)
        }
        for code: Int32 in [1,10,11,12,13,14,15,16,17,18,20,99] {
            reset(); startCode = code; await start(base)
            let expected = write + ["-input","diag"] + clear + ["off","fail"]
            expect(events == expected && files.isEmpty)
            expect(output["code"] as? Int32 == code && output["proxyRestored"] as? Bool == false)
            if code == 17 { expect(output["stage"] as? String == "foreign-route") }
        }
        for reason in ["v6","route","leak","launch","drift","reject"] {
            reset(reason); await start(base)
            let launch = ["launch","drift","reject"].contains(reason) ? ["launch"] : []
            let statusRead = reason == "reject" ? ["off"] : []
            let before = write + ["-input"] + launch + statusRead
            expect(events == before + ["diag"] + cleanup + ["off","fail"] && files.isEmpty)
        }
        for code: Int32 in [1,15,18,22,23] {
            reset(); stopCode = code; sessionID = "session"; files = ["monitor","runtime.yaml","input"]
            stop()
            if code == 1 || code == 15 || code == 18 {
                expect(events == ["stop","fail"] && files.count == 3)
            } else {
                expect(events == ["stop"] + clear + ["off","fail"] && files == ["monitor"])
                expect(output["coreClean"] as? Bool == false)
            }
        }
        reset("changed"); stopCode = 22; sessionID = "session"; stop()
        expect(events == ["stop"] + clear + ["retire","off","fail"])
        reset(); sessionID = "session"; stop("monitor", fromMonitor: true)
        expect(events == cleanup + ["fail"])
        for residue in ["dns-session","routes-owned","tun.name","mihomo.pid","alive"] {
            reset(residue); files = [residue]; running = 42; stop()
            expect(!ok && output["coreClean"] as? Bool == false && states == [.off])
        }
        for error in ["-input","-runtime.yaml","-monitor","GUI"] {
            reset(error); files = ["monitor","input","runtime.yaml"]; stop()
            expect(!ok && output["coreClean"] as? Bool == true && files.count == 1)
            expect(files.contains(error == "GUI" ? "runtime.yaml" : String(error.dropFirst())))
        }
        reset("-input"); await start(base)
        expect(events == write + ["-input"] + cleanup + ["off","fail"] && files == ["input"])
        print("proxyCLI S1–S6 PASS \(checks) checks")
    }
}
@main struct Tests {
    static func main() async { await CLI.runCases() }
}
