import Foundation
import SystemConfiguration
import Darwin

let install = "/Library/Application Support/ClaudeGuardRecovery"
let state = "/private/var/db/com.claudeguard.recovery"
let journal = state + "/transaction.plist"
let label = "com.claudeguard.recovery"
let pending = "系统代理归属待确认，Guard 已暂停"
typealias Group = [String: Any]
struct Failure: Error, CustomStringConvertible { let description: String; init(_ s: String) { description = s } }
func require(_ yes: Bool, _ message: String) throws { if !yes { throw Failure(message) } }
func equal(_ a: Group, _ b: Group) -> Bool { typedEqual(a,b) }
func bytes(_ g: Group) throws -> Data { try PropertyListSerialization.data(fromPropertyList: g, format: .binary, options: 0) }
func decode(_ d: Data) throws -> Group {
    guard let g = try PropertyListSerialization.propertyList(from: d, options: [], format: nil) as? Group else { throw Failure("日志格式错误") }
    return g
}
func directory() throws {
    if mkdir(state, 0o700) != 0 && errno != EEXIST { throw Failure("创建事务目录失败") }
    var s = stat()
    try require(lstat(state, &s) == 0 && s.st_uid == 0 && s.st_mode == (S_IFDIR | 0o700), "事务目录身份不符")
}
func readJournal() throws -> Group? {
    let fd = open(journal, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    if fd < 0 && errno == ENOENT { return nil }
    try require(fd >= 0, "打开日志失败")
    let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var s = stat()
    try require(fstat(fd, &s) == 0 && s.st_uid == 0 && s.st_mode == (S_IFREG | 0o600) && s.st_nlink == 1, "日志身份不符")
    return try decode(h.readToEnd() ?? Data())
}
func save(_ record: Group) throws {
    let tmp = state + "/.new-" + UUID().uuidString
    let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    try require(fd >= 0, "暂存日志失败")
    let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { unlink(tmp) }
    try h.write(contentsOf: bytes(record))
    try require(fcntl(fd, F_FULLFSYNC) == 0 && rename(tmp, journal) == 0, "事务日志持久化失败")
    let dir = open(state, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    defer { if dir >= 0 { close(dir) } }
    try require(dir >= 0 && fsync(dir) == 0, "目录刷盘失败")
    try require(equal(try readJournal() ?? [:], record), "日志刷盘读回失败")
}
func primaryService(ipv4: Group?, ipv6: Group?) -> String {
    let services = Set([ipv4, ipv6].compactMap { $0?["PrimaryService"] as? String })
    return services.count == 1 ? services.first! : ""
}
struct Service {
    let prefs: SCPreferences
    let proto: SCNetworkProtocol
    let store: SCDynamicStore
    let uuid: String
    let name: String
    init(_ uuid: String) throws {
        guard UUID(uuidString: uuid)?.uuidString == uuid.uppercased(),
              let p = SCPreferencesCreate(nil, label as CFString, nil),
              SCPreferencesLock(p, false) else { throw Failure("服务 UUID 或配置锁不可用") }
        prefs = p
        SCPreferencesSynchronize(p)
        guard let service = SCNetworkServiceCopy(p, uuid as CFString),
              let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies),
              SCNetworkProtocolGetEnabled(proto),
              let store = SCDynamicStoreCreate(nil, label as CFString, nil, nil) else { throw Failure("服务或已启用的代理协议不可用") }
        self.name = SCNetworkServiceGetName(service) as String? ?? "名称未取得"
        self.proto = proto; self.store = store; self.uuid = uuid
    }
    func snapshot() throws -> Group {
        let key = "State:/Network/Service/" + uuid + "/Proxies"
        let active = SCDynamicStoreCopyValue(store, key as CFString)
        if active == nil { try require(SCError() == kSCStatusNoKey, "读取生效组失败") }
        guard let reader = SCPreferencesCreate(nil, label as CFString, nil),
              let current = SCNetworkServiceCopy(reader, uuid as CFString),
              let liveProtocol = SCNetworkServiceCopyProtocol(current, kSCNetworkProtocolTypeProxies) else { throw Failure("独立重读持久组失败") }
        let persisted = SCNetworkProtocolGetConfiguration(liveProtocol)
        if persisted == nil { try require(SCError() == kSCStatusNoKey || SCError() == kSCStatusOK, "读取持久组失败") }
        let ipv4 = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? Group
        let ipv6 = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv6" as CFString) as? Group
        guard let effective = SCDynamicStoreCopyProxies(store) as? Group else { throw Failure("读取系统生效代理失败") }
        return ["persistent": wrap(persisted), "effective": wrap(active), "systemEffective": effective, "primary": primaryService(ipv4: ipv4, ipv6: ipv6)]
    }
    func wrap(_ value: Any?) -> Group { value.map { ["value": $0] } ?? [:] }
}
func bootID() throws -> String {
    var value = [CChar](repeating: 0, count: 64)
    var length = value.count
    try require(sysctlbyname("kern.bootsessionuuid", &value, &length, nil, 0) == 0, "读取启动代次失败")
    guard let uuid = UUID(uuidString: String(cString: value)) else { throw Failure("启动代次无效") }
    return uuid.uuidString
}
func checkApproval(_ record: Group, _ nonce: String, _ now: Group) throws {
    guard let review = record["review"] as? Group,
          review["nonce"] as? String == nonce, review["boot"] as? String == (try bootID()),
          review["phase"] as? String == record["phase"] as? String,
          let issued = review["uptime"] as? Double,
          (0...120).contains(ProcessInfo.processInfo.systemUptime - issued),
          let reviewed = review["current"] as? Group, equal(reviewed, now)
    else { throw Failure("授权已失效，请重新显示现状和目标") }
}
func validateBaseline(_ baseline: Group) throws {
    for key in ["persistent", "effective"] {
        guard let group = baseline[key] as? Group,
              group.isEmpty || (group.count == 1 && group["value"] is Group) else { throw Failure("基线整组格式无效") }
    }
}
func output(_ value: Group) throws {
    FileHandle.standardOutput.write(try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0))
}
func verifyResident() throws {
    let config = try Data(contentsOf: URL(fileURLWithPath: "/Library/LaunchDaemons/" + label + ".plist"))
    guard let path = (try decode(config)["ProgramArguments"] as? [String])?.first,
          path.hasPrefix(install + "/"), path.hasSuffix("/recovery") else { throw Failure("驻留作业路径不符") }
    let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
    let relative = dir.lastPathComponent
    try require(relative.range(of: #"^[0-9]+\.[0-9]+\.[0-9]+$"#, options: .regularExpression) != nil && dir.path == install + "/" + relative, "驻留版本无效")
    for object in [install, dir.path, dir.appendingPathComponent("verify").path] {
        var metadata = stat()
        try require(lstat(object, &metadata) == 0 && metadata.st_uid == 0 && metadata.st_mode & 0o022 == 0 && metadata.st_mode & S_IFMT != S_IFLNK, "组件权限不符")
    }
    let task = Process()
    task.executableURL = dir.appendingPathComponent("verify")
    task.standardOutput = FileHandle.standardError
    try task.run(); task.waitUntilExit()
    try require(task.terminationStatus == 0, "独立恢复主体身份未核准")
}
#if GUEST
func directSettings(_ settings: Group) -> Bool {
    let flags: Set<String> = ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable", "FTPEnable", "GopherEnable", "RTSPEnable"]
    return settings.allSatisfy { key, value in
        switch key {
        case "__SCOPED__":
            guard let scopes = value as? [String: Group] else { return false }
            return scopes.values.allSatisfy(directSettings)
        case "ExceptionsList": return value is [String]
        case "ExcludeSimpleHostnames", "FTPPassive": return value is NSNumber
        default: return flags.contains(key) && (value as? NSNumber)?.doubleValue == 0
        }
    }
}
func requireGuest() throws {
    var size = 0
    try require(sysctlbyname("hw.model", nil, &size, nil, 0) == 0 && size > 1, "读取机器型号失败")
    var model = [CChar](repeating: 0, count: size)
    try require(sysctlbyname("hw.model", &model, &size, nil, 0) == 0 && String(cString: model).hasPrefix("VirtualMac"), "仅限已授权 Apple 虚拟 macOS guest")
}
#endif
func run(_ args: [String]) throws {
    try require(geteuid() == 0, "需要管理员授权")
    #if GUEST
    try requireGuest()
    #endif
    try directory()
    let lock = open(state + "/lock", O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
    try require(lock >= 0 && flock(lock, LOCK_EX) == 0, "获取事务锁失败")
    defer { close(lock) }
    #if GUEST
    if let op = args.first, ["prepare", "handoff", "install-test-pac", "commit-only"].contains(op) {
        let path = "/private/var/db/com.claudeguard.recovery.install/active/journal.json"
        var st = stat()
        if lstat(path,&st) == 0 {
            let data = try Data(contentsOf:URL(fileURLWithPath:path))
            let journal = try JSONSerialization.jsonObject(with:data) as? Group
            let phase = journal?["phase"] as? String ?? ""
            try require(phase.hasPrefix("verified-"), "安装事务尚未核准，暂停新会话；打开 Claude Guard 修复")
        } else {
            try require(errno == ENOENT, "安装事务状态未知，暂停新会话")
            var parent = stat()
            try require(lstat("/private/var/db/com.claudeguard.recovery.install",&parent) != 0 && errno == ENOENT, "安装事务切换中，暂停新会话")
        }
    }
    #endif
    var record = try readJournal() ?? [:]
    guard let command = args.first else { throw Failure("需要命令") }
    if command == "observe" && record.isEmpty { return }
    let id: String
    if command == "inspect" || command == "prepare" { id = args.count == 2 ? args[1] : "" }
    else { id = record["uuid"] as? String ?? "" }
    if !record.isEmpty {
        guard let generation = record["generation"] as? String,
              UUID(uuidString: generation)?.uuidString == generation,
              record["url"] as? String == "http://127.0.0.1:19876/" + generation + ".pac",
              let baseline = record["before"] as? Group else { throw Failure("事务缺少有效代次或基线") }
        try validateBaseline(baseline)
    }
    let service = try Service(id)
    defer { SCPreferencesUnlock(service.prefs) }
    let now = try service.snapshot()
    if command == "inspect" { try output(now); return }
    let phase = record["phase"] as? String ?? ""
    if command == "observe" {
        if phase == "handoff-intent", let baseline = record["before"] as? Group {
            let prior = record["observed"] as? Group ?? [:]
            let next = try observeHandoff(before:baseline,prior:prior,now:now,serviceName:service.name,
                                          console:consoleIdentity(),boot:bootID(),at:Date())
            if !equal(prior,next) {
                record["observed"] = next
                try save(record)
                if let note = incident(record)?["正文"] as? String { NSLog("%@",note) }
            }
            return
        }
        if phase != "manually-closed" {
            print(pending)
            if let review = record["review"] as? Group, let reviewed = review["current"] as? Group, !equal(reviewed, now) {
                record.removeValue(forKey: "review")
            } else if let previous = record["observed"] as? Group, equal(previous, now) { return }
            record["observed"] = now; record["notice"] = pending
            try save(record)
        }
        return
    }
    if command == "status-text" {
        print("服务：\(service.name)（\(id)）")
        print("事务阶段：\(phase)")
        guard let event = incident(record) else { print(phase == "manually-closed" ? "人工复核已登记" : pending); return }
        for key in ["正文","观察时间UTC","观察者时区","系统日志写入时间","写入工具","发起者"] {
            if let text = event[key] as? String { print("\(key)：\(text)") }
        }
        for row in event["逐键差异"] as? [Group] ?? [] {
            print("\(row["读数"] as? String ?? "") \(row["键"] as? String ?? "")  \(row["原值"] as? String ?? "") → \(row["现值"] as? String ?? "")")
        }
        return
    }
    if command == "status" {
        try output(["phase": phase, "uuid": id, "serviceName":service.name, "current": now, "record": record, "诊断":incident(record) ?? [:],
                    "notice": (incident(record)?["正文"] as? String) ?? (phase == "manually-closed" ? "人工复核已登记" : pending)]); return
    }
    try require(phase != "manually-closed" || command == "prepare", "已归档事务不能再次恢复")
    try verifyResident()
    if command == "review" {
        guard let target = record["before"] as? Group else { throw Failure("无可恢复事务") }
        let nonce = UUID().uuidString
        record["review"] = ["nonce": nonce, "current": now, "boot": try bootID(), "phase": phase, "uptime": ProcessInfo.processInfo.systemUptime]
        try save(record)
        try output(["authorization": nonce, "uuid": id, "current": now, "target": target, "phase": phase, "notice": pending]); return
    }
    try require(now["primary"] as? String == id, "选定 UUID 当前非主服务，已暂停")
    if command == "close-manual" {
        guard args.count == 3, let evidence = UUID(uuidString: args[2]),
              let baseline = record["before"] as? Group, equal(now, baseline) else { throw Failure("需核实当前整组、原管理者与请求证据后重新授权") }
        try checkApproval(record, args[1], now)
        record["phase"] = "manually-closed"; record["operatorEvidence"] = evidence.uuidString
        record.removeValue(forKey: "review"); try save(record)
        print("人工复核已登记"); return
    }
    var target: Group
    var intent: String
    var applying = false
    #if GUEST
    if command == "prepare" {
        try require(record.isEmpty || phase == "manually-closed", "存在未结束事务")
        guard let global = now["systemEffective"] as? Group else { throw Failure("系统生效组缺失") }
        try require(directSettings(global), "系统生效代理未核实为直连")
        for name in ["persistent", "effective"] {
            guard let wrapped = now[name] as? Group else { throw Failure("基线缺项") }
            try require(directSettings(wrapped["value"] as? Group ?? [:]), "QA 演练只接受已核实的直连基线")
        }
        if phase == "manually-closed" {
            guard let old = record["generation"] as? String, let uuid = UUID(uuidString: old) else { throw Failure("旧事务代次无效") }
            let archive = state + "/closed-" + uuid.uuidString + ".plist"
            let copy = try bytes(record)
            if FileManager.default.fileExists(atPath: archive) {
                try require(equal(try decode(Data(contentsOf: URL(fileURLWithPath: archive))), record), "旧事务归档冲突")
            } else { try copy.write(to: URL(fileURLWithPath: archive), options: .withoutOverwriting) }
            let archiveFD = open(archive, O_RDONLY | O_NOFOLLOW)
            defer { if archiveFD >= 0 { close(archiveFD) } }
            try require(archiveFD >= 0 && fcntl(archiveFD, F_FULLFSYNC) == 0, "旧事务归档刷盘失败")
        }
        let token = UUID().uuidString
        let url = "http://127.0.0.1:19876/" + token + ".pac"
        let group: Group = ["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": url]
        record = ["uuid": id, "generation": token, "url": url, "before": now, "expected": ["value": group], "phase": "handoff-intent", "originalManager": "guest-admin-direct", "commitAttempts": 0, "applyAttempts": 0]
        record["observed"] = try observeHandoff(before:now,prior:[:],now:now,serviceName:service.name,
                                                console:consoleIdentity(),boot:bootID(),at:Date())
        try save(record); try output(record); return
    }
    if command == "handoff" {
        try require(phase == "handoff-intent", "阶段错误")
        try require(incident(record) == nil,"此代发现外部改写，已暂停接管")
        guard let baseline = record["before"] as? Group, equal(baseline, now) else { throw Failure("直连现场已变化，停止演练") }
        record["listener"] = try witness(record["generation"] as? String ?? ""); record["handoff"] = now; record["phase"] = "handed-off"; try save(record); return
    }
    if command == "install-test-pac" || command == "commit-only" {
        guard phase == "handed-off", let previous = record["handoff"] as? Group, equal(previous, now),
              let expected = record["expected"] as? Group else { throw Failure("交权后配置已变") }
        guard let owner = record["listener"] as? Group, equal(try witness(record["generation"] as? String ?? ""), owner) else { throw Failure("监听者已变") }
        target = expected; intent = "test-pac"; applying = true
    } else if command != "restore" { throw Failure("未知命令") }
    else { target = [:]; intent = "restore" }
    #else
    try require(command == "restore", "未知命令")
    target = [:]; intent = "restore"
    #endif
    if !applying {
        guard args.count == 2,
              let baseline = record["before"] as? Group, let group = baseline["persistent"] as? Group
        else { throw Failure("需重新检查并授权当前整组恢复") }
        try checkApproval(record, args[1], now)
        if ["handoff-intent", "handed-off"].contains(phase) {
            print("尚未写 PAC。重新打开原客户端系统代理 → 重新检查")
            return
        }
        record.removeValue(forKey: "review")
        if equal(now, baseline) {
            record["phase"] = "awaiting-path-check"; try save(record); print("整组已相符，请核验原管理者和实际请求路径"); return
        }
        target = group
    }
    #if GUEST
    func interruptAt(_ point: String) {
        if ProcessInfo.processInfo.environment["M1_GUEST_PAUSE"] == point { raise(SIGSTOP) }
    }
    #endif
    record["phase"] = intent + "-intent"; record["prewrite"] = now
    try save(record)
    #if GUEST
    interruptAt("before-write")
    #endif
    try require(equal(try service.snapshot(), now), pending)
    if let current = now["persistent"] as? Group, !equal(current, target) {
        let value = target["value"] as? NSDictionary
        try require(SCNetworkProtocolSetConfiguration(service.proto, value as CFDictionary?), "准备整组配置失败")
        record["commitAttempts"] = (record["commitAttempts"] as? Int ?? 0) + 1
        try save(record)
        try require(equal(try service.snapshot(), now), pending)
        try require(SCPreferencesCommitChanges(service.prefs), "commit 失败")
    }
    record["phase"] = intent + "-committed"; record["afterCommit"] = try service.snapshot()
    try save(record)
    #if GUEST
    if command == "commit-only" { throw Failure("故障注入：commit 后跳过 apply") }
    #endif
    guard let committed = try service.snapshot()["persistent"] as? Group, equal(committed, target) else { throw Failure("commit 后独立读回不符") }
    record["phase"] = intent + "-apply-intent"
    record["applyAttempts"] = (record["applyAttempts"] as? Int ?? 0) + 1
    try save(record)
    let beforeApply = try service.snapshot()
    try require(beforeApply["primary"] as? String == id && equal(beforeApply["persistent"] as? Group ?? [:], target), pending)
    try require(SCPreferencesApplyChanges(service.prefs), "apply 失败")
    #if GUEST
    interruptAt("after-apply")
    #endif
    record["phase"] = intent + "-awaiting-path-check"; record["afterApply"] = try service.snapshot()
    try save(record); try output(record)
}
func resident() -> Never {
    while true {
        do { try run(["observe"]) }
        catch { NSLog("%@ %@", pending, String(describing: error)) }
        sleep(5)
    }
}
#if GUEST
if CommandLine.arguments.dropFirst() == ["identity-self"] {
    do { _ = try attestSelf(); exit(0) } catch { fputs("\(error)\n",stderr); exit(77) }
}
if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "serve" {
    do { try serve(CommandLine.arguments[2]) } catch { fputs("\(error)\n", stderr); exit(77) }
}
#endif
#if SELFTEST
do { try testApprovals(); exit(0) }
catch { fputs("\(error)\n", stderr); exit(1) }
#endif
if CommandLine.arguments.dropFirst() == ["resident"] { resident() }
do { try run(Array(CommandLine.arguments.dropFirst())) }
catch { fputs("\(pending)；\(error)\n", stderr); exit(77) }
