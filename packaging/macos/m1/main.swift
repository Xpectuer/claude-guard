import Foundation
import SystemConfiguration
import Darwin
@_silgen_name("cg_pinned") func pinned(_ fd:Int32,_ expected:String) -> Int32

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
@_silgen_name("cg_open_protected") func openProtected(_ path:String,_ directory:Int32) -> Int32
@_silgen_name("cg_run_verified") func runVerified(_ fd:Int32,_ path:String,_ owner:uid_t) -> Int32
@_silgen_name("cg_acl") func safeACL(_ fd:Int32) -> Int32
func protectedFile(_ path:String, directory:Bool = false) throws -> FileHandle {
    let fd = openProtected(path,directory ? 1 : 0)
    try require(fd >= 0,"对象、祖先或 ACL 未核准")
    return FileHandle(fileDescriptor:fd,closeOnDealloc:true)
}
func directory() throws {
    _ = try protectedFile("/private/var/db",directory:true)
    if mkdir(state, 0o700) != 0 && errno != EEXIST { throw Failure("创建事务目录失败") }
    _ = try protectedFile(state,directory:true)
    var s = stat()
    try require(lstat(state, &s) == 0 && s.st_uid == 0 && s.st_mode == (S_IFDIR | 0o700), "事务目录身份不符")
}
func readJournal() throws -> Group? {
    let fd = open(journal, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    if fd < 0 && errno == ENOENT { return nil }
    try require(fd >= 0, "打开日志失败")
    let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var s = stat()
    try require(fstat(fd, &s) == 0 && s.st_uid == 0 && s.st_mode == (S_IFREG | 0o600) && s.st_nlink == 1 && safeACL(fd) == 1, "日志身份不符")
    return try decode(h.readToEnd() ?? Data())
}
func save(_ record: Group) throws {
    let tmp = state + "/.new-" + UUID().uuidString
    let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    try require(fd >= 0, "暂存日志失败")
    let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { unlink(tmp) }
    try require(safeACL(fd) == 1,"暂存日志 ACL 不可信")
    try h.write(contentsOf: bytes(record))
    try require(fcntl(fd, F_FULLFSYNC) == 0 && rename(tmp, journal) == 0, "事务日志持久化失败")
    let dir = open(state, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    defer { if dir >= 0 { close(dir) } }
    try require(dir >= 0 && fsync(dir) == 0, "目录刷盘失败")
    try require(equal(try readJournal() ?? [:], record), "日志刷盘读回失败")
}
func primaryService(ipv4: Group?, ipv6: Group?) -> String {
    let available = [ipv4, ipv6].compactMap { $0 }
    let ids = available.compactMap { $0["PrimaryService"] as? String }
    guard ids.count == available.count, ids.allSatisfy({ !$0.isEmpty }) else { return "" }
    let services = Set(ids)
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
              let liveProtocol = SCNetworkServiceCopyProtocol(current, kSCNetworkProtocolTypeProxies),
              SCNetworkProtocolGetEnabled(liveProtocol) else { throw Failure("独立重读持久组失败") }
        let persisted = SCNetworkProtocolGetConfiguration(liveProtocol)
        if persisted == nil { try require(SCError() == kSCStatusNoKey || SCError() == kSCStatusOK, "读取持久组失败") }
        let keys = ["State:/Network/Global/IPv4","State:/Network/Global/IPv6"]
        guard let families = SCDynamicStoreCopyMultiple(store,keys as CFArray,nil) as? Group else { throw Failure("主服务证据读取失败") }
        func family(_ key:String) throws -> Group? {
            guard let value = families[key] else { return nil }
            guard let group = value as? Group, let id = group["PrimaryService"] as? String,
                  UUID(uuidString:id) != nil else { throw Failure("主服务证据不完整") }
            return group
        }
        let ipv4 = try family(keys[0]), ipv6 = try family(keys[1])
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
          let phase = record["phase"] as? String, review["phase"] as? String == phase,
          let id = record["uuid"] as? String, review["uuid"] as? String == id,
          let gen = record["generation"] as? String, review["generation"] as? String == gen,
          let baseline = record["before"] as? Group, let target = review["target"] as? Group, equal(target,baseline),
          let issued = review["uptime"] as? Double,
          (0...120).contains(ProcessInfo.processInfo.systemUptime - issued),
          let reviewed = review["current"] as? Group, equal(reviewed, now)
    else { throw Failure("授权已失效，请重新显示现状和目标") }
}
// The preference lock serializes cooperating persistent writers. Dynamic Store
// has no compare-and-apply API: it can change after the final read, before apply.
func writeAuthorized(now:Group,target:Group,snapshot:() throws -> Group,prepare:() throws -> Void,
                     commit:() throws -> Void,committed:(Bool,Group) throws -> Void,apply:() throws -> Void) throws {
    try require(equal(try snapshot(),now),pending)
    guard let current = now["persistent"] as? Group else { throw Failure("持久组缺失") }
    let changed = !equal(current,target)
    var expected = now
    if changed {
        try prepare()
        try require(equal(try snapshot(),now),pending)
        try commit()
        expected["persistent"] = target
    }
    let confirmed = try snapshot()
    try require(equal(confirmed,expected),pending)
    try committed(changed,confirmed)
    try require(equal(try snapshot(),expected),pending)
    try apply()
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
@_silgen_name("cg_mapped") func mapped(_ pid:Int32,_ fd:Int32) -> Int32
func residentDirectory() throws -> URL {
    let config = try protectedFile("/Library/LaunchDaemons/" + label + ".plist").readToEnd() ?? Data()
    guard let path = (try decode(config)["ProgramArguments"] as? [String])?.first,
          path.hasPrefix(install + "/"), path.hasSuffix("/recovery") else { throw Failure("驻留作业路径不符") }
    let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
    let relative = dir.lastPathComponent
    try require(relative.range(of: #"^[0-9]+\.[0-9]+\.[0-9]+$"#, options: .regularExpression) != nil && dir.path == install + "/" + relative, "驻留版本无效")
    return dir
}
func verifyResident() throws {
    let dir = try residentDirectory(), relative = dir.lastPathComponent
    let verify = dir.appendingPathComponent("verify").path
    let pinPath = "/private/var/db/com.claudeguard.recovery.pins/" + relative
    let pin = try protectedFile(pinPath).readToEnd() ?? Data()
    let handle = try protectedFile(verify)
    guard pin.count == 65, pin.last == 10, let hash = String(data:pin.dropLast(),encoding:.ascii),
          hash.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
          pinned(handle.fileDescriptor,hash) == 1 else { throw Failure("独立核验器摘要不符") }
    try require(runVerified(handle.fileDescriptor,verify,0) == 0,"独立恢复主体身份未核准")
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
    try protectedGuest()
    #else
    let selfFile = try protectedFile(residentDirectory().appendingPathComponent("recovery").path)
    try require(mapped(getpid(),selfFile.fileDescriptor) == 1,"调用者与登记执行对象不符")
    #endif
    try directory()
    let lock = open(state + "/lock", O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
    var lockStat = stat()
    try require(lock >= 0 && fstat(lock,&lockStat) == 0 && lockStat.st_uid == 0 && lockStat.st_mode == (S_IFREG|0o600) && lockStat.st_nlink == 1 && safeACL(lock) == 1 && flock(lock, LOCK_EX) == 0, "获取事务锁失败")
    defer { close(lock) }
    #if GUEST
    if let op = args.first, ["prepare", "handoff", "install-test-pac", "commit-only"].contains(op) {
        let path = "/private/var/db/com.claudeguard.recovery.install/active/journal.json"
        var st = stat()
        if lstat(path,&st) == 0 {
            let data = try protectedFile(path).readToEnd() ?? Data()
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
    if !["inspect","status","status-text"].contains(command), id == record["uuid"] as? String {
        let prior = record["observed"] as? Group ?? [:]
        if try revokeObservedChange(&record,now:now,observe:{ previous in
            try observeHandoff(before:previous,prior:prior,now:now,serviceName:service.name,
                               console:consoleIdentity(),boot:bootID(),at:Date())
        }) { try save(record) }
    }
    if command == "inspect" { try output(now); return }
    let phase = record["phase"] as? String ?? ""
    if command == "observe" {
        if ["handoff-intent","handed-off"].contains(phase), let baseline = record["before"] as? Group {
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
        record["review"] = ["uuid": id, "generation": record["generation"]!, "target": target, "nonce": nonce, "current": now, "boot": try bootID(), "phase": phase, "uptime": ProcessInfo.processInfo.systemUptime]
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
        guard phase == "handed-off", incident(record) == nil, let previous = record["handoff"] as? Group, equal(previous, now),
              let expected = record["expected"] as? Group else { throw Failure("交权后配置已变") }
        guard let owner = record["listener"] as? Group, equal(try witness(record["generation"] as? String ?? ""), owner) else { throw Failure("监听者已变") }
        target = expected; intent = "test-pac"; applying = true
    } else if command != "restore" { throw Failure("未知命令") }
    else { target = [:]; intent = "restore" }
    #else
    try require(command == "restore", "未知命令")
    target = [:]; intent = "restore"
    #endif
    let authorization = record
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
    try writeAuthorized(now:now,target:target,snapshot:{
        if !applying { try checkApproval(authorization,args[1],now) }
        return try service.snapshot()
    },prepare:{
        let value = target["value"] as? NSDictionary
        try require(SCNetworkProtocolSetConfiguration(service.proto, value as CFDictionary?), "准备整组配置失败")
    },commit:{
        let success = SCPreferencesCommitChanges(service.prefs)
        record["commitAttempts"] = (record["commitAttempts"] as? Int ?? 0) + 1
        try save(record); try require(success, "commit 失败")
    },committed:{ _, confirmed in
        record["afterCommit"] = confirmed; record["phase"] = intent + "-committed"; try save(record)
        #if GUEST
        if command == "commit-only" { throw Failure("故障注入：commit 后跳过 apply") }
        #endif
        record["phase"] = intent + "-apply-intent"; try save(record)
    },apply:{
        record["applyAttempts"] = (record["applyAttempts"] as? Int ?? 0) + 1
        let success = SCPreferencesApplyChanges(service.prefs)
        try save(record); try require(success, "apply 失败")
    })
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
