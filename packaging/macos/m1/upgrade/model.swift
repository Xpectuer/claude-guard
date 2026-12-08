import Foundation
import CryptoKit
import Darwin
import SystemConfiguration

@_silgen_name("cg_vol") private func volumeID(_ fd: Int32, _ value: UnsafeMutablePointer<CChar>) -> Int32
@_silgen_name("cg_acl") private func trustedACL(_ fd: Int32) -> Int32
@_silgen_name("cg_proc") func processIdentity(_ pid: Int32, _ hash: UnsafeMutablePointer<UInt8>, _ start: UnsafeMutablePointer<UInt64>) -> Int32
struct Refusal: Error, CustomStringConvertible { var description: String; init(_ reason: String) { description = reason } }
func need(_ ok: Bool, _ reason: String) throws { if !ok { throw Refusal(reason) } }
func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format:"%02x",$0) }.joined() }
func digest(_ data: Data) -> String { hex(SHA256.hash(data:data)) }
func json<T: Encodable>(_ object: T) throws -> Data {
    let writer = JSONEncoder(); writer.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
    return try writer.encode(object)
}
func log(_ message: String) { fputs("M1_INSTALL \(message)\n",stderr) }
#if INSTALL_FS_TEST
let testRoot = CommandLine.arguments[1]
let product = testRoot + "/product"
let shared = testRoot + "/registered"
let storage = testRoot + "/state"
let trustedOwner = geteuid()
#else
let product = "/Library/Application Support/ClaudeGuardRecovery"
let shared = "/Library/LaunchDaemons/com.claudeguard.recovery.plist"
let storage = "/private/var/db/com.claudeguard.recovery.install"
let trustedOwner: uid_t = 0
#endif
let domain = "system/com.claudeguard.recovery"
let active = storage + "/active"
let members = ["job.plist","recovery","verify"]
let pkg = "com.claudeguard.pkg.recovery"
struct Release: Codable {
    let version: String
    let files: [String:String]
    let cdhash: String
    var path: String { product + "/" + version }
}
struct FileID: Codable, Equatable {
    var volume: String
    var inode: UInt64
}
struct FileInfo: Codable {
    var identity: FileID
    var sha: String
    var links: UInt16
}
func exists(_ path: String) throws -> Bool {
    var st = stat()
    if lstat(path,&st) == 0 { return true }
    try need(errno == ENOENT, "lstat 失败 \(path) errno=\(errno)"); return false
}
func fdID(_ fd: Int32) throws -> FileID {
    var st = stat(), vol = [CChar](repeating:0,count:37)
    try need(fstat(fd,&st) == 0 && volumeID(fd,&vol) == 0, "卷或 inode 无法读取")
    return FileID(volume:String(cString:vol),inode:st.st_ino)
}
@_silgen_name("cg_open_protected") private func protectedOpen(_ path:String,_ directory:Int32) -> Int32
func checkedFD(_ path: String, directory: Bool = false) throws -> Int32 {
    #if INSTALL_FS_TEST
    let fd = open(path,O_RDONLY | O_NOFOLLOW | O_NONBLOCK | (directory ? O_DIRECTORY : 0))
    #else
    let fd = protectedOpen(path,directory ? 1 : 0)
    #endif
    guard fd >= 0 else { throw Refusal("打开失败 \(path) errno=\(errno)") }
    var st = stat()
    guard fstat(fd,&st) == 0, st.st_uid == trustedOwner, st.st_mode & 0o022 == 0, trustedACL(fd) == 1,
          st.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG) else {
        close(fd); throw Refusal("权限、类型或 ACL 不可信 \(path)")
    }
    return fd
}
func checkedDir(_ path: String) throws -> FileID {
    let fd = try checkedFD(path,directory:true); defer { close(fd) }
    return try fdID(fd)
}
func info(_ path: String) throws -> FileInfo {
    let fd = try checkedFD(path)
    let file = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    var st = stat()
    try need(fstat(fd,&st) == 0 && st.st_size <= 16*1024*1024,"文件过大或无法读取 \(path)")
    return try FileInfo(identity:fdID(fd),sha:digest(file.readToEnd() ?? Data()),links:st.st_nlink)
}
func syncDir(_ path: String) throws {
    let fd = try checkedFD(path,directory:true); defer { close(fd) }
    try need(fsync(fd) == 0,"目录刷盘失败 \(path)")
}
func durable(_ path: String, _ data: Data, mode: mode_t = 0o644, replace: Bool = false) throws {
    let dir = URL(fileURLWithPath:path).deletingLastPathComponent().path
    let temp = dir + "/.write-" + UUID().uuidString
    let fd = open(temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,mode)
    try need(fd >= 0, "创建暂存文件失败")
    let h = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    defer { unlink(temp) }
    try h.write(contentsOf:data)
    try need(fchmod(fd,mode) == 0 && fcntl(fd,F_FULLFSYNC) == 0, "文件刷盘失败")
    let rc = replace ? rename(temp,path) : renamex_np(temp,path,UInt32(RENAME_EXCL))
    try need(rc == 0,"发布文件失败 \(path) errno=\(errno)")
    try syncDir(dir)
    try need(try Data(contentsOf:URL(fileURLWithPath:path)) == data,"文件读回失败 \(path)")
}
func runTool(_ path: String,_ args:[String]) throws -> (Int32,Data) {
    let p = Process(), pipe = Pipe()
    p.executableURL = URL(fileURLWithPath:path); p.arguments = args
    p.environment = ["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"]
    p.standardOutput = pipe; p.standardError = pipe; try p.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit(); return (p.terminationStatus,data)
}
struct Job: Codable, Equatable {
    let version: String
    let pid: Int32
    let start: UInt64
    let cdhash: String
    let inode: UInt64
    let device: UInt64
}
enum RegistrationState: Equatable {
    case absent
    case idle(String)
    case running(Job)

    var version: String? {
        switch self {
        case .absent: return nil
        case .idle(let version): return version
        case .running(let job): return job.version
        }
    }
}

// A thrown refusal is the fourth state: no mutation is authorized.
func parseJob(_ code: Int32, _ data: Data, inspect: (Release, Int32) throws -> Job) throws -> RegistrationState {
    let lines = String(decoding:data,as:UTF8.self).components(separatedBy:"\n")
    if code == 113 && lines.contains("Could not find service \"com.claudeguard.recovery\" in domain for system") { return .absent }
    try need(code == 0 && lines.first == domain + " = {","登记查询无法判定")
    func fields(_ key: String) -> [String] {
        let prefix = "\t" + key + " = "
        return lines.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) }
    }
    guard fields("path") == [shared], let release = [oldRelease,newRelease].first(where: {
        fields("program") == [$0.path + "/recovery"]
    }) else { throw Refusal("登记来源或程序未经确认") }
    let pids = fields("pid"), states = fields("state")
    if pids.isEmpty && [["waiting"],["spawn scheduled"],["not running"],["exited"]].contains(states) {
        return .idle(release.version)
    }
    guard states == ["running"], pids.count == 1, let pid = Int32(pids[0]), pid > 1 else { throw Refusal("登记状态或 PID 无法确认") }
    return try .running(inspect(release,pid))
}
func registrationState() throws -> RegistrationState {
    let (code,data) = try runTool("/bin/launchctl",["print",domain])
    return try parseJob(code,data,inspect:runningJob)
}
func job() throws -> Job? {
    if case .running(let process) = try registrationState() { return process }
    return nil
}
func runningJob(_ release:Release, _ pid:Int32) throws -> Job {
    var hash = [UInt8](repeating:0,count:20), stamp:UInt64 = 0
    try need(processIdentity(pid,&hash,&stamp) == 0 && hex(hash) == release.cdhash,"作业 UID/PPID、启动戳或内核映像未确认 pid=\(pid)")
    let (txtCode,txt) = try runTool("/usr/sbin/lsof",["-nP","-a","-p",String(pid),"-d","txt","-FfDin"])
    var inode:UInt64?, device:UInt64?, candidates = [(UInt64,UInt64)]()
    let anchor = active + (release.version == oldRelease.version ? "/old-recovery" : "/deployed-recovery")
    var witness = stat()
    let hasAnchor = lstat(anchor,&witness) == 0
    var disk = stat()
    let hasDisk = lstat(release.path + "/recovery",&disk) == 0
    for line in String(decoding:txt,as:UTF8.self).split(separator:"\n") {
        if line.hasPrefix("f") { inode = nil; device = nil }
        if line.hasPrefix("D0x") { device = UInt64(line.dropFirst(3),radix:16) }
        if line.hasPrefix("i") { inode = UInt64(line.dropFirst()) }
        if line.hasPrefix("n"), let ino = inode, let dev = device,
           line == "n" + release.path + "/recovery" || (hasAnchor && ino == witness.st_ino && dev == UInt64(UInt32(bitPattern:witness.st_dev))) || (hasDisk && ino == disk.st_ino && dev == UInt64(UInt32(bitPattern:disk.st_dev))) {
            candidates.append((ino,dev))
        }
    }
    var recheckHash = [UInt8](repeating:0,count:20), recheckStamp:UInt64 = 0
    try need(txtCode == 0 && candidates.count == 1 && processIdentity(pid,&recheckHash,&recheckStamp) == 0 && recheckStamp == stamp && hash == recheckHash,"运行映像 vnode 或 PID 连续性无法核实")
    return Job(version:release.version,pid:pid,start:stamp,cdhash:hex(hash),inode:candidates[0].0,device:candidates[0].1)
}
func receipt() throws -> String {
    let (code,raw) = try runTool("/usr/sbin/pkgutil",["--volume","/","--pkg-info-plist",pkg])
    guard code == 0, let dict = try PropertyListSerialization.propertyList(from:raw,format:nil) as? [String:Any],
          let release = [oldRelease,newRelease].first(where:{ $0.version == dict["pkg-version"] as? String }) else { throw Refusal("收据缺席或并非两个已知版本") }
    try checkReceipt(raw,package:pkg,version:release.version,location:release.path,report:{_ in })
    let (bomCode,entries) = try runTool("/usr/sbin/pkgutil",["--volume","/","--files",pkg])
    try need(bomCode == 0 && Set(String(decoding:entries,as:UTF8.self).split(separator:"\n").map(String.init)) == ((release.version == newRelease.version || oldUsesImage) ? Set(["image"] + members.map { "image/" + $0 }) : Set(members)),"BOM 不符合预期")
    return release.version
}
func network() throws -> String {
    guard let preferences = SCPreferencesCreate(nil,"M1 install health" as CFString,nil),
          let services = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService],
          let store = SCDynamicStoreCreate(nil,"M1 install health" as CFString,nil,nil),
          let dynamic = SCDynamicStoreCopyMultiple(store,["State:/Network/Global/Proxies"] as CFArray,
                 ["State:/Network/Service/[^/]+/Proxies"] as CFArray) as? [String:Any] else { throw Refusal("网络设置无法读取") }
    var groups = [String:Any]()
    for service in services {
        guard let id = SCNetworkServiceGetServiceID(service) as String? else { throw Refusal("服务 UUID 缺失") }
        if let proto = SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeProxies) {
            groups[id] = ["enabled":SCNetworkProtocolGetEnabled(proto),"configuration":SCNetworkProtocolGetConfiguration(proto) as Any? ?? NSNull()]
        } else { groups[id] = NSNull() }
    }
    return try digest(JSONSerialization.data(withJSONObject:["persistent":groups,"effective":dynamic],options:[.sortedKeys]))
}
