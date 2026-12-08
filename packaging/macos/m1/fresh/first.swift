import Foundation
import Darwin

// Installer is the issuer. Capture the first delivery under a directory made
// by this transaction, before publishing any shared registration.
#if INSTALL_FS_TEST
let first = testRoot + "/first"
#else
let first = "/private/var/db/com.claudeguard.recovery.first"
#endif
let recordPath = first + "/record.json"
struct First: Codable {
    let version:String
    let root:FileID
    let directory:FileID
    var phase:String
    var files:[String:FileInfo]
}
func firstRecord() throws -> First {
    let fd = try checkedFD(recordPath)
    let h = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    let value = try JSONDecoder().decode(First.self,from:h.readToEnd() ?? Data())
    try need(value.version == newRelease.version && value.root == (try checkedDir(product)) &&
             value.directory == (try checkedDir(newRelease.path)),"首装目录见证不符")
    try need(Set(try FileManager.default.contentsOfDirectory(atPath:product)) == [newRelease.version],"首装根目录出现其他对象")
    return value
}
func hasFirstReceipt() throws -> Bool {
    let (rc,raw) = try runTool("/usr/sbin/pkgutil",["--volume","/","--pkgs"])
    try need(rc == 0 && !raw.isEmpty,"首装收据未知")
    guard String(decoding:raw,as:UTF8.self).split(separator:"\n").contains(Substring(pkg)) else { return false }
    let (status,data) = try runTool("/usr/sbin/pkgutil",["--volume","/","--pkg-info-plist",pkg])
    try need(status == 0,"首装收据不可读")
    try checkReceipt(data,package:pkg,version:newRelease.version,location:newRelease.path,report:{ _ in })
    let (bom,files) = try runTool("/usr/sbin/pkgutil",["--volume","/","--files",pkg])
    try need(bom == 0 && Set(String(decoding:files,as:UTF8.self).split(separator:"\n").map(String.init)) == Set(members),"首装 BOM 不符")
    return true
}
func checkDelivery(_ record:First) throws {
    let entries = Set(try FileManager.default.contentsOfDirectory(atPath:newRelease.path))
    try need(entries == Set(record.files.keys),"首装成员缺少见证")
    for (name,witness) in record.files {
        try need(members.contains(name) && witness.sha == newRelease.files[name],"首装来源不符")
        let value = try info(newRelease.path + "/" + name)
        let anchor = try info(first + "/" + name)
        try need(value.identity == witness.identity && value.sha == witness.sha &&
                 anchor.identity == witness.identity && anchor.sha == witness.sha,"首装文件与持续见证不符")
    }
}
func verifyShared(_ record:First) throws {
    let actual = try info(shared)
    guard let ref = record.files["job.plist"] else { throw Refusal("首装注册无见证") }
    try need(actual.identity == ref.identity && actual.sha == ref.sha,"首装注册换主")
}
func firstBootout() throws {
    let (rc,_) = try runTool("/bin/launchctl",["bootout","system",shared])
    try need(rc == 0,"首装登记撤回失败")
}
func retryFirst(_ record:inout First, read:() throws -> RegistrationState = registrationState,
                bootout:() throws -> Void = firstBootout) throws {
    try checkDelivery(record)
    let present = try exists(shared)
    if present { try verifyShared(record) }
    let state = try read()
    if case .running(let process) = state {
        var st = stat()
        try need(lstat(newRelease.path + "/recovery",&st) == 0 &&
            process.inode == st.st_ino && process.device == UInt64(UInt32(bitPattern:st.st_dev)),"首装进程换主")
    }
    if state != .absent {
        try need(present && record.phase == "witnessed","首装登记无来源见证")
        try verifyShared(record)
        try need(try read() == state,"首装作业换主")
        try bootout()
    }
    try need(try read() == .absent,"首装登记尚未撤回")
    if present {
        try verifyShared(record)
        try need(unlink(shared) == 0,"首装共享注册撤回失败")
        try syncDir(URL(fileURLWithPath:shared).deletingLastPathComponent().path)
    }
    // Retain the old witnesses. PackageKit can now replace only the checked delivery.
    record.phase = "delivering"
    try durable(recordPath,json(record),replace:true)
}
func firstInstall(_ command:String) throws {
    try need(geteuid() == 0,"需要管理员权限")
    _ = try checkedDir("/Library/Application Support"); _ = try checkedDir("/Library/LaunchDaemons")
    _ = try checkedDir("/private/var/db")
    let issued = try hasFirstReceipt()
    if issued { try need(try exists(recordPath),"已有收据但无首装事务见证") }
    if command == "prepare", !(try exists(first)) {
        try need(!(try exists(product)) && !(try exists(shared)) && (try registrationState()) == .absent,"首装位置或登记已被占用")
        try need(mkdir(first,0o700) == 0,"首装事务已占用")
        try syncDir("/private/var/db")
    }
    let lock = try checkedFD(first,directory:true); defer { close(lock) }
    try need(flock(lock,LOCK_EX|LOCK_NB) == 0,"首装事务进行中")
    if command == "prepare", !(try exists(recordPath)) {
        try need(!(try exists(product)) && !(try exists(shared)) && (try registrationState()) == .absent,"缺少首装创建见证")
        try need(mkdir(product,0o755) == 0 && mkdir(newRelease.path,0o755) == 0,"首装目录创建失败")
        try syncDir(product); try syncDir("/Library/Application Support")
        let record = try First(version:newRelease.version,root:checkedDir(product),directory:checkedDir(newRelease.path),phase:"delivering",files:[:])
        try durable(recordPath,json(record)); return
    }
    var record = try firstRecord()
    if command == "prepare" {
        if issued, case .running = try registrationState() { throw Refusal("已有运行中的首装收据，请使用升级入口") }
        try retryFirst(&record); return
    }
    try need(command == "activate" && record.phase == "delivering","没有待完成的首装事务")
    try need(!(try exists(shared)) && (try registrationState()) == .absent,"首装登记已占用")
    try need(Set(try FileManager.default.contentsOfDirectory(atPath:newRelease.path)) == Set(members),"首装投放不完整")
    for name in members {
        let path = newRelease.path + "/" + name
        let value = try info(path)
        try need(value.sha == newRelease.files[name],"首装投放与内建摘要不符")
        let anchor = first + "/" + name
        if try exists(anchor) {
            let prior = try info(anchor)
            try need(prior.identity == record.files[name]?.identity && prior.sha == record.files[name]?.sha,"旧首装见证换主")
            try need(renamex_np(anchor,first + "/prior-" + UUID().uuidString,UInt32(RENAME_EXCL)) == 0,"保留旧见证失败")
        }
        try need(link(path,anchor) == 0,"首装见证创建失败")
        record.files[name] = value
        try syncDir(first); try durable(recordPath,json(record),replace:true)
    }
    try checkDelivery(record)
    record.phase = "witnessed"; try durable(recordPath,json(record),replace:true)
    try need(installPin(newRelease.version,newRelease.files["verify"]!) == 0,"独立版本摘要无法发布")
    try need(try registrationState() == .absent && link(first + "/job.plist",shared) == 0,"注册已被占用")
    try syncDir("/Library/LaunchDaemons"); try verifyShared(record)
    try need(try registrationState() == .absent,"登记已被占用")
    let (rc,_) = try runTool("/bin/launchctl",["bootstrap","system",shared]); try need(rc == 0,"首装启动失败")
    for _ in 0..<100 {
        if let observed = try? registrationState(), case .running(let job) = observed {
            var st = stat()
            try verifyShared(record)
            try need(lstat(first + "/recovery",&st) == 0 && job.inode == st.st_ino && job.device == UInt64(UInt32(bitPattern:st.st_dev)),"首装启动映像不属本事务")
            return
        }
        usleep(100000)
    }
    throw Refusal("首装登记后未核回运行 PID，可从原包重试")
}
@_silgen_name("cg_install_pin") func installPin(_ version:String,_ pin:String) -> Int32
