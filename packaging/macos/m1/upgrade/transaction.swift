import Foundation
import Darwin

let ledger = active + "/journal.json"
let marker = ".claudeguard-upgrade-owner"
struct Ledger: Codable {
    var id: String
    var build: String
    var phase: String
    var root: FileID
    var oldDir: FileID
    var candidateDir: FileID?
    var candidateImageDir: FileID?
    var candidateFiles: [String:FileInfo]?
    var oldImageDir: FileID?
    var oldJob: Job
    var network: String
    var objects: [String:FileInfo]
}
func file(_ version: Release,_ name:String) -> String { version.path + "/" + name }
func validateParents() throws {
    for parent in ["/Library","/Library/Application Support","/Library/LaunchDaemons","/private","/private/var","/private/var/db",product] {
        _ = try checkedDir(parent)
    }
}
func lock<T>(create:Bool,_ work:() throws -> T) throws -> T {
    try need(geteuid() == 0,"写入需要系统管理员授权")
    try validateParents()
    if buildID.hasSuffix("-QA") || buildID.hasSuffix("-HOLD") {
        let (rc,model) = try runTool("/usr/sbin/sysctl",["-n","hw.model"])
        try need(rc == 0 && String(decoding:model,as:UTF8.self).hasPrefix("VirtualMac"),"专用注入构建仅限虚机")
    }
    if create && mkdir(storage,0o755) != 0 { try need(errno == EEXIST,"创建安装事务目录失败") }
    let fd = try checkedFD(storage,directory:true); defer { close(fd) }
    try need(flock(fd,LOCK_EX|LOCK_NB) == 0,"另一个安装或修复正在执行")
    return try work()
}
func readRecord(_ dir:String) throws -> Ledger {
    _ = try checkedDir(storage); _ = try checkedDir(dir)
    let fd = try checkedFD(dir + "/journal.json")
    let h = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    let value = try JSONDecoder().decode(Ledger.self,from:h.readToEnd() ?? Data())
    try need(UUID(uuidString:value.id)?.uuidString == value.id,"事务代次不合法")
    return value
}
func readLedger() throws -> Ledger {
    let tx = try readRecord(active)
    try need(tx.build == buildID,"请打开对应版本的独立修复工具，当前事务构建：" + tx.build)
    return tx
}
func priorDirectory() throws -> String {
    let mark = file(oldRelease,marker)
    _ = try info(mark)
    let id = try String(contentsOfFile:mark,encoding:.utf8)
    try need(UUID(uuidString:id)?.uuidString == id,"前次事务见证代次不符")
    return storage + "/closed-" + id
}
func checkPredecessor(_ directory:String) throws {
    let prior = try readRecord(directory)
    try need(prior.phase == "verified-" + oldRelease.version && prior.root == (try checkedDir(product)),"前次升级尚未核回或目录已换主")
    for name in members {
        let w = try recorded(prior,"deployed-" + name)
        try checkAnchor(directory + "/deployed-" + name,w)
        try checkAnchor(file(oldRelease,name),w)
    }
    try checkAnchor(shared,recorded(prior,"new-registration"))
    try checkAnchor(file(oldRelease,marker),recorded(prior,"new-marker"))
}
func phase(_ tx:inout Ledger,_ next:String) throws {
    tx.phase = next; try durable(ledger,json(tx),replace:true)
    log("txn=\(tx.id) phase=\(next)")
}
func checkAnchor(_ path:String,_ witness:FileInfo) throws {
    let seen = try info(path)
    try need(seen.identity == witness.identity && seen.sha == witness.sha,"对象与受保护见证不符 \(path)")
}
func recorded(_ tx:Ledger,_ name:String) throws -> FileInfo {
    guard let w = tx.objects[name] else { throw Refusal("创建见证缺失：" + name) }
    return w
}
func verifyAnchors(_ tx:Ledger) throws {
    try need(try checkedDir(product) == tx.root,"产品私有目录已换主")
    for (name,value) in tx.objects { try checkAnchor(active + "/" + name,value) }
    for name in members {
        try need(try recorded(tx,"old-" + name).sha == oldRelease.files[name],"旧载荷来源不符 " + name)
    }
    for name in members { try need(try recorded(tx,"deployed-" + name).sha == newRelease.files[name],"新运行对象创建来源不符") }
    try need(try recorded(tx,"new-registration").identity == recorded(tx,"deployed-job.plist").identity,"新注册源不符")
}
func makeLink(_ from:String,_ to:String) throws {
    try need(link(from,to) == 0,"独占创建硬链接失败 \(to) errno=\(errno)")
    try syncDir(URL(fileURLWithPath:to).deletingLastPathComponent().path)
    try need(try info(from).identity == info(to).identity,"硬链接读回失败")
}
func newDirectory(_ tx:Ledger) throws {
    let dest = newRelease.path
    let w = try recorded(tx,"new-marker")
    if try exists(dest) { _ = try checkedDir(dest); try checkAnchor(dest + "/" + marker,w); return }
    // Build the directory entirely inside the transaction, then publish it once.
    let staging = active + "/new-directory"
    if !(try exists(staging)) { try need(mkdir(staging,0o755) == 0,"创建暂存目录失败") }
    _ = try checkedDir(staging)
    if !(try exists(staging + "/" + marker)) { try makeLink(active + "/new-marker",staging + "/" + marker) }
    try checkAnchor(staging + "/" + marker,w)
    for name in members {
        let destination = staging + "/" + name
        if !(try exists(destination)) { try makeLink(active + "/deployed-" + name,destination) }
        try checkAnchor(destination,recorded(tx,"deployed-" + name))
    }
    try need(renamex_np(staging,dest,UInt32(RENAME_EXCL)) == 0,"新版本目录已有占用")
    try syncDir(product)
}
func initialSource() throws {
    try validateParents()
    try need(try receipt() == oldRelease.version,"旧收据/BOM 不符")
    guard let running = try job(), running.version == oldRelease.version else { throw Refusal("旧作业身份未知") }
    _ = try checkedDir(oldRelease.path)
    try need(!(try exists(newRelease.path)),"候选目录已存在，疑似半升级，禁止覆盖")
    let expected = Set(members + (oldUsesImage ? ["image",marker] : []))
    try need(Set(try FileManager.default.contentsOfDirectory(atPath:oldRelease.path)) == expected,"旧载荷成员异常")
    if oldUsesImage {
        let store = oldRelease.path + "/image"
        _ = try checkedDir(store)
        try need(Set(try FileManager.default.contentsOfDirectory(atPath:store)) == Set(members),"旧 BOM 目录异常")
        for name in members { try need(try info(store + "/" + name).sha == oldRelease.files[name],"旧 BOM 实读不符") }
    }
    for name in members {
        try need(try info(file(oldRelease,name)).sha == oldRelease.files[name],"旧载荷身份不符 " + name)
    }
    let priorRegistration = try info(file(oldRelease,"job.plist"))
    try checkAnchor(shared,priorRegistration)
    var st = stat()
    try need(lstat(file(oldRelease,"recovery"),&st) == 0 && running.inode == st.st_ino && running.device == UInt64(UInt32(bitPattern:st.st_dev)),"旧运行 vnode 或卷不匹配")
    _ = try network()
}
// Re-enterable retirement preserves the failed candidate under its own ledger.
func retireRollback(_ tx:inout Ledger) throws {
    try need(try matches(tx,oldRelease) && ownedJob(tx,read:registrationState).version == oldRelease.version,"回退后旧运行或收据未核回")
    try need(try checkedDir(product) == tx.root && checkedDir(oldRelease.path) == tx.oldDir,"旧目录换主")
    for name in members { try need(try recorded(tx,"old-" + name).sha == oldRelease.files[name],"旧载荷签发来源不符") }
    try archiveRollback(&tx)
}
func archiveRollback(_ tx:inout Ledger) throws {
    guard let candidate = tx.candidateDir, let imageID = tx.candidateImageDir,
          let issued = tx.candidateFiles else { throw Refusal("缺少候选目录创建期见证") }
    let archived = active + "/retired-candidate"
    let at = try exists(archived) ? archived : newRelease.path
    try need(try checkedDir(at) == candidate,"候选目录换主")
    try checkAnchor(at + "/" + marker,recorded(tx,"new-marker"))
    let names = Set(try FileManager.default.contentsOfDirectory(atPath:at))
    try need(names == Set(members + [marker]) || names == Set(members + [marker,"image"]),"候选目录有未知成员")
    for name in members { try checkAnchor(at + "/" + name,recorded(tx,"deployed-" + name)) }
    if names.contains("image") {
        let image = at + "/image"
        try need(try checkedDir(image) == imageID,"候选 BOM 目录换主")
        for name in try FileManager.default.contentsOfDirectory(atPath:image) {
            guard let w = issued[name] else { throw Refusal("候选 BOM 有未知成员") }
            try checkAnchor(image + "/" + name,w)
        }
    }
    let marks = oldUsesImage ? [(oldRelease.path + "/image/" + marker,"image-marker")] : [(file(oldRelease,marker),"old-marker")]
    for (path,name) in marks where try exists(path) { try checkAnchor(path,recorded(tx,name)) }
    if tx.phase != "retiring-rollback" { try phase(&tx,"retiring-rollback") }
    if at != archived {
        try need(renamex_np(at,archived,UInt32(RENAME_EXCL)) == 0,"候选归档失败")
        try syncDir(product); try syncDir(active)
    }
    for (path,name) in marks where try exists(path) {
        try checkAnchor(path,recorded(tx,name))
        try need(unlink(path) == 0,"撤回旧目录标记失败"); try syncDir(URL(fileURLWithPath:path).deletingLastPathComponent().path)
    }
    try need(renamex_np(active,storage + "/rolled-back-" + tx.id,UInt32(RENAME_EXCL)) == 0,"回退事务归档失败")
    try syncDir(storage)
}
func prepare() throws {
    if !(try exists(active)) { try initialSource() }
    try lock(create:true) {
        if try exists(active) {
            var previous = try readRecord(active)
            if previous.phase == "verified-" + oldRelease.version || previous.phase == "retiring-rollback",
               previous.candidateDir != nil, previous.oldJob.version == oldRelease.version {
                try retireRollback(&previous)
            }
        }
        if oldUsesImage, try exists(active), try readRecord(active).build != buildID {
            try initialSource()
            try checkPredecessor(active)
            let archive = try priorDirectory()
            try need(renamex_np(active,archive,UInt32(RENAME_EXCL)) == 0,"不能归档已核的前代事务")
            try syncDir(storage)
        }
        if try exists(active) {
            let tx = try readLedger()
            try need(tx.phase == "prepared","已有事务，请先打开独立修复工具")
            try verifyAnchors(tx)
            try preserveOldDirectory(tx)
            try need(try job() == tx.oldJob && receipt() == oldRelease.version,"旧作业或收据已变")
            try newDirectory(tx)
            try need(Set(try FileManager.default.contentsOfDirectory(atPath:newRelease.path)) == Set(members + [marker]),"已投放载荷，请走独立修复")
            return
        }
        try need(try receipt() == oldRelease.version,"本包仅接受指定旧版本")
        guard let original = try job(), original.version == oldRelease.version else { throw Refusal("旧作业身份缺失") }
        let oldDir = try checkedDir(oldRelease.path)
        try need(!(try exists(newRelease.path)),"候选目录已占用，疑似半升级：请运行独立诊断")
        if oldUsesImage { try checkPredecessor(priorDirectory()) }
        try initialSource()
        let uuid = UUID().uuidString
        let stage = storage + "/prepare-" + uuid
        try need(mkdir(stage,0o755) == 0,"创建事务代次失败")
        var tx = try Ledger(id:uuid,build:buildID,phase:"prepared",root:checkedDir(product),oldDir:oldDir,oldJob:original,network:network(),objects:[:])
        for name in members {
            let src = file(oldRelease,name), dest = stage + "/old-" + name
            let prior = try info(src)
            try need(prior.sha == oldRelease.files[name],"旧文件摘要不匹配 " + name)
            try makeLink(src,dest); try checkAnchor(dest,prior)
            tx.objects["old-" + name] = prior
        }
        try checkAnchor(shared,recorded(tx,"old-job.plist"))
        try need(original.inode == recorded(tx,"old-recovery").identity.inode,"原进程实际映像不属于旧载荷")
        try durable(stage + "/new-marker",Data(uuid.utf8))
        if oldUsesImage {
            try makeLink(file(oldRelease,marker),stage + "/old-marker")
            let image = oldRelease.path + "/image"
            tx.oldImageDir = try checkedDir(image)
            for name in members {
                let path = stage + "/old-image-" + name
                try makeLink(image + "/" + name,path)
                tx.objects["old-image-" + name] = try info(path)
            }
            try durable(stage + "/image-marker",Data((uuid + "-image").utf8))
            tx.objects["image-marker"] = try info(stage + "/image-marker")
        } else { try durable(stage + "/old-marker",Data((uuid + "-old").utf8)) }
        for name in members {
            guard let bytes = embeddedNewFiles[name], digest(bytes) == newRelease.files[name] else { throw Refusal("构建内新载荷 pin 不符") }
            let created = stage + "/deployed-" + name
            try durable(created,bytes,mode:name == "job.plist" ? 0o644 : 0o755)
            tx.objects["deployed-" + name] = try info(created)
        }
        try makeLink(stage + "/deployed-job.plist",stage + "/new-registration")
        for name in ["new-marker","old-marker","new-registration"] { tx.objects[name] = try info(stage + "/" + name) }
        try need(try job() == original && network() == tx.network && receipt() == oldRelease.version,"预检过程中现场变化")
        try durable(stage + "/journal.json",json(tx))
        try need(renamex_np(stage,active,UInt32(RENAME_EXCL)) == 0,"安装事务已占用")
        try syncDir(storage)
        let published = try readLedger(); try verifyAnchors(published); try preserveOldDirectory(published); try newDirectory(published)
        log("txn=\(uuid) phase=prepared old-and-new-anchors-durable")
    }
}
func preserveOldDirectory(_ tx:Ledger) throws {
    try need(try checkedDir(oldRelease.path) == tx.oldDir,"旧目录身份变化")
    let mark = oldRelease.path + "/" + marker
    if !(try exists(mark)) { try makeLink(active + "/old-marker",mark) }
    try checkAnchor(mark,recorded(tx,"old-marker"))
    if oldUsesImage {
        let image = oldRelease.path + "/image"
        try need(try checkedDir(image) == tx.oldImageDir,"旧 BOM 目录换主")
        let at = image + "/" + marker
        if !(try exists(at)) { try makeLink(active + "/image-marker",at) }
        try checkAnchor(at,recorded(tx,"image-marker"))
    }
}
func restoreOldFiles(_ tx:Ledger) throws {
    try need(try checkedDir(oldRelease.path) == tx.oldDir,"旧版本目录缺失或身份变化，请使用冷备份")
    for name in members {
        let path = file(oldRelease,name)
        if try exists(path) { try checkAnchor(path,recorded(tx,"old-" + name)) }
    }
    if oldUsesImage {
        for name in members {
            let dest = oldRelease.path + "/image/" + name
            if try exists(dest) { try checkAnchor(dest,recorded(tx,"old-image-" + name)) }
            else { try makeLink(active + "/old-image-" + name,dest) }
        }
    }
    for name in members where !(try exists(file(oldRelease,name))) {
        try makeLink(active + "/old-" + name,file(oldRelease,name))
        #if QA_REPAIR_CUT
        if name == "job.plist" { log("QA-only repair interrupt after first restored link"); exit(86) }
        #endif
    }
}
func captureNew(_ tx:inout Ledger) throws {
    tx.candidateDir = try checkedDir(newRelease.path)
    try checkAnchor(newRelease.path + "/" + marker,recorded(tx,"new-marker"))
    try need(Set(try FileManager.default.contentsOfDirectory(atPath:newRelease.path)) == Set(members + [marker,"image"]),"新版本目录成员异常")
    let image = newRelease.path + "/image"
    tx.candidateImageDir = try checkedDir(image)
    tx.candidateFiles = [:]
    try need(Set(try FileManager.default.contentsOfDirectory(atPath:image)) == Set(members),"PackageKit 私有载荷成员不完整")
    for name in members {
        try checkAnchor(file(newRelease,name),recorded(tx,"deployed-" + name))
        let value = try info(image + "/" + name)
        tx.candidateFiles?[name] = value
        try need(value.sha == newRelease.files[name],"PackageKit 载荷与签发副本不匹配 " + name)
    }
}
func registration(_ tx:Ledger) throws -> String? {
    if !(try exists(shared)) { return nil }
    let observed = try info(shared)
    for name in ["old-job.plist","new-registration"] {
        let w = try recorded(tx,name)
        if observed.identity == w.identity && observed.sha == w.sha { return name }
    }
    throw Refusal("共享注册对象没有本事务的持续见证，禁止停止作业或撤回文件")
}
func changeJob(_ command:String,_ args:[String],_ phase:String) throws {
    log("phase=\(phase) begin /bin/launchctl \(command) \(args.joined(separator:" "))")
    let (rc,_) = try runTool("/bin/launchctl",[command] + args)
    log("phase=\(phase) actual_launchctl_rc=\(rc)")
    try need(rc == 0,"\(phase) 真实 launchctl 返回 \(rc)")
}
func ownedJob(_ tx:Ledger, read:() throws -> RegistrationState) throws -> RegistrationState {
    let observed = try read()
    let registered = try registration(tx)
    guard let version = observed.version else { return observed }
    let old = version == oldRelease.version
    try need(registered == (old ? "old-job.plist" : "new-registration"),"登记来源与事务见证不符")
    if case .running(let running) = observed {
        let name = old ? "old-recovery" : "deployed-recovery"
        let witness = try recorded(tx,name)
        var st = stat()
        try need(lstat(active + "/" + name,&st) == 0 && running.inode == witness.identity.inode && running.device == UInt64(UInt32(bitPattern:st.st_dev)),"运行映像 vnode 与事务见证不符")
    }
    return observed
}
func switchJob(_ tx:inout Ledger,to target:Release,
               read:() throws -> RegistrationState = registrationState,
               change:(String,[String],String) throws -> Void = changeJob, polls:Int = 100) throws {
    let next = target.version == newRelease.version ? "new-registration" : "old-job.plist"
    let registered = try registration(tx)
    let state = try ownedJob(tx,read:read)
    func waitFor(_ version:String?, _ tx:Ledger) throws {
        for _ in 0..<polls {
            if let result = try? ownedJob(tx,read:read) {
                if version == nil && result == .absent { return }
                if case .running(let item) = result, item.version == version { return }
            }
            usleep(100000)
        }
        throw Refusal("作业转换后未核回")
    }
    if let version = state.version {
        if case .running = state, version == target.version { return }
        try phase(&tx,"bootout-" + version + "-intent")
        try need(try ownedJob(tx,read:read) == state,"停止前登记已变")
        try change("bootout",["system",shared],"bootout-" + version)
        try waitFor(nil,tx)
    }
    if registered != next {
        if let old = registered {
            try phase(&tx,"unlink-" + old + "-intent")
            try need(try ownedJob(tx,read:read) == .absent && registration(tx) == old,"撤回前登记已变")
            try need(unlink(shared) == 0,"撤回本事务的注册失败")
            try syncDir(URL(fileURLWithPath:shared).deletingLastPathComponent().path)
        }
        try phase(&tx,"link-" + next + "-intent")
        try need(try read() == .absent,"登记已占用")
        try makeLink(active + "/" + next,shared)
    }
    try phase(&tx,"bootstrap-" + target.version + "-intent")
    try need(try ownedJob(tx,read:read) == .absent && registration(tx) == next,"启动前登记不符")
    try change("bootstrap",["system",shared],"bootstrap-" + target.version)
    try waitFor(target.version,tx)
}
func currentOwnership(_ tx:Ledger) throws {
    try verifyAnchors(tx)
    _ = try ownedJob(tx,read:registrationState)
    try need(try checkedDir(oldRelease.path) == tx.oldDir,"旧目录归属无法证明")
    try checkAnchor(oldRelease.path + "/" + marker,recorded(tx,"old-marker"))
    try need(Set(try FileManager.default.contentsOfDirectory(atPath:oldRelease.path)).isSubset(of:Set(members + [marker] + (oldUsesImage ? ["image"] : []))),"旧私有目录有未知成员")
    if oldUsesImage {
        let image = oldRelease.path + "/image"
        try need(try checkedDir(image) == tx.oldImageDir,"旧 BOM 目录归属缺失")
        try checkAnchor(image + "/" + marker,recorded(tx,"image-marker"))
        try need(Set(try FileManager.default.contentsOfDirectory(atPath:image)).isSubset(of:Set(members + [marker])),"旧 BOM 目录含未知对象")
        for name in members where try exists(image + "/" + name) {
            try checkAnchor(image + "/" + name,recorded(tx,"old-image-" + name))
        }
    }
    for name in members where try exists(file(oldRelease,name)) {
        try checkAnchor(file(oldRelease,name),recorded(tx,"old-" + name))
    }
    if try exists(newRelease.path) {
        _ = try checkedDir(newRelease.path)
        try checkAnchor(newRelease.path + "/" + marker,recorded(tx,"new-marker"))
        let found = Set(try FileManager.default.contentsOfDirectory(atPath:newRelease.path))
        try need(found.isSubset(of:Set(members + [marker,"image"])),"新私有目录有未知成员")
        for name in members where found.contains(name) {
            try checkAnchor(file(newRelease,name),recorded(tx,"deployed-" + name))
        }
    }
}
func recover(_ tx:inout Ledger,to target:Release) throws {
    try currentOwnership(tx)
    try need(try network() == tx.network,"事务以来网络设置已变；保全现场，先核最新网络与恢复目标")
    if target.version == oldRelease.version {
        try restoreOldFiles(tx)
    }
    else {
        for name in members { try checkAnchor(file(newRelease,name),recorded(tx,"deployed-" + name)) }
    }
    try switchJob(&tx,to:target)
    for name in members { try need(try info(file(target,name)).sha == target.files[name],"恢复后磁盘不符 " + name) }
    try need(try job()?.version == target.version && network() == tx.network,"恢复后运行或网络状态未核回")
}
@_silgen_name("cg_install_pin") func installPin(_ version:String,_ pin:String) -> Int32
func activate() throws {
    try lock(create:false) {
        var tx = try readLedger()
        try verifyAnchors(tx)
        try need(try receipt() == oldRelease.version,"PackageKit 投放后原收据不匹配")
        try currentOwnership(tx)
        try captureNew(&tx)
        try need(installPin(newRelease.version,newRelease.files["verify"]!) == 0,"独立版本摘要无法发布")
        try phase(&tx,"new-payload-witnessed")
        do {
            try recover(&tx,to:newRelease)
            try phase(&tx,"await-new-receipt")
        } catch {
            log("forward_error=\(error)；检查回退前置条件")
            #if QA_HOLD
            try phase(&tx,"qa-hold-before-rollback")
            log("QA-only / preserve half-upgrade for separate repair")
            exit(86)
            #else
            try recover(&tx,to:oldRelease)
            try phase(&tx,"rolled-back-await-verification")
            throw Refusal("升级失败，已核旧运行与磁盘，需独立核收据、网络与实际请求：\(error)")
            #endif
        }
    }
}
