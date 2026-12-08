import Foundation
import Darwin
func test() throws {
    for dir in [product,storage,active,oldRelease.path] { try need(mkdir(dir,0o755) == 0,dir) }
    var tx = try Ledger(id:UUID().uuidString,build:buildID,phase:"prepared",root:checkedDir(product),oldDir:checkedDir(oldRelease.path),oldJob:Job(version:"1",pid:1,start:1,cdhash:"old",inode:1,device:1),network:"baseline",objects:[:])
    for name in members {
        try durable(file(oldRelease,name),oldData[name]!)
        try makeLink(file(oldRelease,name),active + "/old-" + name)
        tx.objects["old-" + name] = try info(active + "/old-" + name)
        try durable(active + "/deployed-" + name,embeddedNewFiles[name]!)
        tx.objects["deployed-" + name] = try info(active + "/deployed-" + name)
    }
    for name in ["old-marker","new-marker"] {
        try durable(active + "/" + name,Data(name.utf8))
        tx.objects[name] = try info(active + "/" + name)
    }
    try makeLink(active + "/deployed-job.plist",active + "/new-registration")
    tx.objects["new-registration"] = try info(active + "/new-registration")
    try makeLink(file(oldRelease,"job.plist"),shared)
    try preserveOldDirectory(tx); try newDirectory(tx); try newDirectory(tx)
    try verifyAnchors(tx); try phase(&tx,"prepared")
    for name in members { try need(unlink(file(oldRelease,name)) == 0,"simulate BOM removal") }
    try need(try registration(tx) == "old-job.plist","old registration must survive")
    try makeLink(active + "/old-job.plist",file(oldRelease,"job.plist"))
    try restoreOldFiles(tx); try restoreOldFiles(tx)
    for name in members { try checkAnchor(file(oldRelease,name),recorded(tx,"old-" + name)) }
    func output(_ source:String, _ status:String, _ r:Release, pid:String = "") -> Data {
        Data((domain + " = {\n\tpath = " + source + "\n\tprogram = " + r.path + "/recovery\n\tstate = " + status + "\n" + pid + "}\n").utf8)
    }
    let absent = Data("Bad request.\nCould not find service \"com.claudeguard.recovery\" in domain for system\n".utf8)
    var rc:Int32 = 0, raw = output(shared,"spawn scheduled",oldRelease)
    var st = stat()
    try need(lstat(active + "/old-recovery",&st) == 0,"见证缺失")
    let live = Job(version:"1",pid:42,start:1,cdhash:"old",inode:st.st_ino,device:UInt64(UInt32(bitPattern:st.st_dev)))
    func read() throws -> RegistrationState { try parseJob(rc,raw) { _,_ in live } }
    var calls = [String]()
    func change(_ command:String, _ args:[String], _ phase:String) throws {
        try need(args == ["system",shared],"必须按来源路径操作")
        calls.append(command)
        if command == "bootout" { rc = 113; raw = absent }
        else { rc = 0; raw = output(shared,"running",oldRelease,pid:"\tpid = 42\n") }
    }
    // Forward bootstrap returns successfully, but launchd never supplies a PID.
    rc = 113; raw = absent
    var forwardCalls = [String]()
    do {
        try switchJob(&tx,to:newRelease,read:read,change:{ cmd,args,_ in
            try need(args == ["system",shared] && cmd == "bootstrap","不应停止未登记的作业")
            forwardCalls.append(cmd)
            rc = 0; raw = output(shared,"spawn scheduled",newRelease)
        },polls:1)
        throw NSError(domain:"idle accepted as healthy",code:1)
    } catch is Refusal {}
    try need(forwardCalls == ["bootstrap"] && (try read()) == .idle("2"),"成功登记后的无 PID 状态未保留")
    let initialJournal = try info(ledger)
    raw = output(testRoot + "/foreign.plist","spawn scheduled",newRelease)
    do { try switchJob(&tx,to:oldRelease,read:read,change:change); throw NSError(domain:"foreign source accepted",code:1) } catch is Refusal {}
    try checkAnchor(ledger,initialJournal); try checkAnchor(shared,recorded(tx,"new-registration"))
    try need(calls.isEmpty,"外来登记被修改")
    print("foreign: 同 label/program，来源 foreign.plist；拒绝，调用 0，日志与共享 inode/SHA 未变")
    raw = output(shared,"spawn scheduled",newRelease)
    try switchJob(&tx,to:oldRelease,read:read,change:change)
    try need(calls == ["bootout","bootstrap"] && (try read()) == .running(live),"无 PID 重入失败")
    try checkAnchor(shared,recorded(tx,"old-job.plist"))
    print("idle: bootstrap rc=0 后无 PID，来源 shared，新注册硬链接匹配；bootout/bootstrap 各 1，读回旧作业")
    try phase(&tx,"prepared")
    try need(unlink(shared) == 0,"replace registration"); try durable(shared,oldData["job.plist"]!)
    let foreign = try info(shared)
    do { _ = try registration(tx); throw NSError(domain:"unexpected ownership",code:1) } catch is Refusal {}
    try checkAnchor(shared,foreign)
    try need(try readLedger().phase == "prepared","foreign replacement modified journal")
    // Re-arm the same upgrade after an independently verified rollback.
    try need(unlink(shared) == 0,"remove fixture"); try makeLink(active + "/old-job.plist",shared)
    let image = newRelease.path + "/image"
    try need(mkdir(image,0o755) == 0,"create BOM")
    for name in members { try durable(image + "/" + name,embeddedNewFiles[name]!) }
    try captureNew(&tx); try phase(&tx,"verified-1")
    try archiveRollback(&tx)
    try need(!(try exists(active)) && !(try exists(newRelease.path)) && !(try exists(file(oldRelease,marker))),"再升级路径未释放")
    try checkAnchor(shared,recorded(tx,"old-job.plist"))
    print("回退归档：旧共享注册保留，候选及记录移入独立归档，新事务路径已释放")
    print("文件系统实测通过：独立硬链接、整批发布、旧 BOM 名字消失、恢复中断重入及同字节换主拒绝")
}
do { try test() } catch { fputs("\(error)\n",stderr); exit(1) }
