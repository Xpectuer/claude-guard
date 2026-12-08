import Foundation
import Darwin

func show(_ action:() throws -> String) -> String {
    do { return try action() } catch { return "未知 / " + String(describing:error) }
}
func describeFile(_ path:String) -> String {
    show {
        guard try exists(path) else { return "缺席" }
        let value = try info(path)
        return "SHA256=\(value.sha) 卷=\(value.identity.volume) inode=\(value.identity.inode) nlink=\(value.links)"
    }
}
func facts() -> [String:String] {
    var facts = ["build":buildID,"收据":show { try receipt() },"注册对象":describeFile(shared),
                 "系统网络摘要":show { try network() },"事务记录":describeFile(ledger)]
    facts["登记状态"] = show {
        switch try registrationState() {
        case .absent: return "未登记"
        case .idle(let version): return "来源 " + shared + " 版本 " + version + " 已登记无 PID"
        case .running(let job): return "来源 " + shared + " " + String(decoding:try json(job),as:UTF8.self)
        }
    }
    for r in [oldRelease,newRelease] {
        for name in members { facts[r.version + "/" + name] = describeFile(file(r,name)) }
    }
    return facts
}
func consentDigest(_ facts:[String:String]) throws -> String { try digest(json(facts)) }
func diagnose() throws {
    let snapshot = facts()
    print("Claude Guard 安装修复\n构建 \(buildID)")
    for (key,val) in snapshot.sorted(by:{$0.key < $1.key}) { print("\(key)  \(val)") }
    print("实际作业  " + show { try job().map { "版本=\($0.version) PID=\($0.pid) 启动戳=\($0.start) kernelCDHash=\($0.cdhash)" } ?? "缺席" })
    do {
        let tx = try readLedger()
        print("事务 \(tx.id)  阶段 \(tx.phase)  事务前网络 \(tx.network)")
        for (name,ref) in tx.objects.sorted(by:{$0.key < $1.key}) {
            print("见证 \(name)  " + show { try checkAnchor(active + "/" + name,ref); return "同对象 \(ref.identity.volume):\(ref.identity.inode)" })
        }
        try verifyAnchors(tx)
        _ = try ownedJob(tx,read:registrationState)
        let owner = try receipt()
        let target = owner == oldRelease.version ? oldRelease : newRelease
        print("拟恢复目标：收据版本 \(owner)，受保护的注册与程序。保留候选残留和事务。")
        if (try? matches(tx,target)) == true {
            print("组件的收据、磁盘、运行、注册和网络已核回。实际控制请求另行复验。")
        } else { print("发现半升级疑点，暂停新会话。可申请管理员修复。") }
        print("批准指纹 " + (try consentDigest(snapshot)))
    } catch {
        print("缺证 / \(error)")
        // A cold clone may show a missing job, so do not infer phase from PID alone.
        if snapshot["收据"] == oldRelease.version && snapshot[oldRelease.version + "/recovery"] == "缺席" {
            print("符合旧收据、旧载荷缺失的半升级疑点；暂停新会话。")
        }
        print("保全原机。使用升级前已核三项身份的冷克隆，另建工作副本。核对该副本的收据、磁盘、运行映像和旁路后，从工作副本重新开始。缺少创建期见证时，本工具不能撤回同名对象。")
    }
}
func matches(_ tx:Ledger,_ r:Release) throws -> Bool {
    guard try receipt() == r.version, try job()?.version == r.version,
          try registration(tx) == (r.version == oldRelease.version ? "old-job.plist":"new-registration"),
          try network() == tx.network else { return false }
    for name in members {
        let path = file(r,name)
        if !(try exists(path)) { return false }
        try checkAnchor(path,recorded(tx,(r.version == oldRelease.version ? "old-":"deployed-") + name))
    }
    if oldUsesImage && r.version == oldRelease.version {
        for name in members {
            let path = oldRelease.path + "/image/" + name
            if !(try exists(path)) { return false }
            try checkAnchor(path,recorded(tx,"old-image-" + name))
        }
    }
    return true
}
@_silgen_name("cg_mapped") private func mappedRepair(_ pid:Int32,_ fd:Int32) -> Int32
func repair(_ approved:String) throws {
    let base = "/Library/PrivilegedHelperTools/com.claudeguard.repair-" + newRelease.version
    let role = buildID.hasSuffix("-QA") ? "repair-qa" : (buildID.hasSuffix("-HOLD") ? "repair-hold" : "repair-normal")
    let entry = try checkedFD(base + "/repair-entry"); defer { close(entry) }
    let helper = try checkedFD(base + "/" + role); defer { close(helper) }
    try need(mappedRepair(getppid(),entry) == 1 && mappedRepair(getpid(),helper) == 1,"管理员调用来源或执行映像不可证")
    try lock(create:false) {
        try need(approved == (try consentDigest(facts())),"授权后现场变化，请重新检查")
        var tx = try readLedger()
        try currentOwnership(tx)
        let target = try receipt() == oldRelease.version ? oldRelease : newRelease
        if !(try matches(tx,target)) { try recover(&tx,to:target) }
        try need(try matches(tx,target),"完成条件仍缺项，请保全现场")
        let finalPhase = "verified-" + target.version
        if tx.phase != finalPhase { try phase(&tx,finalPhase) }
        print("组件收据、磁盘、运行映像、注册与网络设置已核回。真实控制和旁路请求须独立复验。")
    }
}

func finalizeInstall() throws {
    try lock(create:false) {
        var tx = try readLedger()
        try currentOwnership(tx)
        try need(try matches(tx,newRelease), "新收据或运行状态未核回")
        let target = "verified-" + newRelease.version
        if tx.phase != target { try phase(&tx,target) }
        print("正式收据、磁盘、新进程 vnode、注册及原网络设置已核回")
    }
}
