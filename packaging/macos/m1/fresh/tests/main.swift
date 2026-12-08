import Foundation
import Darwin
do {
    for dir in [product,newRelease.path,first] { try need(mkdir(dir,0o700) == 0,"建夹具失败") }
    var record = try First(version:"2",root:checkedDir(product),directory:checkedDir(newRelease.path),phase:"witnessed",files:[:])
    for name in members {
        let path = newRelease.path + "/" + name
        try durable(path,embeddedNewFiles[name]!)
        try need(link(path,first + "/" + name) == 0,"创建见证失败")
        record.files[name] = try info(path)
    }
    try durable(recordPath,json(record))
    try durable(shared,embeddedNewFiles["job.plist"]!)
    var state = RegistrationState.idle("2"), calls = 0
    func bootout() { calls += 1; state = .absent }
    do { try retryFirst(&record,read:{state},bootout:bootout); throw NSError(domain:"foreign plist accepted",code:1) } catch is Refusal {}
    try need(calls == 0 && (try firstRecord()).phase == "witnessed","首装换主后误写")
    try need(unlink(shared) == 0 && link(first + "/job.plist",shared) == 0,"恢复夹具所有权失败")
    try retryFirst(&record,read:{state},bootout:bootout)
    try need(calls == 1 && !(try exists(shared)) && (try firstRecord()).phase == "delivering","首装未回到可投放阶段")
    try retryFirst(&record,read:{state},bootout:bootout)
    try need(calls == 1,"重入重复停止")
    print("首装半态：同字节换主拒绝零调用，有见证的无 PID 登记撤回后可重新投放，再次重入无重复停止")
} catch { fputs("\(error)\n",stderr); exit(1) }
