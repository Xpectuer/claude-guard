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
    try need(unlink(shared) == 0,"replace registration"); try durable(shared,oldData["job.plist"]!)
    let foreign = try info(shared)
    do { _ = try registration(tx); throw NSError(domain:"unexpected ownership",code:1) } catch is Refusal {}
    try checkAnchor(shared,foreign)
    try need(try readLedger().phase == "prepared","foreign replacement modified journal")
    print("文件系统实测通过：独立硬链接、整批发布、旧 BOM 名字消失、恢复中断重入及同字节换主拒绝")
}
do { try test() } catch { fputs("\(error)\n",stderr); exit(1) }
