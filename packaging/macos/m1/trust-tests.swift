import Darwin
import Foundation

func check(_ condition: Bool, _ message: String) {
    guard condition else { fputs("FAIL \(message)\n", stderr); exit(1) }
}

let args = CommandLine.arguments
check(args.count == 4 && geteuid() != 0, "需要普通用户、临时根、检查项和独立摘要")
let root = args[1], scenario = args[2], pin = args[3], owner = geteuid()
let rootFD = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
check(rootFD >= 0, "夹具根目录不可读")
// Only this disposable tree starts at a user-owned directory descriptor.
// The production API always starts at / and requires root ownership.
let path = root + "/parent/test"
let fd = cg_open_beneath(rootFD, "parent/test", 0, owner)
if ["ancestor-mode","ancestor-acl","file-acl"].contains(scenario) {
    check(fd < 0, "路径权限检查接受了 \(scenario)")
    print("PASS \(scenario) open=\(fd), 未启动程序")
    exit(0)
}
check(fd >= 0, "受保护夹具路径未打开")
check(cg_open_protected(path, 0) < 0, "生产入口误信任用户夹具")
let systemPath = "/usr/bin/id"
let systemFD = cg_open_protected(systemPath, 0)
check(systemFD >= 0, "生产入口无法读取系统受保护对象")

if scenario == "wrong-pin" {
    let matched = cg_pinned(fd, String(repeating:"0",count:64))
    check(matched == 0, "错误摘要获准")
    print("PASS wrong-pin 匹配结果=\(matched), 未启动程序")
} else if scenario == "wrong-identity" {
    var systemFile = stat()
    check(fstat(systemFD,&systemFile) == 0 && systemFile.st_uid == 0, "系统文件身份错误")
    let probe = Process(), pipe = Pipe()
    probe.executableURL = URL(fileURLWithPath:systemPath)
    probe.arguments = ["-u"]; probe.standardOutput = pipe
    try probe.run(); probe.waitUntilExit()
    let observed = String(decoding:pipe.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)
        .trimmingCharacters(in:.whitespacesAndNewlines)
    check(probe.terminationStatus == 0 && observed == String(owner), "同路径执行身份读回失败")
    let rc = cg_run_verified(systemFD,systemPath,0)
    check(rc == -1, "普通用户启动的子进程获得 root 执行身份")
    print("PASS wrong-identity 文件 uid=0, 同路径 id -u 实读=\(observed), 期望 uid=0, rc=\(rc)")
} else {
    check(cg_pinned(fd,pin) == 1, "独立 SHA-256 不符")
    if scenario == "changed-inode" {
        let other = cg_open_beneath(rootFD,"other",0,owner)
        var a = stat(), b = stat()
        check(other >= 0 && cg_pinned(other,pin) == 1 &&
              fstat(fd,&a) == 0 && fstat(other,&b) == 0 &&
              a.st_dev == b.st_dev && a.st_ino != b.st_ino, "对照对象身份不符")
        let rc = cg_run_verified(fd,root + "/other",owner)
        check(rc == -1, "接受了另一 inode 的映射")
        print("PASS changed-inode 摘要相同, 原 inode=\(a.st_ino), 替代 inode=\(b.st_ino), rc=\(rc)")
    } else {
        check(scenario == "run", "未知检查项")
        let rc = cg_run_verified(fd,path,owner)
        check(rc == 23, "匹配映射的无害程序未返回约定值")
        print("PASS run 系统受保护路径和夹具路径均已核验, SHA 匹配, 执行 uid=\(owner), 映射获准, rc=\(rc)")
    }
}
