import Foundation
import CryptoKit
import Darwin

@_silgen_name("running_image")
func image(_ pid: pid_t, _ path: UnsafePointer<CChar>, _ hash: UnsafeMutablePointer<UInt8>) -> Int32

func command(_ path: String, _ args: [String]) throws -> Data {
    let process = Process(), pipe = Pipe()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = args
    process.standardOutput = pipe
    try process.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
        throw IdentityFailure.unknown("读取失败：\(path)，rc=\(process.terminationStatus)")
    }
    return data
}
func jobPID() throws -> pid_t {
    let data = try command("/bin/launchctl", ["print", "system/com.claudeguard.recovery"])
    let lines = String(decoding: data, as: UTF8.self).components(separatedBy: "\n")
    guard lines.first == "system/com.claudeguard.recovery = {",
          lines.filter({ $0.hasPrefix("\tpath = ") }) == ["\tpath = /Library/LaunchDaemons/com.claudeguard.recovery.plist"] else { throw IdentityFailure.unknown("登记来源无法确认") }
    let programs = lines.filter { $0.hasPrefix("\tprogram = ") }
    guard programs.count == 1 else { throw IdentityFailure.unknown("无法读取唯一作业程序") }
    guard programs[0] == "\tprogram = " + executable else {
        throw IdentityFailure.mismatch("登记程序不匹配")
    }
    let ids = lines.filter { $0.hasPrefix("\tpid = ") }
    guard ids.count == 1, let pid = Int32(ids[0].dropFirst(7)), pid > 1 else { throw IdentityFailure.transient("尚未读到运行 PID") }
    return pid
}
func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }
func match(_ name: String, _ expected: String, _ actual: String) throws {
    print("\(name).expected=\(expected) actual=\(actual)")
    if actual != expected { throw IdentityFailure.mismatch(name) }
}
let stages = ["receipt", "BOM", "private-plist", "registered-plist", "job", "disk", "running-image", "job-recheck"]
var stage = 0
do {
    print("receipt.request volume=/ pkgid=\(package) version=\(version) location=\(location)")
    let raw = try command("/usr/sbin/pkgutil", ["--volume", "/", "--pkg-info-plist", package])
    try checkReceipt(raw, package: package, version: version, location: location, report: { print($0) })
    stage += 1
    let bom = try command("/usr/sbin/pkgutil", ["--volume", "/", "--files", package])
    let files = String(decoding: bom, as: UTF8.self).split(separator: "\n").map(String.init)
    #if OWNED_RUNTIME
    let expectedBOM = ["image", "image/job.plist", "image/recovery", "image/verify"]
    try match("BOM", expectedBOM.sorted().joined(separator:","), files.sorted().joined(separator:","))
    let supplied = try Data(contentsOf: URL(fileURLWithPath: location + "/image/recovery"))
    try match("BOM-recovery", sha, hex(SHA256.hash(data:supplied)))
    #else
    print("BOM.required=job.plist,recovery actual=\(files.sorted().joined(separator: ","))")
    guard files.contains("job.plist") && files.contains("recovery") else { throw IdentityFailure.mismatch("正式 BOM 缺少组件") }
    #endif
    for file in [location + "/job.plist", "/Library/LaunchDaemons/com.claudeguard.recovery.plist"] {
        stage += 1
        try match(stages[stage], plistSha, hex(SHA256.hash(data: Data(contentsOf: URL(fileURLWithPath: file)))))
    }
    stage += 1
    let pid = try jobPID()
    stage += 1
    try match("disk", sha, hex(SHA256.hash(data: Data(contentsOf: URL(fileURLWithPath: executable)))))
    stage += 1
    var hash = [UInt8](repeating: 0, count: 20)
    guard image(pid, executable, &hash) == 0 else { throw IdentityFailure.unknown("内核映像或进程路径读取未确认，pid=\(pid)") }
    try match("kernelCDHash", cdhash, hex(hash))
    stage += 1
    guard try jobPID() == pid else { throw IdentityFailure.transient("复读时作业 PID 变化") }
    print("version=\(version) sha256=\(sha) pid=\(pid) kernelCDHash=\(hex(hash))")
} catch {
    let failure = (error as? IdentityFailure) ?? .unknown(String(describing: error))
    fputs("组件未核准 stage=\(stages[stage]) result=\(failure) 未执行=\(stages.dropFirst(stage + 1).joined(separator: ","))\n", stderr)
    exit(failure.code)
}
