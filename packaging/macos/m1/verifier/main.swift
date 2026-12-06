import Foundation
import CryptoKit
import Darwin

@_silgen_name("running_image")
func image(_ pid: pid_t, _ path: UnsafePointer<CChar>, _ hash: UnsafeMutablePointer<UInt8>) -> Int32
struct Fault: Error { let reason: String; init(_ reason: String) { self.reason = reason } }
func demand(_ ok: Bool, _ msg: String) throws { if !ok { throw Fault(msg) } }
func command(_ path: String, _ args: [String]) throws -> Data {
    let process = Process(), pipe = Pipe()
    process.executableURL = URL(fileURLWithPath: path); process.arguments = args
    process.standardOutput = pipe; try process.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit(); try demand(process.terminationStatus == 0, path); return data
}
func jobPID() throws -> pid_t {
    let d = try command("/bin/launchctl", ["print", "system/com.claudeguard.recovery"])
    let lines = String(decoding: d, as: UTF8.self).components(separatedBy: "\n")
    let ids = lines.filter { $0.hasPrefix("\tpid = ") }
    try demand(ids.count == 1 && lines.contains("\tprogram = " + executable), "system 作业身份不匹配")
    guard let pid = Int32(ids[0].dropFirst(7)), pid > 1 else { throw Fault("PID 缺失") }; return pid
}
func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }
do {
    let raw = try command("/usr/sbin/pkgutil", ["--pkg-info-plist", package])
    let receipt = try PropertyListSerialization.propertyList(from: raw, options: [], format: nil) as? [String: Any]
    try demand(receipt?["pkgid"] as? String == package && receipt?["pkg-version"] as? String == version && receipt?["install-location"] as? String == location, "正式收据不匹配")
    let bom = try command("/usr/sbin/pkgutil", ["--files", package])
    let files = String(decoding: bom, as: UTF8.self).split(separator: "\n").map(String.init)
    try demand(files.contains("recovery") && files.contains("job.plist"), "正式 BOM 缺少组件")
    for file in [location + "/job.plist", "/Library/LaunchDaemons/com.claudeguard.recovery.plist"] {
        let config = try Data(contentsOf: URL(fileURLWithPath: file))
        try demand(hex(SHA256.hash(data: config)) == plistSha, "作业配置与交付不符")
    }
    let pid = try jobPID()
    let disk = try Data(contentsOf: URL(fileURLWithPath: executable))
    try demand(hex(SHA256.hash(data: disk)) == sha, "磁盘映像不匹配")
    var hash = [UInt8](repeating: 0, count: 20)
    try demand(image(pid, executable, &hash) == 0 && hex(hash) == cdhash, "运行映像不匹配")
    try demand(try jobPID() == pid, "核验期间作业重启")
    print("version=\(version) sha256=\(sha) pid=\(pid) kernelCDHash=\(hex(hash))")
} catch { fputs("组件未核准：\(error)\n", stderr); exit(77) }
