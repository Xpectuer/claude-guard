import Foundation

let raw = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
let original = try PropertyListSerialization.propertyList(from: raw, options: [], format: nil) as! [String: Any]
let base = "/Library/Application Support/ClaudeGuardRecovery/1.1.0"
func result(_ data: Data) -> Int32 {
    do { try checkReceipt(data, package: "com.claudeguard.pkg.recovery", version: "1.1.0", location: base, report: { _ in }); return 0 }
    catch let failure as IdentityFailure { return failure.code }
    catch { return 1 }
}
precondition(result(raw) == 0)
precondition(result(Data("not plist".utf8)) == 77)
let cases: [(String, Any?, Int32)] = [
    ("volume", "/Volumes/elsewhere", 65), ("pkgid", "other", 65), ("pkg-version", "1.1.1", 65),
    ("install-location", base, 0), ("install-location", base + "/../1.1.0", 65),
    ("install-location", "." + base, 65), ("install-location", "/" + base, 65),
    ("install-location", base + "/", 65), ("install-location", "Library/Other/1.1.0", 65),
    ("receipt-plist-version", 2, 77), ("receipt-plist-version", true, 77),
    ("install-location", 123, 77), ("volume", "", 77)]
for key in ["pkgid", "pkg-version", "install-location", "volume", "receipt-plist-version"] {
    var record = original; record.removeValue(forKey: key)
    let bytes = try PropertyListSerialization.data(fromPropertyList: record, format: .binary, options: 0)
    precondition(result(bytes) == 77)
}
for (key, value, expected) in cases {
    var record = original; record[key] = value
    let bytes = try PropertyListSerialization.data(fromPropertyList: record, format: .binary, options: 0)
    precondition(result(bytes) == expected, key + " " + String(describing: value))
}
print("原现场收据、相对和绝对形式、字段缺失或未知、错误卷/ID/版本/目录及穿越拒绝均通过")
