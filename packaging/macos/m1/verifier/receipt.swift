import Foundation
import CoreFoundation

enum IdentityFailure: Error {
    case unknown(String)
    case mismatch(String)
    case transient(String)
    var code: Int32 {
        switch self {
        case .mismatch: return 65
        case .transient: return 75
        case .unknown: return 77
        }
    }
}

func checkReceipt(_ raw: Data, package: String, version: String, location: String,
                  report: (String) -> Void) throws {
    let fields = ["receipt-plist-version", "pkgid", "pkg-version", "volume", "install-location"]
    let expected: [String: Any] = ["receipt-plist-version": 1, "pkgid": package, "pkg-version": version,
                                   "volume": "/", "install-location": location]
    func json(_ obj: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes]) else {
            return String(reflecting: obj)
        }
        return String(decoding: data, as: UTF8.self)
    }
    report("receipt.expected=" + json(expected))
    guard let receipt = (try? PropertyListSerialization.propertyList(from: raw, options: [], format: nil)) as? [String: Any] else {
        throw IdentityFailure.unknown("收据不能解码为 plist 字典")
    }
    report("receipt.actual=" + json(receipt.filter { fields.contains($0.key) }))
    guard let schema = receipt["receipt-plist-version"] as? NSNumber,
          CFGetTypeID(schema) != CFBooleanGetTypeID(), schema.doubleValue == 1 else {
        throw IdentityFailure.unknown("缺失或未识别的收据格式版本")
    }
    var values = [String: String]()
    for field in fields.dropFirst() {
        guard let value = receipt[field] as? String, !value.isEmpty else {
            throw IdentityFailure.unknown("字段缺失、为空或类型未知：" + field)
        }
        values[field] = value
    }
    for key in ["pkgid", "pkg-version", "volume"] where values[key] != expected[key] as? String {
        throw IdentityFailure.mismatch("字段不匹配：" + key)
    }
    // pkgutil can record a location relative to its volume or explicitly rooted.
    // Never resolve '.', '..', redundant separators or another volume into a match.
    let actual = values["install-location"]!
    let relative = actual.hasPrefix("/") ? actual.dropFirst() : Substring(actual)
    let components = relative.split(separator: "/", omittingEmptySubsequences: false)
    guard components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.utf8.contains(0) }),
          components == location.dropFirst().split(separator: "/", omittingEmptySubsequences: false) else {
        throw IdentityFailure.mismatch("卷内安装路径分量不匹配")
    }
}
