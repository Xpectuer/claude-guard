import Foundation
import CoreFoundation
import SystemConfiguration

private let metadata = "_guardObservation"
func typedEqual(_ a: Any, _ b: Any) -> Bool {
    if let x = a as? Group, let y = b as? Group {
        return x.keys == y.keys && x.allSatisfy { key,value in y[key].map { typedEqual(value,$0) } ?? false }
    }
    if let x = a as? [Any], let y = b as? [Any] {
        return x.count == y.count && zip(x,y).allSatisfy(typedEqual)
    }
    if let x = a as? NSNumber, let y = b as? NSNumber {
        let xFloat = ["f","d"].contains(String(cString:x.objCType))
        let yFloat = ["f","d"].contains(String(cString:y.objCType))
        return CFGetTypeID(x) == CFGetTypeID(y) && xFloat == yFloat && x.isEqual(to:y)
    }
    return (a as? NSObject)?.isEqual(b) == true
}
func renderValue(_ value: Any?) -> String {
    guard let value = value else { return "缺席" }
    if let num = value as? NSNumber {
        return CFGetTypeID(num) == CFBooleanGetTypeID() ? "布尔 " + (num.boolValue ? "true":"false") : "数值 " + num.stringValue
    }
    if let text = value as? String { return "字符串 " + String(reflecting:text) }
    return String(describing:value)
}
func consoleIdentity() -> String {
    var uid:uid_t = 0, gid:gid_t = 0
    guard let user = SCDynamicStoreCopyConsoleUser(nil,&uid,&gid) as String?, user != "loginwindow", uid != 0 else { return "loginwindow" }
    return String(uid)
}
func utc(_ time:Date) -> String {
    let fmt = ISO8601DateFormatter(); fmt.formatOptions = [.withInternetDateTime,.withFractionalSeconds]
    return fmt.string(from:time)
}
func changes(_ old:Group,_ new:Group,_ prefix:String = "") -> [Group] {
    var result = [Group]()
    for key in Set(old.keys).union(new.keys).sorted() {
        let path = prefix.isEmpty ? key : prefix + "." + key
        if let a = old[key] as? Group, let b = new[key] as? Group {
            result += changes(a,b,path)
        } else if old[key] == nil || new[key] == nil || !typedEqual(old[key]!,new[key]!) {
            result.append(["键":path,"原值":renderValue(old[key]),"现值":renderValue(new[key])])
        }
    }
    return result
}
func changeRows(_ before:Group,_ now:Group) -> [Group] {
    var rows = [Group]()
    for (key,label) in [("persistent","持久"),("effective","服务生效"),("systemEffective","系统生效")] {
        let old = before[key] as? Group ?? [:], current = now[key] as? Group ?? [:]
        for var row in changes(old,current) { row["读数"] = label; rows.append(row) }
    }
    return rows
}
// The transaction's pre-handoff baseline and generation remain immutable.
// On a repeated poll keep the original observation timestamp and event.
func observeHandoff(before:Group, prior:Group, now:Group, serviceName:String,
                    console:String, boot:String, at:Date) -> Group {
    let previous = prior[metadata] as? Group ?? [:]
    var meta = previous
    let sameBoot = previous["boot"] as? String == boot
    let priorConsole = previous["console"] as? String
    if sameBoot && priorConsole != nil && priorConsole != console && console != "loginwindow" {
        meta["loginObserved"] = at
    } else if !sameBoot { meta.removeValue(forKey:"loginObserved") }
    meta["console"] = console; meta["boot"] = boot
    let actualPrior = prior.filter { $0.key != metadata }
    let legacyChange = prior[metadata] == nil && !actualPrior.isEmpty && !typedEqual(actualPrior,before) && typedEqual(now,before)
    if legacyChange || (!typedEqual(before,now) && (meta["incident"] == nil || !typedEqual(actualPrior,now))) {
        let interval = meta["loginObserved"] as? Date
        let nearLogin = interval.map { (0...120).contains(at.timeIntervalSince($0)) } ?? false
        let text = nearLogin ? "登录期间，另一个程序改动了这个网络服务的系统代理。Guard 已暂停接管。" : "另一个程序改动了这个网络服务的系统代理。Guard 已暂停接管。"
        meta["incident"] = ["正文":text,"服务名称":serviceName,"观察时间UTC":legacyChange ? "旧记录未记首次观察时间" : utc(at),
                            "观察者时区":TimeZone.current.identifier,"系统日志写入时间":"未取得",
                            "写入工具":"未核实","发起者":"未知","逐键差异":changeRows(before,legacyChange ? actualPrior : now)] as Group
    }
    var result = now; result[metadata] = meta; return result
}
func incident(_ record:Group) -> Group? {
    let observation = record["observed"] as? Group
    return (observation?[metadata] as? Group)?["incident"] as? Group
}

func revokeObservedChange(_ record:inout Group, now:Group, observe:(Group) throws -> Group) rethrows -> Bool {
    var changed = false
    if let review = record["review"] as? Group, let snapshot = review["current"] as? Group, !equal(snapshot,now) {
        record.removeValue(forKey:"review"); changed = true
    }
    if record["phase"] as? String == "handed-off", let previous = record["handoff"] as? Group,
       !equal(previous,now), incident(record) == nil {
        record["observed"] = try observe(previous)
        changed = true
    }
    return changed
}
