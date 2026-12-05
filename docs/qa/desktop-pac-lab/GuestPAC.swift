// Guest-only administrator tool. No install, daemon, or elevation prompt.
import Foundation
import SystemConfiguration
import Darwin

func stop(_ s: String) -> Never {
    FileHandle.standardError.write(Data((s+"\n").utf8))
    exit(1)
}
let a = CommandLine.arguments
guard a.count == 6, ["apply","restore","read"].contains(a[1]),
      let uuid = UUID(uuidString:a[2]), let u = URLComponents(string:a[3]),
      u.scheme == "http", u.host == "127.0.0.1", u.port != nil, u.path == "/proxy.pac",
      u.user == nil, u.password == nil, u.fragment == nil,
      u.query?.range(of:"^run=[0-9a-f]{32}$",options:.regularExpression) != nil,
      a[4] == "Guard-QA" else {stop("usage: GuestPAC apply|restore|read UUID URL Guard-QA ADMIN_PRIVATE_JOURNAL")}
let record = URL(fileURLWithPath:a[5])
let urlKey = kSCPropNetProxiesProxyAutoConfigURLString as String
let enableKey = kSCPropNetProxiesProxyAutoConfigEnable as String
let candidate: NSDictionary = [urlKey:a[3],enableKey:1]
umask(0o077)
guard let prefs = SCPreferencesCreate(nil,"Guard-QA observation" as CFString,nil),
      SCPreferencesLock(prefs,false) else {stop("preferences lock unavailable")}
defer {SCPreferencesUnlock(prefs)}
SCPreferencesSynchronize(prefs)
guard let set = SCNetworkSetCopyCurrent(prefs),
      let all = SCNetworkSetCopyServices(set) as? [SCNetworkService] else {stop("current set unavailable")}
let matches = all.filter { (SCNetworkServiceGetName($0) as String?) == "Guard-QA" }
guard matches.count == 1, let serviceID=SCNetworkServiceGetServiceID(matches[0]) as String?, UUID(uuidString:serviceID)==uuid,
      let proto = SCNetworkServiceCopyProtocol(matches[0],kSCNetworkProtocolTypeProxies),
      SCNetworkServiceGetEnabled(matches[0]), SCNetworkProtocolGetEnabled(proto)
else {stop("active Guard-QA service or UUID mismatch")}
let full = SCNetworkProtocolGetConfiguration(proto) as? [String:Any]
func subset(_ d:[String:Any]?) -> NSDictionary {
    (d ?? [:]).filter { $0.key == urlKey || $0.key == enableKey } as NSDictionary
}
let current = subset(full)
if a[1] == "read" {
    print("uuid=\(uuid.uuidString) candidate=\(current.isEqual(candidate))")
    exit(0)
}
var changed = full ?? [:]
var originalMissing = false
var expected = candidate
if a[1] == "apply" {
    guard !current.isEqual(candidate) else {stop("candidate already installed")}
    let data = try PropertyListSerialization.data(fromPropertyList:["uuid":uuid.uuidString,"url":a[3],"old":current,"missing":full == nil],format:.binary,options:0)
    try data.write(to:record,options:.withoutOverwriting)
    changed[urlKey]=a[3]
    changed[enableKey]=1
} else {
    guard let rec=try PropertyListSerialization.propertyList(from:Data(contentsOf:record),format:nil) as? [String:Any],
          rec["uuid"] as? String == uuid.uuidString, rec["url"] as? String == a[3],
          let old=rec["old"] as? [String:Any], let missing=rec["missing"] as? Bool,
          old.keys.allSatisfy({ $0==urlKey || $0==enableKey }) else {stop("journal mismatch")}
    if current.isEqual(old as NSDictionary) {print("original PAC keys verified");exit(0)}
    guard current.isEqual(candidate) else {stop("external change; retain journal for review")}
    expected=old as NSDictionary
    originalMissing=missing
    for k in [urlKey,enableKey] {changed[k]=old[k]}
}
let next:CFDictionary? = originalMissing && changed.isEmpty ? nil : changed as CFDictionary
guard SCNetworkProtocolSetConfiguration(proto,next), SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs)
else {stop("commit/apply failed; preserve journal and verify live state")}
SCPreferencesSynchronize(prefs)
guard let refreshed=SCNetworkServiceCopy(prefs,uuid.uuidString as CFString),
      let rp=SCNetworkServiceCopyProtocol(refreshed,kSCNetworkProtocolTypeProxies),
      subset(SCNetworkProtocolGetConfiguration(rp) as? [String:Any]).isEqual(expected)
else {stop("readback mismatch; preserve journal")}
print(a[1]=="apply" ? "candidate PAC keys verified" : "original PAC keys verified")
