import Foundation

// These cases exercise the same view/authorization checks as the repair entry.
func testApprovals() throws {
    let baseline:Group = ["persistent":["value":["FTPPassive":1]],"effective":Group()]
    let login = Date(timeIntervalSince1970:1700000000)
    let first = observeHandoff(before:baseline,prior:[:],now:baseline,serviceName:"Ethernet",console:"loginwindow",boot:"b",at:login)
    let loggedIn = observeHandoff(before:baseline,prior:first,now:baseline,serviceName:"Ethernet",console:"501",boot:"b",at:login.addingTimeInterval(2))
    var changed = baseline
    changed["persistent"] = ["value":["FTPPassive":1,"HTTPEnable":0,"HTTPSEnable":0,"SOCKSEnable":0,"ProxyAutoConfigEnable":0]]
    let seen = observeHandoff(before:baseline,prior:loggedIn,now:changed,serviceName:"Ethernet",console:"501",boot:"b",at:login.addingTimeInterval(16))
    let note = incident(["observed":seen])
    let rows = note?["逐键差异"] as? [Group] ?? []
    try require(rows.count == 4 && rows.allSatisfy { $0["原值"] as? String == "缺席" && $0["现值"] as? String == "数值 0" },"缺键与零必须分别显示")
    try require((note?["正文"] as? String)?.hasPrefix("登录期间") == true,"登录写回提示缺失")
    try require(equal(seen,observeHandoff(before:baseline,prior:seen,now:changed,serviceName:"Ethernet",console:"501",boot:"b",at:login.addingTimeInterval(30))),"轮询重复更新观察")
    let returned = observeHandoff(before:baseline,prior:seen,now:baseline,serviceName:"Ethernet",console:"501",boot:"b",at:login.addingTimeInterval(31))
    try require(incident(["observed":returned]) != nil,"改走再改回不得重新交权")
    try require(!equal(["key":false],["key":0]) && !equal([:],["key":0]),"整组比较丢失类型或缺键")
    var handed:Group = ["phase":"handed-off","handoff":baseline,"review":["current":baseline]]
    let revoked = revokeObservedChange(&handed,now:changed) { _ in seen }
    let repeated = revokeObservedChange(&handed,now:baseline) { _ in returned }
    try require(revoked && !repeated && handed["review"] == nil && incident(handed) != nil,"交权后观测改走再改回，旧授权复活")
    let service: Group = ["PrimaryService": "active"]
    try require(primaryService(ipv4: nil, ipv6: service) == "active", "IPv6-only 主服务识别失败")
    try require(primaryService(ipv4: service, ipv6: nil) == "active", "IPv4-only 主服务识别失败")
    try require(primaryService(ipv4: service, ipv6: service) == "active", "双栈同一主服务识别失败")
    try require(primaryService(ipv4: service, ipv6: ["PrimaryService": "other"]).isEmpty, "双栈不同主服务不能接管")
    try require(primaryService(ipv4: nil, ipv6: nil).isEmpty, "缺少主服务不能接管")
    let now: Group = ["persistent": ["value": ["HTTPEnable": 0]], "effective": Group()]
    try validateBaseline(now)
    let grant: Group = ["uuid":"service","generation":"gen","target":now,"nonce": "review", "boot": try bootID(), "phase": "restore-intent",
                        "current": now, "uptime": ProcessInfo.processInfo.systemUptime]
    func check(_ changes: Group, phase: String = "restore-intent", snapshot: Group = now) throws {
        let updated = grant.merging(changes) { _, new in new }
        try checkApproval(["uuid":"service","generation":"gen","before":now,"review": updated, "phase": phase], "review", snapshot)
    }
    func rejects(_ test: () throws -> Void) throws {
        do { try test() } catch { return }
        throw Failure("不完整或过期授权被接受")
    }
    try check([:])
    try rejects { try check(["boot": "former-boot"]) }
    try rejects { try check(["nonce": "previous"]) }
    try rejects { try check(["uptime": ProcessInfo.processInfo.systemUptime - 125]) }
    try rejects { try check([:], phase: "restore-committed") }
    try rejects { try check([:], snapshot: ["persistent": Group(), "effective": Group()]) }
    try rejects { try validateBaseline(["persistent": ["value": 123], "effective": Group()]) }
    try rejects { try validateBaseline(["effective": Group()]) }
    try rejects { try check(["uuid":"other"]) }
    try rejects { try check(["generation":"other"]) }
    try rejects { try check(["target":Group()]) }
    try require(primaryService(ipv4:service,ipv6:[:]).isEmpty,"缺项族证据被忽略")
    for commitNeeded in [false,true] {
        for mutation in ["none","service-after-commit","global-before-apply","primary-before-apply"] {
            var observed:Group = ["persistent":Group(),"effective":Group(),"systemEffective":Group(),"primary":"s"]
            let approved = observed
            let target:Group = commitNeeded ? ["value":["FTPPassive":1]] : [:]
            var commits = 0, applies = 0, reads = 0
            do {
                try writeAuthorized(now:approved,target:target,snapshot:{
                    reads += 1
                    if mutation == "service-after-commit" && reads == (commitNeeded ? 3 : 2) { observed["effective"] = ["value":["HTTPEnable":0]] }
                    return observed
                },prepare:{},commit:{ commits += 1; observed["persistent"] = target },committed:{ _,_ in
                    if mutation == "global-before-apply" { observed["systemEffective"] = ["HTTPEnable":0] }
                    if mutation == "primary-before-apply" { observed["primary"] = "other" }
                },apply:{ applies += 1 })
                try require(mutation == "none","漂移获准")
            } catch {
                try require(mutation != "none" && applies == 0,"稳定授权被拒或拒绝前已 apply")
            }
            try require(commits == (commitNeeded ? 1 : 0) && applies == (mutation == "none" ? 1 : 0),"调用计数错误")
        }
    }
    print("事务授权正反例通过")
}
