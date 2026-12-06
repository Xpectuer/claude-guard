import Foundation

// These cases exercise the same view/authorization checks as the repair entry.
func testApprovals() throws {
    let service: Group = ["PrimaryService": "active"]
    try require(primaryService(ipv4: nil, ipv6: service) == "active", "IPv6-only 主服务识别失败")
    try require(primaryService(ipv4: service, ipv6: nil) == "active", "IPv4-only 主服务识别失败")
    try require(primaryService(ipv4: service, ipv6: service) == "active", "双栈同一主服务识别失败")
    try require(primaryService(ipv4: service, ipv6: ["PrimaryService": "other"]).isEmpty, "双栈不同主服务不能接管")
    try require(primaryService(ipv4: nil, ipv6: nil).isEmpty, "缺少主服务不能接管")
    let now: Group = ["persistent": ["value": ["HTTPEnable": 0]], "effective": Group()]
    try validateBaseline(now)
    let grant: Group = ["nonce": "review", "boot": try bootID(), "phase": "restore-intent",
                        "current": now, "uptime": ProcessInfo.processInfo.systemUptime]
    func check(_ changes: Group, phase: String = "restore-intent", snapshot: Group = now) throws {
        let updated = grant.merging(changes) { _, new in new }
        try checkApproval(["review": updated, "phase": phase], "review", snapshot)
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
    print("事务授权正反例通过")
}
