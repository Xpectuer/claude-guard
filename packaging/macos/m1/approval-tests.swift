import Foundation

// These cases exercise the same view/authorization checks as the repair entry.
func testApprovals() throws {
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
