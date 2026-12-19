import Foundation

enum Env {
    static let runtimeDir = URL(string: "fixture:/local")!
    static let runtimeYAML = URL(string: "fixture:/yaml")!
    static let resources = URL(string: "fixture:/bundle")!
}
struct Sample { var output = "" }
enum Probe44 {
    static let cliPath = "cli"
    enum State { case missing, running }
    struct Result { var state: State }
    static func core(_ sample: Sample, path: String) -> Result {
        Result(state: Fake.running == path ? .running : .missing)
    }
}
enum Handoff48 {
    enum Failure: Error { case unsafe }
    static let base = "base", pending = "pending", marker = "marker", label = "label", gui = "gui"
    static let localResidues = ["mihomo.pid"], residues = ["stop.ticket"]
    static func absent(_ path: String) -> Bool {
        if path == "base/session" { return Fake.tree["session"] == nil }
        return !Fake.present.contains(path)
    }
    static func console() -> Bool { true }
    static func missingJob(_ name: String) -> Bool { Fake.job != name }
    struct Reservation { let snapshot: EntrySnapshot; var current = true }
    // ENTRY
}
typealias Snapshot = Handoff48.EntrySnapshot
typealias Issue = Handoff48.EntryFailure

enum Fake {
    static let restricted: Set<String> = ["session", "gui-run", "account"]
    static let ticketACL = (status: 0, output: "synthetic")
    static let nonce = "12345678-1234-4234-8234-123456789ABC"
    static var swapDuringRead = false, forbiddenOpens = 0
    static var sample = Sample(), running = "", job = "", present = Set<String>()
    static var tree: [String: stat] = [:]
    static var handles = [Int32: String]()
    static var items = [String](), unreadable = "", denied = "", allow = "", mismatch = ""
    static var errorAt = -1, cursor = 0, replace = "", failACL = "", changed = ""
    static var offset = [Int32: Int]()
    static var currentACL = ""
    static var next: Int32 = 1
    static let item = UnsafeMutablePointer<dirent>.allocate(capacity: 1)
    static func reset() {
        precondition(handles.isEmpty && forbiddenOpens == 0)
        swapDuringRead = false
        tree = [:]; errorAt = -1; cursor = 0; items = []; unreadable = ""; allow = ""; denied = ""
        mismatch = ""; replace = ""; failACL = ""; changed = ""; present = []; job = ""; running = ""; sample = Sample()
        for name in ["/", "Library", "Application Support", "ClaudeGuardMVP", "gui-meta", "gui-run", "session", "helper"] {
            add(name, name == "gui-run" ? 0o700 : name == "session" ? 0o711 : 0o755)
        }
    }
    static func add(_ name: String, _ mode: mode_t, file: Bool = false) {
        var s = stat()
        s.st_ino = ino_t(tree.count + 1); s.st_mode = (file ? S_IFREG : S_IFDIR) | mode
        s.st_size = 3; s.st_nlink = 1
        tree[name] = s
    }
    static func full() {
        items = ["start-helper", "stop-helper", "start-body", "stop-body", "session.sh", "verify-runtime",
                 "admin.pub", "mihomo", "account"]
        for name in items { add(name, name == "account" ? 0o600 : 0o755, file: true) }
    }
    static func fstatat(_ parent: Int32, _ name: String, _ out: inout stat, _ flags: Int32) -> Int32 {
        precondition(flags == AT_SYMLINK_NOFOLLOW)
        if restricted.contains(name) {
            precondition(handles[parent] == (name == "account" ? "helper" : "ClaudeGuardMVP"))
        }
        if name == unreadable { errno = EACCES; return -1 }
        guard let s = tree[name] else { errno = ENOENT; return -1 }
        out = s
        return 0
    }
    static func fstat(_ fd: Int32, _ out: inout stat) -> Int32 {
        let name = handles[fd]!
        out = tree[name.replacingOccurrences(of: "bundle/", with: "")]!
        if name == replace { out.st_ino += 1 }
        if name == changed { out.st_mode |= 0o020 }
        return 0
    }
    static func handle(_ name: String) -> Int32 {
        next += 1; handles[next] = name; offset[next] = 0; return next
    }
    static func openat(_ parent: Int32, _ name: String, _ flags: Int32) -> Int32 {
        precondition(flags & O_NOFOLLOW != 0)
        if name == "." || tree[name]!.st_mode & S_IFMT == S_IFDIR { precondition(flags & O_DIRECTORY != 0) }
        if restricted.contains(name) {
            forbiddenOpens += 1
            errno = EACCES
            return -1
        }
        if name == denied { return -1 }
        return handle(name)
    }
    static func lstat(_ path: String, _ result: inout stat) -> Int32 {
        precondition(path == "base/session/stop.ticket")
        result = tree["stop.ticket"]!
        return 0
    }
    static func open(_ path: String, _ flags: Int32) -> Int32 {
        if path == "base/session/stop.ticket" {
            precondition(flags & O_NOFOLLOW != 0)
            return handle("stop.ticket")
        }
        let name = String(path.split(separator: "/").last!)
        precondition(path == "/bundle/" + (["mihomo", "admin.pub"].contains(name) ? "" : "cli/") + name)
        return handle("bundle/" + name)
    }
    static func close(_ fd: Int32) { precondition(handles.removeValue(forKey: fd) != nil) }
    static func read(_ fd: Int32, _ bytes: inout [UInt8], _ count: Int) -> Int {
        let name = handles[fd]!
        precondition(!name.contains("account"))
        if name == "stop.ticket" {
            bytes = Array((nonce + "\n").utf8)
            if swapDuringRead { tree["session"]!.st_ino += 1 }
            return bytes.count
        }
        if offset[fd] != 0 { return 0 }
        bytes[0] = name == mismatch ? 9 : 1
        offset[fd] = 3
        return 3
    }
    static func acl_get_fd_np(_ fd: Int32, _ kind: acl_type_t) -> OpaquePointer? {
        currentACL = handles[fd]!
        precondition(!restricted.contains(currentACL))
        if currentACL == failACL { errno = EACCES; return nil }
        if currentACL == allow || currentACL == "Library" { return OpaquePointer(bitPattern: 1) }
        errno = ENOENT
        return nil
    }
    static func acl_free(_ pointer: UnsafeMutableRawPointer) {}
    static func acl_get_entry(_ acl: OpaquePointer, _ index: Int32, _ entry: inout acl_entry_t?) -> Int32 {
        if index == ACL_NEXT_ENTRY.rawValue { errno = EINVAL; return -1 }
        entry = OpaquePointer(bitPattern: 1)
        return 0
    }
    static func acl_get_tag_type(_ entry: acl_entry_t, _ tag: inout acl_tag_t) -> Int32 {
        tag = currentACL == allow ? ACL_EXTENDED_ALLOW : ACL_EXTENDED_DENY
        return 0
    }
    static func fdopendir(_ fd: Int32) -> Int32? { cursor = 0; return fd }
    static func closedir(_ fd: Int32) { Fake.close(fd) }
    static func readdir(_ fd: Int32) -> UnsafeMutablePointer<dirent>? {
        if cursor == errorAt { errno = EIO; return nil }
        let names = [".", ".."] + items
        guard cursor < names.count else { errno = 0; return nil }
        let bytes = Array(names[cursor].utf8)
        item.pointee.d_namlen = UInt16(bytes.count)
        withUnsafeMutableBytes(of: &item.pointee.d_name) { $0.copyBytes(from: bytes) }
        cursor += 1
        return item
    }
}

var checks = 0
func expect(_ value: Bool, _ context: String = "", line: UInt = #line) {
    checks += 1
    if !value { fatalError("line \(line) \(context)") }
}
func inspect(_ cli: Bool = false) -> Issue? {
    do { try Snapshot().inspect(cli: cli); return nil }
    catch let failure as Issue { return failure }
    catch { fatalError("unexpected error") }
}
func both(_ issue: Issue, line: UInt = #line) {
    expect(inspect() == issue && inspect(true) == issue, line: line)
}
for gid: gid_t in [0, 80] {
    Fake.reset()
    Fake.tree["ClaudeGuardMVP"]!.st_gid = gid
    expect(inspect() == nil && inspect(true) == .installation)
    Fake.full()
    expect(Handoff48.check(cli: false) && Handoff48.check(cli: true))
    Fake.tree["helper"] = nil
    expect(inspect() == nil && inspect(true) == .installation)
    Fake.tree["ClaudeGuardMVP"] = nil
    expect(inspect() == nil && inspect(true) == .installation)
}
for name in ["/", "Library", "Application Support", "ClaudeGuardMVP", "gui-meta", "gui-run", "session", "helper"] {
    Fake.reset(); Fake.tree[name]!.st_uid = 501; both(.directory)
    Fake.reset(); Fake.tree[name]!.st_mode |= 0o020; both(.directory)
    Fake.reset(); Fake.tree[name]!.st_mode = S_IFLNK | 0o755; both(.directory)
    Fake.reset(); Fake.unreadable = name; both(.directory)
    if Fake.restricted.contains(name) { continue }
    Fake.reset(); Fake.allow = name; both(.directory)
    Fake.reset(); Fake.failACL = name; both(.directory)
    Fake.reset(); Fake.replace = name; both(.directory)
    Fake.reset(); Fake.changed = name; both(.directory)
    Fake.reset(); Fake.denied = name; both(.directory)
}
for name in ["ClaudeGuardMVP", "gui-meta", "gui-run", "session", "helper"] {
    Fake.reset(); Fake.tree[name]!.st_mode |= 0o4000; both(.directory)
    Fake.reset(); Fake.tree[name]!.st_gid = name == "ClaudeGuardMVP" ? 81 : 80; both(.directory)
}
for mode: mode_t in [0o700, 0o711, 0o750, 0o775, 0o777, 0o1755, 0o2755] {
    Fake.reset(); Fake.tree["ClaudeGuardMVP"]!.st_mode = S_IFDIR | mode; both(.directory)
}
for names in [[".hidden"], ["other"], ["session.sh"], ["start-helper", "stop-helper"], ["é"]] {
    Fake.reset(); Fake.items = names; both(.installation)
}
Fake.reset(); Fake.denied = "."; both(.directory)
for index in [0, 2, 6, 11] {
    Fake.reset(); if index > 2 { Fake.full() }
    Fake.errorAt = index; both(.directory)
}
Fake.reset(); Fake.full(); Fake.items += [".hidden"]; both(.installation)
Fake.reset(); Fake.full(); Fake.items += ["account"]; both(.installation)
for name in Snapshot.expected {
    Fake.reset(); Fake.full(); Fake.items.removeAll { $0 == name }; both(.installation)
    Fake.reset(); Fake.full(); Fake.tree[name]!.st_gid = 80; both(.installation)
    Fake.reset(); Fake.full(); Fake.tree[name]!.st_nlink = 2; both(.installation)
    Fake.reset(); Fake.full(); Fake.tree[name]!.st_mode = S_IFLNK | 0o755; both(.installation)
    Fake.reset(); Fake.full(); Fake.tree[name]!.st_mode |= 0o002; both(.installation)
    Fake.reset(); Fake.full(); Fake.tree[name]!.st_uid = 501; both(.installation)
    Fake.reset(); Fake.full(); Fake.unreadable = name; both(.installation)
    if name == "account" { continue }
    Fake.reset(); Fake.full(); Fake.allow = name; both(.installation)
    Fake.reset(); Fake.full(); Fake.replace = name; both(.installation)
    Fake.reset(); Fake.full(); Fake.denied = name; both(.installation)
    Fake.reset(); Fake.full(); Fake.mismatch = name; both(.installation)
}
func replaced(_ change: () -> Void, line: UInt = #line) throws {
    let snapshot = Snapshot()
    try snapshot.inspect(cli: false)
    try Handoff48.requireFree(snapshot)
    change()
    let reservation = Handoff48.Reservation(snapshot: snapshot)
    expect(!Handoff48.check(cli: false, reservation: reservation), line: line)
}
for name in ["Library", "ClaudeGuardMVP", "session", "gui-run", "helper", "account", "session.sh"] {
    Fake.reset(); Fake.full(); try replaced { Fake.tree[name]!.st_dev += 1 }
    Fake.reset(); Fake.full(); try replaced { Fake.tree[name]!.st_ino += 1 }
    if Fake.restricted.contains(name) {
        Fake.reset(); Fake.full(); try replaced { Fake.tree[name]!.st_mode ^= 0o100 }
        Fake.reset(); Fake.full(); try replaced { Fake.tree[name]!.st_uid = 501 }
        Fake.reset(); Fake.full(); try replaced { Fake.tree[name]!.st_gid = 80 }
        Fake.reset(); Fake.full(); try replaced { Fake.unreadable = name }
    } else {
        Fake.reset(); Fake.full(); try replaced { Fake.allow = name }
    }
}
Fake.reset(); try replaced { Fake.items = [".hidden"] }
Fake.reset(); try replaced { Fake.errorAt = 2 }
Fake.reset(); Fake.full(); Fake.tree["account"]!.st_size = 0; both(.installation)
Fake.reset(); try replaced { Fake.tree["helper"]!.st_ctimespec.tv_nsec += 1 }
Fake.reset(); Fake.tree["helper"] = nil; try replaced { Fake.add("helper", 0o755) }
Fake.reset(); Fake.tree["ClaudeGuardMVP"]!.st_gid = 80
try replaced { Fake.tree["ClaudeGuardMVP"]!.st_gid = 0 }
for path in ["base/lock", "pending", "marker", "/local/mihomo.pid", "base/session/runtime.tmp", "base/session/stop.ticket"] {
    Fake.reset(); Fake.full(); Fake.present = [path]
    expect(!Handoff48.check(cli: false) && !Handoff48.check(cli: true), path)
}
Fake.reset(); Fake.full(); Fake.job = "com.claudeguard.service"
expect(!Handoff48.check(cli: false) && !Handoff48.check(cli: true))
Fake.reset(); Fake.full(); Fake.sample.output = "claude-guard-service"
expect(!Handoff48.check(cli: false) && !Handoff48.check(cli: true))
for path in ["cli", "gui", "/yaml"] {
    Fake.reset(); Fake.full(); Fake.running = path
    expect(!Handoff48.check(cli: false) && !Handoff48.check(cli: true))
}
let stage = "清理结果未确认。启动前检查未通过，尚未核验出口。请重试。"
for issue in [Issue.directory, .installation] {
    let text = Issue.message(stage, reason: issue.errorDescription)
    expect(text.contains(issue.rawValue) && text.contains("尚未核验出口") && !text.contains("/"))
    expect(text.hasPrefix("清理结果未确认。") && text.hasSuffix("请重试。"))
}
expect(Issue.message(stage, reason: "/private/sentinel") == stage)
expect(Issue.message("出口核验超时", reason: Issue.directory.rawValue) == "出口核验超时")
Fake.reset(); Fake.full(); try replaced { Fake.tree["account"]!.st_nlink = 2 }
Fake.reset(); Fake.full(); try replaced { Fake.tree["account"]!.st_size += 1 }
// Exact uid/gid/modes are synthetic. openat on any of these three always returns EACCES.
for existing in [false, true] {
    Fake.reset(); Fake.full()
    if !existing { Fake.tree["gui-run"] = nil; Fake.tree["session"] = nil }
    expect(Handoff48.check(cli: false) && Handoff48.check(cli: true))
    expect(Handoff48.check(cli: true, stopping: true))
    Fake.tree["helper"] = nil
    expect(Handoff48.check(cli: false) && !Handoff48.check(cli: true))
}
Fake.reset(); Fake.full()
Fake.add("stop.ticket", 0o644, file: true)
Fake.tree["stop.ticket"]!.st_size = 37
expect(Handoff48.stopTicket(cli: true) == Fake.nonce + "." + String(Fake.tree["stop.ticket"]!.st_ino))
Fake.swapDuringRead = true
expect(Handoff48.stopTicket(cli: true) == nil)
Fake.swapDuringRead = false
let original = Fake.tree["session"]!
for field in ["uid", "gid", "mode", "link", "unknown", "absent"] {
    Fake.tree["session"] = original
    Fake.unreadable = ""
    switch field {
    case "uid": Fake.tree["session"]!.st_uid = 501
    case "gid": Fake.tree["session"]!.st_gid = 80
    case "mode": Fake.tree["session"]!.st_mode = S_IFDIR | 0o755
    case "link": Fake.tree["session"]!.st_mode = S_IFLNK | 0o711
    case "unknown": Fake.unreadable = "session"
    default: Fake.tree["session"] = nil
    }
    expect(Handoff48.stopTicket(cli: true) == nil, field)
}
expect(Fake.handles.isEmpty && Fake.forbiddenOpens == 0)
print("Synthetic root identities: GUI, CLI, stopTicket passed, zero restricted opens")
print("Front50 passed", checks, "synthetic checks")
