import Foundation
import Darwin
import CryptoKit
import os

/// Shared by the GUI and export-only CLI. No recorder, UI or application imports.
final class Diagnostics40Publisher: @unchecked Sendable {
    typealias D = Diagnostics40
    enum Destination: Sendable {
        case directory(String)
        case noSilentBasis
        case knownPending
        #if DIAGNOSTICS40_PUBLISHER_UT
        static let silentBasis = Self.downloads
        /// Caller has established that access will not prompt.
        case downloads
        /// Metadata can be checked silently but creation would prompt.
        case downloadsMetadataOnly
        #endif
        /// Actual verification is inconclusive or a target is known unsafe.
        case unknown

        static func directory(utf8 bytes: Data) -> Self {
            guard let path = String(data: bytes, encoding: .utf8), valid(path) else { return .unknown }
            return .directory(path)
        }
    }

    enum Recorder: Sendable {
        case exportOnly
        case unavailable(D.Gap)
        case leased(run: UInt64, allocatedSeq: UInt64, inFlight: Bool, lost: Bool, gaps: Set<D.Gap>)
        /// Nonblocking, memory-only proof for the last validated event of the sealed snapshot.
        case afterSnapshot(@Sendable (_ run: UInt64, _ seq: UInt64) ->
            (watermark: D.Watermark?, gaps: Set<D.Gap>))
    }

    enum Failure: Error, Sendable {
        case empty, busy, readTimeout, deadline, unavailable, unsafe, unwritable
        case full, pending, exhausted, validation, uncertain, cleanup
    }

    struct Receipt: Sendable {
        let directory, filename: String
        let fallback: Bool
        let gaps: Set<D.Gap>
        let helperVersion: String
        var path: String { directory + "/" + filename }
        fileprivate let folderID, fileID: Identity
        fileprivate let size: Int
        fileprivate let digest: Data
        fileprivate let managed: Bool
    }

    struct Result: Sendable {
        let status: D.Status
        let receipt: Receipt?
        let failure: Failure?
        let directory: String?
        var stdout: Data { receipt.map { Data(($0.path + "\n").utf8) } ?? Data() }

        fileprivate init(_ failure: Failure, directory: String? = nil) {
            status = .unavailable
            receipt = nil
            self.failure = failure
            self.directory = directory
        }

        fileprivate init(_ receipt: Receipt, status: D.Status) {
            self.receipt = receipt
            self.status = status
            failure = nil
            directory = receipt.directory
        }
    }

    static func trustedDirectory(owner: uid_t, expected: uid_t, mode: mode_t, managed: Bool) -> Bool {
        mode & S_IFMT == S_IFDIR && owner == expected && mode & 0o022 == 0 &&
            (!managed || mode & 0o7777 == 0o700)
    }

    static func permitsACLGrant(managed: Bool, writable: Bool) -> Bool {
        !managed && !writable
    }

    private static let pending = ".ClaudeGuard-Diagnostics.pending"
    private static let suffix = "/Library/Application Support/ClaudeGuard/Diagnostics40"
    private static let readLimit: UInt64 = 2_000_000_000
    private static let totalLimit: UInt64 = 10_000_000_000

    struct Folder: Sendable {
        enum Selection: Sendable { case automaticPrivate, explicit, silent }
        typealias Verify = @Sendable (@escaping @Sendable () -> Bool) -> Bool
        let path: String
        let selection: Selection
        let verify: Verify
    }

    // Created once at acceptance. Passing the clock as well as the origin
    // keeps every stage in the same time domain, including delayed delivery.
    struct Budget: Sendable {
        private let now: @Sendable () -> UInt64
        private let began: UInt64
        private struct Recovery: Sendable {
            var folder: Folder?
            var sealed = false
            var revoked = false
            var invalidated: (@Sendable () -> Void)?
        }
        private let recovery = OSAllocatedUnfairLock(initialState: Recovery())
        var recoveryDirectory: String? { recovery.withLock { $0.folder?.path } }
        var revoked: Bool { recovery.withLock { $0.revoked } }

        fileprivate func bind(_ folder: Folder) {
            recovery.withLock { state in
                guard !state.sealed, !state.revoked, state.folder == nil, !expired else { return }
                state.folder = folder
            }
        }

        #if DIAGNOSTICS40_PUBLISHER_UT
        fileprivate func discardSilentCandidate() {
            recovery.withLock { state in
                if !state.sealed, state.folder?.selection == .silent { state.folder = nil }
            }
        }
        #endif

        // Delivery freezes the original binding. A late writer can only revoke.
        func sealRecovery(invalidated: @escaping @Sendable () -> Void) -> Folder? {
            recovery.withLock { state in
                guard !state.sealed else { return nil }
                state.sealed = true
                if state.folder != nil { state.invalidated = invalidated }
                return state.folder
            }
        }

        func revoke() {
            let notify = recovery.withLock { state -> (@Sendable () -> Void)? in
                let callback = state.invalidated
                state.revoked = true
                state.folder = nil
                state.invalidated = nil
                return callback
            }
            notify?()
        }

        #if DIAGNOSTICS40_GUI_UT
        func bindFixture(_ path: String, verify: @escaping Folder.Verify) {
            guard Diagnostics40Publisher.valid(path) else { return }
            bind(Folder(path: path, selection: .explicit, verify: verify))
        }
        #endif

        init(now: @escaping @Sendable () -> UInt64 = { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }) {
            self.now = now
            began = now()
        }
        var elapsed: UInt64 { now() &- began }
        var readExpired: Bool { elapsed >= readLimit }
        var remaining: UInt64 { totalLimit - min(totalLimit, elapsed) }
        var expired: Bool { remaining == 0 }
    }

    // One physical pair per process. Logical completion never frees a stuck job.
    private final class Slot: @unchecked Sendable {
        let lock = NSLock()
        var occupied = false
        var busy: Bool {
            guard lock.try() else { return true }
            defer { lock.unlock() }
            return occupied
        }
        func acquire() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard !occupied else { return false }
            occupied = true
            return true
        }
        func release() {
            lock.lock()
            occupied = false
            lock.unlock()
        }
    }
    private static let slot = Slot()
    static var busy: Bool { slot.busy }

    private let now: @Sendable () -> UInt64
    private let account: @Sendable () throws -> String
    private let anchor: String
    private let hook: @Sendable (Point) throws -> Void
    enum Access: Sendable { case source, lease, downloadPath, privatePath, explicitPath, directory(String), create(String) }
    #if DIAGNOSTICS40_PUBLISHER_UT
    private var audit: @Sendable (Access) -> Void = { _ in }
    #endif
    private func record(_ event: @autoclosure () -> Access) {
        #if DIAGNOSTICS40_PUBLISHER_UT
        audit(event())
        #endif
    }
    enum Point { case copying, delivering, accepted, creating, writing, renaming, renamed, verified }

    init() {
        now = { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }
        account = { try Self.home() }
        anchor = ""
        hook = { _ in }
    }

    #if DIAGNOSTICS40_PUBLISHER_UT
    init(testHome: String, clock: @escaping @Sendable () -> UInt64,
         audit: @escaping @Sendable (Access) -> Void = { _ in },
         hook: @escaping @Sendable (Point) throws -> Void = { _ in }) {
        precondition(testHome.hasPrefix("/private/tmp/") && !testHome.dropFirst(13).contains("/"))
        now = clock
        anchor = "/private/tmp"
        account = { testHome }
        self.audit = audit
        self.hook = hook
    }
    #endif

    private static func home() throws -> String {
        var entry = passwd()
        var buffer = [CChar](repeating: 0, count: 65536)
        var result: UnsafeMutablePointer<passwd>?
        let count = buffer.count
        return try buffer.withUnsafeMutableBufferPointer { storage in
            guard getpwuid_r(getuid(), &entry, storage.baseAddress!, count, &result) == 0,
                  result != nil, let dir = entry.pw_dir, let path = String(validatingUTF8: dir),
                  valid(path) else { throw Failure.unsafe }
            return path
        }
    }

    private static func valid(_ path: String) -> Bool {
        path.hasPrefix("/") && path.utf8.count < PATH_MAX &&
            !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) &&
            path.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
                .allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    /// Completion runs off the main queue. Live recorders defer their reading
    /// until the accepted segment set is sealed and decoded.
    func publish(to destination: Destination, context: D.Context, recorder: Recorder,
                 budget: Budget? = nil, completion: @escaping @Sendable (Result) -> Void) {
        let accepted = budget ?? Budget(now: now)
        guard Self.slot.acquire() else {
            DispatchQueue.global().async { completion(Result(.busy)) }
            return
        }
        Job(self, destination, context, recorder, accepted, completion).start()
    }

    /// Intended for a background queue immediately before a Finder reveal.
    func verifiedPath(_ receipt: Receipt) -> String? {
        do {
            let fs = try Storage(self, check: {})
            let dir = try fs.directory(receipt.directory, managed: receipt.managed)
            guard dir.id == receipt.folderID else { return nil }
            let file = try fs.openFile(dir, receipt.filename)
            guard file.id == receipt.fileID else { return nil }
            let bytes = try fs.verify(dir, receipt.filename, file, size: receipt.size)
            guard Data(SHA256.hash(data: bytes)) == receipt.digest else { return nil }
            try fs.recheck(dir)
            return receipt.path
        } catch { return nil }
    }

    fileprivate final class Job: @unchecked Sendable {
        let owner: Diagnostics40Publisher
        let destination: Destination
        let context: D.Context
        let recorder: Recorder
        let budget: Budget
        let completion: @Sendable (Result) -> Void
        let lock = NSLock()
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
        var segments = [D.Segment]()
        var gaps = Set<D.Gap>()
        var reading = true, committing = false, sealed = false, finished = false
        var directory: String?
        var mayHaveCommitted = false

        init(_ owner: Diagnostics40Publisher, _ destination: Destination, _ context: D.Context,
             _ recorder: Recorder, _ budget: Budget, _ completion: @escaping @Sendable (Result) -> Void) {
            self.owner = owner
            self.destination = destination
            self.context = context
            self.recorder = recorder
            self.completion = completion
            self.budget = budget
        }

        var elapsed: UInt64 { budget.elapsed }
        func start() {
            timer.schedule(deadline: .now(), repeating: .milliseconds(20))
            timer.setEventHandler { [weak self] in self?.tick() }
            timer.resume()
            DispatchQueue.global().async { self.read() }
        }

        func tick() {
            lock.lock()
            defer { lock.unlock() }
            guard !finished else { return }
            if elapsed >= totalLimit { finishLocked(nil) }
            else if elapsed >= readLimit { sealLocked() }
        }

        func sealLocked() {
            guard !sealed, !finished else { return }
            sealed = true
            if elapsed >= readLimit { gaps.insert(.timeout) }
            let copies = segments, issues = gaps
            committing = true
            DispatchQueue.global().async { self.commit(copies, issues) }
        }

        func finishLocked(_ result: Result?) {
            guard !finished else { return }
            finished = true
            timer.cancel()
            let answer = elapsed < totalLimit ? result : nil
            let value = answer ?? Result(mayHaveCommitted ? .uncertain : .deadline,
                                         directory: mayHaveCommitted ? budget.recoveryDirectory : directory)
            if !reading && !committing { slot.release() }
            DispatchQueue.global().async { self.completion(value) }
        }

        func read() {
            defer {
                lock.lock()
                reading = false
                if finished {
                    if !committing { slot.release() }
                } else { sealLocked() }
                lock.unlock()
            }
            do {
                let fs = try Storage(owner) {
                    guard self.elapsed < readLimit else { throw Failure.readTimeout }
                }
                try fs.scan { segment, gap in
                    self.lock.lock()
                    defer { self.lock.unlock() }
                    guard !self.sealed, !self.finished, self.elapsed < readLimit else { return }
                    if let segment { self.segments.append(segment) }
                    if let gap { self.gaps.insert(gap) }
                }
            } catch {
                lock.lock()
                if !sealed { gaps.insert(elapsed >= readLimit ? .timeout : .noAccess) }
                lock.unlock()
            }
        }

        func commit(_ copies: [D.Segment], _ issues: Set<D.Gap>) {
            let answer: Result
            do { answer = try makeReport(copies, issues) }
            catch {
                lock.lock()
                let failure = mayHaveCommitted ? Failure.uncertain : (error as? Failure ?? .validation)
                answer = Result(failure, directory: failure == .uncertain ? budget.recoveryDirectory : directory)
                lock.unlock()
            }
            lock.lock()
            committing = false
            if finished {
                if !reading { slot.release() }
            } else { finishLocked(answer) }
            lock.unlock()
        }

        func makeReport(_ copies: [D.Segment], _ issues: Set<D.Gap>) throws -> Result {
            let snapshot = D.Snapshot(copies, gaps: issues)
            guard snapshot.events.contains(where: { $0.kind != .drop }),
                  let latest = snapshot.events.max(by: { ($0.run, $0.seq) < ($1.run, $1.seq) }) else {
                if issues.contains(.timeout) { throw Failure.readTimeout }
                if issues.contains(.noAccess) { throw Failure.unsafe }
                throw Failure.empty
            }
            guard elapsed < totalLimit else { throw Failure.deadline }
            var issues = snapshot.gaps
            var mark: D.Watermark?
            switch recorder {
            case .exportOnly: break
            case .unavailable(let gap): issues.insert(gap == .none ? .unknown : gap)
            case let .leased(run, seq, inFlight, lost, gaps):
                issues.formUnion(gaps.subtracting([.none]))
                if inFlight { issues.insert(.incomplete) }
                if lost { issues.insert(.dropped) }
                if issues.isEmpty { mark = D.Watermark(run: run, allocatedSeq: seq) }
            case .afterSnapshot(let read):
                let input = read(latest.run, latest.seq)
                issues.formUnion(input.gaps.subtracting([.none]))
                if let candidate = input.watermark {
                    if candidate.run != latest.run || candidate.allocatedSeq != latest.seq {
                        issues.insert(.incomplete)
                    } else if issues.isEmpty {
                        mark = candidate
                    }
                }
            }
            let evidence = D.Evidence(events: snapshot.events, gaps: issues, watermark: mark)
            guard let report = D.Report(evidence, context: context) else { throw Failure.validation }
            let fs = try Storage(owner) {
                guard self.elapsed < totalLimit else { throw Failure.deadline }
            }
            return try publish(report, fs)
        }
    }
}

extension Diagnostics40Publisher {
    fileprivate struct Identity: Equatable, Sendable {
        let device: dev_t
        let inode: ino_t
        let birthSeconds, birthNanos: Int
        init(_ info: stat) {
            device = info.st_dev
            inode = info.st_ino
            birthSeconds = info.st_birthtimespec.tv_sec
            birthNanos = info.st_birthtimespec.tv_nsec
        }
    }

    fileprivate final class Handle {
        let fd: Int32
        let id: Identity
        let path: String
        let managed: Bool
        let ancestors: [Identity]
        init(_ fd: Int32, _ info: stat, path: String = "", managed: Bool = false, ancestors: [Identity] = []) {
            self.ancestors = ancestors
            self.fd = fd
            id = Identity(info)
            self.path = path
            self.managed = managed
        }
        deinit { close(fd) }
    }

    fileprivate struct Storage {
        let owner: Diagnostics40Publisher
        let home: String
        let uid: uid_t
        let check: () throws -> Void
        var root: String { home + suffix }
        var lease: String { root + "/ExportLease" }
        var exports: String { owner.record(.privatePath); return root + "/Exports" }
        #if DIAGNOSTICS40_PUBLISHER_UT
        var downloads: String { owner.record(.downloadPath); return home + "/Downloads" }
        #endif

        init(_ owner: Diagnostics40Publisher, boundHome: String? = nil, check: @escaping () throws -> Void) throws {
            self.owner = owner
            self.check = check
            try check()
            uid = getuid()
            guard uid != 0, uid == geteuid() else { throw Failure.unsafe }
            home = try boundHome ?? owner.account()
            guard valid(home) else { throw Failure.unsafe }
        }

        func metadata(_ fd: Int32) throws -> stat {
            try check()
            var info = stat()
            guard fstat(fd, &info) == 0 else { throw Failure.unsafe }
            return info
        }

        func named(_ parent: Handle, _ name: String) throws -> stat? {
            try check()
            var info = stat()
            if fstatat(parent.fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 { return info }
            guard errno == ENOENT else { throw Failure.unsafe }
            return nil
        }

        // macOS reports ENOENT for no extended ACL. Deny entries (e.g. the
        // home directory's delete denial) do not confer access.
        func acl(_ fd: Int32, managed: Bool) throws {
            try check()
            guard let list = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
                guard errno == ENOENT else { throw Failure.unsafe }
                return
            }
            defer { acl_free(UnsafeMutableRawPointer(list)) }
            var entry: acl_entry_t?
            var index = ACL_FIRST_ENTRY.rawValue
            while true {
                errno = 0
                if acl_get_entry(list, index, &entry) != 0 {
                    guard errno == EINVAL || errno == ENOENT else { throw Failure.unsafe }
                    return
                }
                index = ACL_NEXT_ENTRY.rawValue
                var tag = ACL_UNDEFINED_TAG
                guard let entry, acl_get_tag_type(entry, &tag) == 0 else { throw Failure.unsafe }
                if tag == ACL_EXTENDED_DENY { continue }
                var permissions: acl_permset_t?
                guard tag == ACL_EXTENDED_ALLOW, acl_get_permset(entry, &permissions) == 0 else {
                    throw Failure.unsafe
                }
                let rights = [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD,
                              ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER]
                let writable = rights.contains { acl_get_perm_np(permissions, $0) != 0 }
                guard permitsACLGrant(managed: managed, writable: writable) else { throw Failure.unsafe }
            }
        }

        func directory(_ path: String, managed: Bool = false, createUnder expectedRoot: Handle? = nil,
                       excluding reserved: Identity? = nil, matching chain: [Identity]? = nil) throws -> Handle {
            owner.record(.directory(path))
            guard valid(path), path.hasPrefix(owner.anchor + "/") else { throw Failure.unsafe }
            let anchor = owner.anchor
            try check()
            let base = open(anchor.isEmpty ? "/" : anchor, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard base >= 0 else { throw Failure.unsafe }
            var current: Handle
            do {
                let info = try metadata(base)
                guard info.st_uid == 0, anchor.isEmpty ? info.st_mode & 0o022 == 0 : info.st_mode & 0o1000 != 0
                else { throw Failure.unsafe }
                try acl(base, managed: false)
                current = Handle(base, info, path: anchor)
            } catch { close(base); throw error }

            if let chain {
                guard chain.first == current.id,
                      chain.count == path.dropFirst(anchor.count + 1).split(separator: "/").count + 1
                else { throw Failure.unsafe }
            }
            var userChain = false
            for component in path.dropFirst(anchor.count + 1).split(separator: "/") {
                let name = String(component)
                let next = current.path + "/" + name
                let final = next == path
                if final, let expectedRoot {
                    guard current.path == root, current.id == expectedRoot.id,
                          current.ancestors == expectedRoot.ancestors,
                          name == "ExportLease" || name == "Exports" else { throw Failure.unsafe }
                }
                var before = try named(current, name)
                if before == nil, final && expectedRoot != nil {
                    try check()
                    if mkdirat(current.fd, name, 0o700) != 0 && errno != EEXIST {
                        throw Self.writeError(errno)
                    }
                    before = try named(current, name)
                }
                guard let before else { throw Failure.unavailable }
                if let chain, Identity(before) != chain[current.ancestors.count + 1] { throw Failure.unsafe }
                if chain != nil, final, before.st_mode & 0o700 != 0o700 { throw Failure.unsafe }
                userChain = userChain || before.st_uid == uid || next == home || final
                let restricted = next == root || next.hasPrefix(root + "/") || (final && managed)
                guard trustedDirectory(owner: before.st_uid, expected: userChain ? uid : 0,
                                       mode: before.st_mode, managed: restricted) else { throw Failure.unsafe }
                try check()
                let fd = openat(current.fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard fd >= 0 else { throw Failure.unsafe }
                do {
                    let info = try metadata(fd)
                    guard Identity(info) == Identity(before), info.st_uid == before.st_uid,
                          info.st_mode == before.st_mode else { throw Failure.unsafe }
                    try check()
                    var fs = statfs()
                    guard fstatfs(fd, &fs) == 0, fs.f_flags & UInt32(MNT_LOCAL) != 0 else { throw Failure.unsafe }
                    try acl(fd, managed: restricted)
                    if chain != nil {
                        guard let currentName = try named(current, name), Identity(currentName) == Identity(info),
                              currentName.st_mode == info.st_mode, currentName.st_uid == info.st_uid
                        else { throw Failure.unsafe }
                    }
                    // Reject aliases of the managed tree before descending into a child.
                    guard Identity(info) != reserved else { throw Failure.unsafe }
                    current = Handle(fd, info, path: next, managed: restricted,
                                     ancestors: current.ancestors + [current.id])
                } catch { close(fd); throw error }
            }
            return current
        }

        // Capture values only. No open handle, export job or receipt is needed
        // during recovery, and no account lookup or other destination is used.
        func binding(_ dir: Handle, _ selection: Folder.Selection) -> Folder {
            let path = dir.path, managed = dir.managed, chain = dir.ancestors + [dir.id]
            return Folder(path: path, selection: selection) { [owner, home, uid] allowed in
                do {
                    let storage = try Storage(owner, boundHome: home) {
                        guard allowed() else { throw Failure.deadline }
                    }
                    guard storage.uid == uid else { return false }
                    let opened = try storage.directory(path, managed: managed, matching: chain)
                    try storage.recheck(opened, matching: chain)
                    return allowed()
                } catch { return false }
            }
        }

        func recheck(_ dir: Handle, matching chain: [Identity]? = nil) throws {
            let fresh: Handle
            do { fresh = try directory(dir.path, managed: dir.managed, matching: chain) }
            catch Failure.unavailable { throw Failure.unsafe }
            guard fresh.id == dir.id, fresh.ancestors == dir.ancestors else { throw Failure.unsafe }
        }

        func regular(_ info: stat) throws {
            guard info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1, info.st_uid == uid,
                  info.st_mode & 0o7777 == 0o600 else { throw Failure.unsafe }
        }

        func openFile(_ dir: Handle, _ name: String) throws -> Handle {
            guard let before = try named(dir, name) else { throw Failure.unavailable }
            try regular(before)
            try check()
            let fd = openat(dir.fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { throw Failure.unsafe }
            do {
                let info = try metadata(fd)
                try regular(info)
                guard Identity(before) == Identity(info) else { throw Failure.unsafe }
                try acl(fd, managed: true)
                return Handle(fd, info)
            } catch { close(fd); throw error }
        }

        func inspect(_ dir: Handle, _ name: String, _ file: Handle) throws -> stat {
            let info = try metadata(file.fd)
            try regular(info)
            try acl(file.fd, managed: true)
            guard let link = try named(dir, name), Identity(link) == file.id, Identity(info) == file.id,
                  link.st_size == info.st_size else { throw Failure.unsafe }
            try regular(link)
            return info
        }

        func verify(_ dir: Handle, _ name: String, _ file: Handle, size: Int) throws -> Data {
            let before = try inspect(dir, name, file)
            guard size >= 0, size <= 524288, before.st_size == size else { throw Failure.validation }
            var data = Data(count: size)
            try data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
                var offset = 0
                while offset < size {
                    try check()
                    let n = pread(file.fd, buffer.baseAddress!.advanced(by: offset), size - offset, off_t(offset))
                    guard n > 0 else { throw Failure.validation }
                    offset += n
                }
            }
            let after = try inspect(dir, name, file)
            guard before.st_size == after.st_size,
                  before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
                  before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
                  before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
                  before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else { throw Failure.validation }
            return data
        }

        static func writeError(_ code: Int32) -> Failure {
            switch code {
            case ENOSPC, EDQUOT: return .full
            case EACCES, EPERM, EROFS: return .unwritable
            case EEXIST: return .pending
            default: return .validation
            }
        }
    }
}

private extension Diagnostics40Publisher.Storage {
    typealias P = Diagnostics40Publisher
    typealias D = Diagnostics40
    typealias Handle = P.Handle
    typealias Failure = P.Failure

    struct Locked {
        let slot: Int
        let name: String
        let file: Handle
        let size: Int
    }

    struct SourceView {
        let source: D.Source
        let dir: Handle
        let names: Set<String>
        let files: [Locked]
    }

    func explicitTarget(_ path: String, rootHandle: Handle) throws -> Handle {
        guard P.valid(path) else { throw Failure.unsafe }
        let fold: (String) -> String = {
            $0.precomposedStringWithCompatibilityMapping.folding(options: [.caseInsensitive, .widthInsensitive],
                                                                locale: Locale(identifier: "en_US_POSIX"))
        }
        let normalized = fold(path), reserved = fold(root)
        let direct = path.hasSuffix("/Exports") && path.dropLast("/Exports".count).utf8.elementsEqual(root.utf8)
        if !direct && (normalized == reserved || normalized.hasPrefix(reserved + "/")) { throw Failure.unsafe }
        owner.record(.explicitPath)
        let dir = try directory(path, managed: direct, excluding: direct ? nil : rootHandle.id)
        if direct {
            guard dir.ancestors == rootHandle.ancestors + [rootHandle.id],
                  let entry = try named(rootHandle, "Exports"), P.Identity(entry) == dir.id else { throw Failure.unsafe }
        }
        try recheck(rootHandle)
        return dir
    }

    func checkLease(_ handle: Handle, rootHandle: Handle) throws {
        try recheck(rootHandle)
        try recheck(handle)
        guard handle.ancestors == rootHandle.ancestors + [rootHandle.id],
              try inventory(handle).isEmpty else { throw Failure.unsafe }
    }

    func inventory(_ dir: Handle) throws -> Set<String> {
        try check()
        let fd = openat(dir.fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Failure.unsafe }
        do { try check() } catch { close(fd); throw error }
        guard let stream = fdopendir(fd) else { close(fd); throw Failure.unsafe }
        defer { closedir(stream) }
        var names = Set<String>()
        while true {
            try check()
            errno = 0
            guard let entry = readdir(stream) else {
                guard errno == 0 else { throw Failure.unsafe }
                return names
            }
            let name = withUnsafeBytes(of: entry.pointee.d_name) {
                String(decoding: $0.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
            }
            if name == "." || name == ".." { continue }
            guard (0..<4).contains(where: { name == "segment-\($0).jsonl" }) else { throw Failure.unsafe }
            names.insert(name)
        }
    }

    func scan(_ accept: (D.Segment?, D.Gap?) -> Void) throws {
        owner.record(.source)
        var views = [SourceView]()
        for src in D.Source.allCases {
            do {
                let dir = try directory(root + "/" + src.rawValue, managed: true)
                let names = try inventory(dir)
                var files = [Locked]()
                for slot in 0..<4 {
                    let name = "segment-\(slot).jsonl"
                    guard names.contains(name) else { continue }
                    do {
                        let file = try openFile(dir, name)
                        try check()
                        guard flock(file.fd, LOCK_SH | LOCK_NB) == 0 else {
                            accept(nil, .busy)
                            continue
                        }
                        let info = try inspect(dir, name, file)
                        guard (1...262144).contains(info.st_size) else { accept(nil, .invalid); continue }
                        files.append(Locked(slot: slot, name: name, file: file, size: Int(info.st_size)))
                    } catch Failure.readTimeout { throw Failure.readTimeout }
                    catch { accept(nil, .noAccess) }
                }
                views.append(SourceView(source: src, dir: dir, names: names, files: files))
            } catch Failure.readTimeout { throw Failure.readTimeout }
            catch Failure.unavailable { accept(nil, .sourceMissing) }
            catch { accept(nil, .noAccess) }
        }

        // Retain all shared locks through the copy. No root lease, no writes.
        defer { withExtendedLifetime(views) {} }
        for view in views {
            do {
                try recheck(view.dir)
                guard try inventory(view.dir) == view.names else { throw Failure.unsafe }
                for item in view.files {
                    do {
                        try owner.hook(.copying)
                        let data = try verify(view.dir, item.name, item.file, size: item.size)
                        guard let lf = data.firstIndex(of: 10),
                              let h = D.Header.decode(data[...lf]), h.src == view.source, h.slot == item.slot
                        else { accept(nil, .invalid); continue }
                        try check()
                        guard flock(item.file.fd, LOCK_SH | LOCK_NB) == 0 else { throw Failure.busy }
                        try recheck(view.dir)
                        guard try inventory(view.dir) == view.names,
                              try inspect(view.dir, item.name, item.file).st_size == item.size
                        else { throw Failure.unsafe }
                        try owner.hook(.delivering)
                        accept(D.Segment(source: view.source, slot: item.slot, bytes: data), nil)
                        try owner.hook(.accepted)
                    } catch Failure.readTimeout { throw Failure.readTimeout }
                    catch { accept(nil, .invalid) }
                }
            } catch Failure.readTimeout { throw Failure.readTimeout }
            catch { accept(nil, .invalid) }
        }
        // A new slot could appear in an earlier source while a later one
        // was copied. Preserve the locked copies and disclose the gap.
        for view in views {
            do {
                try recheck(view.dir)
                if try inventory(view.dir) != view.names { accept(nil, .incomplete) }
            } catch Failure.readTimeout { throw Failure.readTimeout }
            catch { accept(nil, .invalid) }
        }
    }

    func recheckSelected(_ dir: Handle, _ budget: P.Budget) throws {
        do { try recheck(dir) }
        catch Failure.deadline { throw Failure.deadline }
        catch {
            budget.revoke()
            throw error
        }
    }

    func create(_ dir: Handle, lease: Handle, rootHandle: Handle, budget: P.Budget) throws -> Handle {
        try recheckSelected(dir, budget)
        guard try named(dir, P.pending) == nil else { throw Failure.pending }
        guard try metadata(dir.fd).st_mode & 0o200 != 0 else { throw Failure.unwritable }
        #if DIAGNOSTICS40_PUBLISHER_UT
        if budget.recoveryDirectory == nil { budget.bind(binding(dir, .silent)) }
        #endif
        try owner.hook(.creating)
        try checkLease(lease, rootHandle: rootHandle)
        try recheckSelected(dir, budget)
        owner.record(.create(dir.path))
        try check()
        let fd = openat(dir.fd, P.pending, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw Self.writeError(errno) }
        do {
            let info = try metadata(fd)
            return Handle(fd, info)
        } catch {
            close(fd)
            throw Failure.cleanup
        }
    }

    func writeBytes(_ bytes: Data, _ file: Handle) throws {
        try owner.hook(.writing)
        try bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                try check()
                let n = write(file.fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                guard n > 0 else { throw Self.writeError(errno) }
                offset += n
            }
        }
        try check()
        guard fsync(file.fd) == 0 else { throw Self.writeError(errno) }
    }

    func cleanup(_ dir: Handle, _ file: Handle, budget: P.Budget) throws {
        try recheckSelected(dir, budget)
        _ = try inspect(dir, P.pending, file)
        try check()
        guard unlinkat(dir.fd, P.pending, 0) == 0 else { throw Failure.cleanup }
    }
}

private extension Diagnostics40Publisher.Job {
    typealias P = Diagnostics40Publisher
    typealias D = Diagnostics40
    typealias Storage = P.Storage
    typealias Handle = P.Handle
    typealias Failure = P.Failure

    func location(_ path: String) {
        lock.lock()
        directory = path
        lock.unlock()
    }

    func publish(_ report: D.Report, _ fs: Storage) throws -> P.Result {
        if case .unknown = destination { throw Failure.unsafe }
        if case .knownPending = destination { throw Failure.pending }
        let root = try fs.directory(fs.root, managed: true)
        let explicit: Handle?
        if case .directory(let path) = destination {
            location(path)
            let checked = try fs.explicitTarget(path, rootHandle: root)
            budget.bind(fs.binding(checked, .explicit))
            explicit = checked
        } else { explicit = nil }

        owner.record(.lease)
        let lease = try fs.directory(fs.lease, managed: true, createUnder: root)
        try fs.check()
        guard flock(lease.fd, LOCK_EX | LOCK_NB) == 0 else {
            throw errno == EWOULDBLOCK ? Failure.busy : Failure.unsafe
        }
        defer { withExtendedLifetime(lease) {} }
        try fs.checkLease(lease, rootHandle: root)

        func privateTarget() throws -> Handle {
            try fs.checkLease(lease, rootHandle: root)
            let path = fs.exports
            location(path)
            let dir = try fs.directory(path, managed: true, createUnder: root)
            guard dir.ancestors == root.ancestors + [root.id] else { throw Failure.unsafe }
            budget.bind(fs.binding(dir, .automaticPrivate))
            return dir
        }

        let target: Handle
        let file: Handle
        let fallback: Bool
        switch destination {
        case .directory:
            guard let explicit else { throw Failure.unsafe }
            target = explicit
            file = try fs.create(target, lease: lease, rootHandle: root, budget: budget)
            fallback = false
        case .noSilentBasis:
            target = try privateTarget()
            file = try fs.create(target, lease: lease, rootHandle: root, budget: budget)
            fallback = true
        #if DIAGNOSTICS40_PUBLISHER_UT
        case .downloads, .downloadsMetadataOnly:
            let path = fs.downloads
            location(path)
            do {
                let downloads = try fs.directory(path, excluding: root.id)
                if case .downloadsMetadataOnly = destination {
                    guard try fs.named(downloads, P.pending) == nil else { throw Failure.pending }
                    try fs.recheck(downloads)
                    throw Failure.unavailable
                }
                // The synthetic metadata-only candidate was never selected.
                file = try fs.create(downloads, lease: lease, rootHandle: root, budget: budget)
                target = downloads
                fallback = false
            } catch Failure.unavailable, Failure.unwritable {
                budget.discardSilentCandidate()
                target = try privateTarget()
                file = try fs.create(target, lease: lease, rootHandle: root, budget: budget)
                fallback = true
            }
        #endif
        case .unknown, .knownPending: throw Failure.unsafe
        }

        do {
            _ = try fs.inspect(target, P.pending, file)
            try fs.writeBytes(report.bytes, file)
            let digest = Data(SHA256.hash(data: report.bytes))
            let stamp = context.generatedUTC.prefix(19).filter { $0 != "-" && $0 != ":" }
            let base = "ClaudeGuard-Diagnostics-" + stamp + "Z-build" + String(report.exporter.build)
            for index in 0...999 {
                let suffix = index == 0 ? "" : String(format: "-%03d", index)
                let name = base + suffix + ".txt"
                try owner.hook(.renaming)
                try fs.checkLease(lease, rootHandle: root)
                try fs.recheckSelected(target, budget)
                let bytes = try fs.verify(target, P.pending, file, size: report.bytes.count)
                guard bytes == report.bytes, Data(SHA256.hash(data: bytes)) == digest else {
                    throw Failure.validation
                }
                lock.lock()
                guard !finished, elapsed < P.totalLimit else { lock.unlock(); throw Failure.deadline }
                mayHaveCommitted = true
                lock.unlock()
                if renameatx_np(target.fd, P.pending, target.fd, name, UInt32(RENAME_EXCL)) != 0 {
                    let code = errno
                    // Only definite non-commit errors permit cleanup or another name.
                    guard [EEXIST, ENOSPC, EDQUOT, EROFS, EACCES, EPERM].contains(code)
                    else { throw Failure.uncertain }
                    lock.lock()
                    mayHaveCommitted = false
                    lock.unlock()
                    if code == EEXIST { continue }
                    throw Storage.writeError(code)
                }
                try owner.hook(.renamed)
                let final = try fs.verify(target, name, file, size: report.bytes.count)
                try fs.recheckSelected(target, budget)
                try fs.checkLease(lease, rootHandle: root)
                let status = D.Report.status(report, verifiedFile: final)
                guard status != .unavailable, Data(SHA256.hash(data: final)) == digest else {
                    throw Failure.uncertain
                }
                let receipt = P.Receipt(directory: target.path, filename: name, fallback: fallback,
                                        gaps: report.gaps, helperVersion: report.helperVersion,
                                        folderID: target.id, fileID: file.id, size: final.count,
                                        digest: digest, managed: target.managed)
                try owner.hook(.verified)
                try fs.recheckSelected(target, budget)
                try fs.checkLease(lease, rootHandle: root)
                return P.Result(receipt, status: status)
            }
            throw Failure.exhausted
        } catch {
            // A lost lease or changed file need not invalidate the directory.
            // Never suggest a replacement directory at the original path.
            if (error as? Failure) == .unsafe && !budget.revoked {
                do { try fs.recheck(target) }
                catch { budget.revoke() }
            }
            if !mayHaveCommitted {
                do { try fs.cleanup(target, file, budget: budget) }
                catch { throw Failure.cleanup }
            }
            throw error
        }
    }
}
