import Foundation
import Darwin

/// Keep one instance alive for the lifetime of a normal GUI/CLI process.
/// The caller supplies the existing environment values and a continuous clock.
final class Diagnostics40Recorder: @unchecked Sendable {
    typealias D = Diagnostics40
    typealias Source = D.Source
    typealias Event = D.Event
    typealias Gap = D.Gap

    struct Clock: Sendable {
        let nanoseconds: @Sendable () -> UInt64
        let utc: @Sendable () -> String
    }

    struct Context: Sendable {
        let client: D.Client
        let os: String?
        let arch: D.Arch
        let clock: Clock
    }

    struct Action: Sendable {
        // A recorder acquires at most one run. Its identity is stable even
        // before recovery has determined the numeric run.
        let op: UInt64
        fileprivate let owner: Owner
    }

    fileprivate final class Owner: Sendable {}
    private let owner = Owner()

    enum DispatchKind: Sendable {
        case start, stop, validate, coreState
        var source: Source { self == .start || self == .stop ? .helper : .mihomo }
        var kind: D.Kind {
            switch self {
            case .start: return .start
            case .stop: return .stop
            case .validate: return .validate
            case .coreState: return .coreState
            }
        }
    }

    struct Call: Sendable {
        let action: Action
        let kind: DispatchKind
        fileprivate let seq: UInt64
        fileprivate let site: D.Site46?
        fileprivate let generation: UInt64?
    }

    /// Passing this proof requires auditing every dispatch point, including
    /// refreshes and asynchronous work. Never infer it from absent events.
    enum Coverage: Sendable { case unknown, allBranchesObserved }

    struct Observation: Sendable {
        let kind: D.Kind
        let phase: D.Phase
        let result: D.Outcome
        var reason: D.Reason = .none
        var elapsedMs: UInt32?
        var code: UInt8?
        var family: D.Family?
        var target: UInt8?
        var tun: D.Tun?
        var route: D.Route?
        var probe: D.Probe?
        var parse: D.Parse?
        var role: D.Role?
        var gap: Gap = .none
    }

    struct Reading: Sendable {
        let watermark: D.Watermark?
        let gaps: Set<Gap>
    }

    struct Buffer {
        private(set) var rows: [Event] = []
        /// Returns the evicted item, including a rejected incoming ordinary item.
        mutating func push(_ row: Event) -> Event? {
            var lost: Event?
            if rows.count == 128 || (!row.critical && rows.count >= 96 &&
                rows.lazy.filter({ !$0.critical }).count >= 96) {
                if let index = rows.firstIndex(where: { !$0.critical }) {
                    lost = rows.remove(at: index)
                } else if row.critical {
                    lost = rows.removeFirst()
                } else { return row }
            }
            rows.append(row)
            return lost
        }
        mutating func pop() -> Event? { rows.isEmpty ? nil : rows.removeFirst() }
    }

    private struct Usage {
        var helper: D.Use = .unused
        var core: D.Use = .unused
        var pending = [UInt64: DispatchKind]()

        mutating func uncertain() {
            if helper != .used { helper = .unknown }
            if core != .used { core = .unknown }
        }

        mutating func include(_ action: Usage) {
            func merge(_ a: D.Use, _ b: D.Use) -> D.Use {
                if a == .used || b == .used { return .used }
                return a == .unknown || b == .unknown ? .unknown : .unused
            }
            helper = merge(helper, action.helper)
            core = merge(core, action.core)
        }
    }

    /// Atomic counters are independent of the try-lock. No allocation or dispatch
    /// backlog is needed when producers collide. Values saturate at UInt32.max.
    private final class Counter: @unchecked Sendable {
        private let pointer = UnsafeMutablePointer<Int64>.allocate(capacity: 1)
        init() { pointer.initialize(to: 0) }
        deinit { pointer.deinitialize(count: 1); pointer.deallocate() }
        var value: Int64 { OSAtomicAdd64Barrier(0, pointer) }
        func setOnce(_ n: Int64) -> Bool { OSAtomicCompareAndSwap64Barrier(0, n, pointer) }
        func add(_ count: UInt32 = 1) {
            while true {
                let old = value
                let next = min(old + Int64(count), Int64(UInt32.max))
                if old == next || OSAtomicCompareAndSwap64Barrier(old, next, pointer) { return }
            }
        }
        func take() -> UInt32 {
            while true {
                let old = value
                if OSAtomicCompareAndSwap64Barrier(old, 0, pointer) { return UInt32(old) }
            }
        }
    }

    private let context: Context
    private let queue = DispatchQueue(label: "ClaudeGuard.Diagnostics40.writer", qos: .utility)
    private let wake: DispatchSourceUserDataOr
    private let timer: DispatchSourceTimer
    private let lock = NSLock()
    private let losses = Dictionary(uniqueKeysWithValues: Source.allCases.map { ($0, Counter()) })
    private let exitRequest = Counter()
    private var store: Store? // writer queue only
    private var nextSource = 0
    private var run: UInt64 = 0
    private let epoch: UInt64
    private let openedUTC: String
    private var seq: UInt64 = 1 // reserved for runOpen
    private var op: UInt64 = 1
    private var buffers = [Source: Buffer]()
    private var actions = [UInt64: Usage]()
    private var summary = Usage()
    private var gaps = Set<Gap>()
    private var writing = false
    private var hasLocal = false
    private var finished = false
    private var lastTime: UInt64 = 0
    static let flushInterval = DispatchTimeInterval.seconds(1)

    private init(_ context: Context) {
        self.context = context
        epoch = context.clock.nanoseconds()
        lastTime = epoch
        openedUTC = context.clock.utc()
        wake = DispatchSource.makeUserDataOrSource(queue: queue)
        timer = DispatchSource.makeTimerSource(queue: queue)
    }

    static func start(_ context: Context) -> Diagnostics40Recorder {
        let recorder = Diagnostics40Recorder(context)
        recorder.activate { [weak recorder] in
            try Store.account { [weak recorder] in recorder?.withinBudget() == true }
        }
        return recorder
    }

    #if DIAGNOSTICS40_RECORDER_TEST
    private var didDrain: (@Sendable () -> Void)?
    enum WriterPoint: Sendable { case opening, opened, bound, write, sync }
    private var testPoint: (@Sendable (WriterPoint) -> Void)?
    #endif

    private func activate(periodic: Bool = true, _ factory: @escaping @Sendable () throws -> Store) {
        wake.setEventHandler { [weak self] in
            self?.flush()
            #if DIAGNOSTICS40_RECORDER_TEST
            self?.didDrain?()
            #endif
        }
        if periodic {
            timer.setEventHandler { [weak self] in self?.flush() }
            timer.schedule(deadline: .now() + Self.flushInterval, repeating: Self.flushInterval, leeway: .nanoseconds(0))
        }
        wake.activate()
        timer.activate()
        queue.async { [self] in open(factory) }
    }

    private func open(_ factory: () throws -> Store) {
        do {
            guard withinBudget() else { throw Failure(.timeout) }
            let disk = try factory()
            guard withinBudget() else { throw Failure(.timeout) }
            store = disk
            var first = Event(os: context.os, arch: context.arch, src: .guard, client: context.client,
                              segment: 1, run: disk.run, op: 1, seq: 1, utc: openedUTC,
                              monoMs: 0, kind: .runOpen, phase: .begin, result: .ok)
            guard first.encoded() != nil else { throw Failure(.invalid) }
            try disk.append(&first, allowed: withinBudget)
            lock.lock()
            run = disk.run
            gaps.formUnion(disk.recoveryGaps)
            if context.os == nil || context.arch == .unknown { gaps.insert(.unknown) }
            lock.unlock()
            #if DIAGNOSTICS40_RECORDER_TEST
            testPoint?(.bound)
            #endif
            // Always schedule a turn after publishing the run. In particular,
            // an ordinary action may have finished without any critical wake.
            wake.or(data: 1)
        } catch {
            lock.lock()
            finished = true
            gaps.insert((error as? Failure)?.gap ?? .writeFailed)
            if seq > 1 { gaps.insert(.dropped) }
            buffers.removeAll()
            actions.removeAll()
            lock.unlock()
            timer.cancel()
        }
    }

    private func mark(_ error: Error) {
        lock.lock()
        gaps.insert((error as? Failure)?.gap ?? .writeFailed)
        lock.unlock()
    }

    // All producers fail closed on contention or unavailable identity.
    private func enter(_ source: Source) -> Bool {
        guard lock.try() else { losses[source]?.add(); return false }
        guard exitRequest.value == 0, !finished else {
            losses[source]?.add()
            lock.unlock()
            return false
        }
        return true
    }

    @discardableResult
    private func enqueue(_ observation: Observation, op: UInt64, source: Source = .guard,
                         use: Usage? = nil, version: String? = nil, count: UInt32 = 0,
                         evidence44: D.Evidence44? = nil, generation: UInt64? = nil,
                         site: D.Site46? = nil, request: UInt64? = nil,
                         returned: D.Return46? = nil, process: D.Match46? = nil,
                         interface: D.Match46? = nil) -> UInt64? {
        guard seq < .max else { gaps.insert(.invalid); finished = true; return nil }
        seq += 1
        let now = context.clock.nanoseconds()
        if now < lastTime { gaps.insert(.clock) }
        lastTime = now
        let o = observation
        let row = Event(os: context.os, helperVersion: version, arch: context.arch, src: source,
                        client: context.client, segment: .max, run: run == 0 ? .max : run, op: op, seq: seq,
                        utc: context.clock.utc(), monoMs: now >= epoch ? (now - epoch) / 1_000_000 : 0,
                        elapsedMs: o.elapsedMs, code: o.code, kind: o.kind, phase: o.phase,
                        result: o.result, reason: o.reason, family: o.family, target: o.target,
                        tun: o.tun, route: o.route, probe: o.probe, parse: o.parse, role: o.role,
                        gap: o.gap, count: count, helperUse: use?.helper ?? .unknown, coreUse: use?.core ?? .unknown,
                        evidence44: evidence44, generation: generation,
                        request46: site == nil ? nil : (request ?? seq), site46: site,
                        process46: process, interface46: interface, returned46: returned)
        // Validate against the widest segment before admission, then bind the real
        // segment under the writer lease. Never enqueue unvalidated strings.
        guard row.encoded() != nil else {
            gaps.insert(.invalid)
            if count == 0 { losses[source]?.add() }
            return nil
        }
        if o.gap != .none { gaps.insert(o.gap) }
        if (o.result == .unknown && o.kind != .drop) || o.reason == .unknown { gaps.insert(.unknown) }
        if source == .helper && o.phase == .result && o.kind != .drop && version == nil {
            gaps.insert(.sourceMissing)
        }
        if let lost = buffers[source, default: Buffer()].push(row) {
            gaps.insert(.dropped)
            losses[source]?.add(lost.kind == .drop ? lost.count : 1)
            if lost.seq == row.seq { return nil }
        }
        // Internal drop/end items are already being drained. A failed drop
        // must not schedule itself in a tight loop.
        if row.critical && row.kind != .drop && row.kind != .runEnd { wake.or(data: 1) }
        return seq
    }

    func begin() -> Action? {
        guard enter(.guard) else { return nil }
        defer { lock.unlock() }
        guard op < .max, actions.count < 384 else { losses[.guard]?.add(); return nil }
        op += 1
        guard enqueue(.init(kind: .attempt, phase: .begin, result: .ok), op: op) != nil else { return nil }
        actions[op] = Usage()
        return Action(op: op, owner: owner)
    }

    private func known(_ action: Action, _ source: Source) -> Bool {
        guard action.owner === owner, actions[action.op] != nil else {
            losses[source]?.add()
            gaps.insert(.incomplete)
            return false
        }
        return true
    }

    /// For structured observations that cannot be classified or attributed.
    /// No raw data is accepted, even transiently.
    func discard(_ source: Source) { losses[source]?.add() }

    func observe(_ action: Action, _ observation: Observation) {
        guard enter(.guard) else { return }
        defer { lock.unlock() }
        guard known(action, .guard) else { return }
        // Only begin()/finish() own the attempt envelope. The guard may explain its decision.
        guard ![.drop, .runOpen, .runEnd].contains(observation.kind),
              observation.kind != .attempt || observation.phase == .decision else {
            losses[.guard]?.add()
            return
        }
        enqueue(observation, op: action.op)
    }

    // Caller emits transitions, anomalies and stop observations only. Keep these
    // on the existing buffered path, without extra syncs or a second operation.
    func observe44(_ action: Action, _ evidence: D.Evidence44, generation: UInt64) {
        guard let build = D.Release.current?.build, D.Release.supportsEvidence44(build), context.client == .gui, enter(.guard) else { return }
        defer { lock.unlock() }
        guard known(action, .guard) else { return }
        enqueue(.init(kind: .evidence44, phase: .result, result: evidence.outcome),
                op: action.op, evidence44: evidence, generation: generation)
    }

    func dispatch(_ action: Action, _ kind: DispatchKind,
                  site: D.Site46? = nil, generation: UInt64? = nil,
                  process: D.Match46? = nil, interface: D.Match46? = nil) -> Call? {
        guard enter(kind.source) else { return nil }
        defer { lock.unlock() }
        guard known(action, kind.source) else { return nil }
        if kind.source == .helper { actions[action.op]?.helper = .used }
        else { actions[action.op]?.core = .used }
        guard let pending = actions[action.op]?.pending, pending.count < 128 else {
            losses[kind.source]?.add()
            return nil
        }
        if pending.values.contains(kind) { gaps.insert(.incomplete) }
        guard let id = enqueue(.init(kind: kind.kind, phase: .begin, result: .ok),
                               op: action.op, source: kind.source, generation: generation, site: site,
                               process: process, interface: interface) else { return nil }
        actions[action.op]?.pending[id] = kind
        return Call(action: action, kind: kind, seq: id, site: site, generation: generation)
    }

    func returned(_ call: Call, result: D.Outcome, code: UInt8? = nil,
                  elapsedMs: UInt32? = nil, helperVersion: String? = nil, gap: Gap = .none,
                  classification: D.Return46? = nil, process: D.Match46? = nil,
                  interface: D.Match46? = nil) {
        let source = call.kind.source
        guard enter(source) else { return }
        defer { lock.unlock() }
        guard known(call.action, source),
              actions[call.action.op]?.pending.removeValue(forKey: call.seq) == call.kind else {
            gaps.insert(.incomplete)
            return
        }
        enqueue(.init(kind: call.kind.kind, phase: .result, result: result,
                      elapsedMs: elapsedMs, code: code, gap: gap),
                op: call.action.op, source: source, version: helperVersion,
                generation: call.generation, site: call.site, request: call.seq,
                returned: classification, process: process, interface: interface)
    }

    private var uncertain: Bool {
        !gaps.isDisjoint(with: [.dropped, .invalid, .writeFailed, .busy, .incomplete, .noAccess])
            || losses.values.contains { $0.value != 0 }
    }

    func finish(_ action: Action, result: D.Outcome, coverage: Coverage = .unknown) {
        guard enter(.guard) else { return }
        defer { lock.unlock() }
        guard known(action, .guard), var usage = actions.removeValue(forKey: action.op) else { return }
        if !usage.pending.isEmpty { gaps.insert(.incomplete) }
        if coverage != .allBranchesObserved || uncertain || result == .unknown { usage.uncertain() }
        if usage.helper == .unused && usage.core == .unused { hasLocal = true }
        if usage.helper == .unknown || usage.core == .unknown { gaps.insert(.unknown) }
        summary.include(usage)
        enqueue(.init(kind: .attempt, phase: .result, result: result), op: action.op, use: usage)
    }

    /// Call after taking a snapshot. Never infer equality from wall time or an
    /// empty source. Pass the resulting gaps even when there is no watermark.
    func reading(snapshotRun: UInt64?, maxSeq: UInt64?) -> Reading {
        guard lock.try() else { return Reading(watermark: nil, gaps: [.busy]) }
        defer { lock.unlock() }
        var reasons = gaps
        if losses.values.contains(where: { $0.value != 0 }) { reasons.insert(.dropped) }
        if run == 0 || !actions.isEmpty || writing || buffers.values.contains(where: { !$0.rows.isEmpty })
            || run != snapshotRun || seq != maxSeq { reasons.insert(.incomplete) }
        // A request-specific partial snapshot, never a completeness watermark.
        if context.client == .gui, D.Release.supportsStop46(D.Release.current?.build), run > 0,
           snapshotRun == run, seq == maxSeq, !writing, buffers.values.allSatisfy({ $0.rows.isEmpty }) {
            for (op, usage) in actions where usage.helper == .used {
                for (request, kind) in usage.pending where kind == .stop {
                    reasons.insert(.pending46)
                    reasons.insert(.pending(run: run, op: op, request: request, cut: seq))
                }
            }
        }
        let eligible = reasons.isEmpty && hasLocal && !finished && exitRequest.value == 0
        return Reading(watermark: eligible ? .init(run: run, allocatedSeq: seq) : nil, gaps: reasons)
    }

    /// No dispatch_sync, joins, file calls, or waiting for outstanding operations.
    func requestExit(coverage: Coverage = .unknown) {
        let now = context.clock.nanoseconds()
        let stamp = Int64(min(now, UInt64(Int64.max - 1))) + 1
        if exitRequest.setOnce(coverage == .allBranchesObserved ? stamp : -stamp) {
            wake.or(data: 1)
        }
    }

    private func withinBudget() -> Bool {
        let value = exitRequest.value
        if value == 0 { return true }
        let start = UInt64(abs(value) - 1)
        let now = context.clock.nanoseconds()
        return now >= start && now - start < 250_000_000
    }

    private func collectLosses() {
        for source in Source.allCases {
            let count = losses[source]!.take()
            guard count != 0 else { continue }
            gaps.insert(.dropped)
            enqueue(.init(kind: .drop, phase: .result, result: .unknown, gap: .dropped),
                    op: 1, source: source, count: count)
        }
    }

    /// One bounded turn per source, followed by another round. Hold the memory
    /// lock only to take a value, never while doing I/O.
    private func flush() {
        guard let store else { return }
        lock.lock()
        guard run != 0, !finished else { lock.unlock(); return }
        writing = true
        collectLosses()
        lock.unlock()
        defer {
            lock.lock()
            writing = false
            if !withinBudget() { gaps.insert(.timeout); finished = true }
            if finished { timer.cancel() }
            lock.unlock()
        }

        var drainingEnd = false
        var needsSync = false
        while withinBudget() {
            lock.lock()
            var item: Event?
            for _ in Source.allCases {
                let src = Source.allCases[nextSource]
                nextSource = (nextSource + 1) % Source.allCases.count
                if let row = buffers[src]?.pop() { item = row; break }
            }
            if item == nil, exitRequest.value != 0, !drainingEnd {
                drainingEnd = true
                collectLosses()
                if actions.isEmpty && seq < .max {
                    var usage = summary
                    if exitRequest.value < 0 || uncertain { usage.uncertain() }
                    enqueue(.init(kind: .runEnd, phase: .result, result: .ok),
                            op: 1, use: usage)
                } else { gaps.insert(.incomplete) }
                finished = true
                lock.unlock()
                continue
            }
            lock.unlock()
            guard var row = item else { break }
            // Bind early rows only after runOpen has been written and synced.
            row.run = store.run
            do {
                try store.append(&row, allowed: withinBudget)
                if row.critical {
                    needsSync = true
                    do { try store.syncPending(withinBudget) } catch { mark(error) }
                }
            } catch {
                mark(error)
                if (error as? Failure)?.persisted != true && row.kind != .runEnd {
                    losses[row.src]?.add(row.kind == .drop ? row.count : 1)
                }
            }
        }
        if needsSync {
            do { try store.syncPending(withinBudget) } catch { mark(error) }
        }
    }

    fileprivate struct Failure: Error {
        let gap: Gap
        let persisted: Bool
        init(_ gap: Gap, persisted: Bool = false) {
            self.gap = gap
            self.persisted = persisted
        }
    }
}

extension Diagnostics40Recorder {
    private final class Descriptor {
        let fd: Int32
        init(_ fd: Int32) throws {
            guard fd >= 0 else { throw Failure(.noAccess) }
            self.fd = fd
        }
        deinit { close(fd) }
        func exclusive() throws {
            guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw Failure(.busy) }
        }
    }

    private struct Identity: Equatable {
        let dev: dev_t
        let ino: ino_t
        init(_ info: stat) { dev = info.st_dev; ino = info.st_ino }
    }

    private struct Directory {
        let handle: Descriptor
        let name: String
        let id: Identity
        let uid: uid_t
        let managed: Bool
    }

    private struct Slot {
        let header: D.Header
        let identity: Identity
        let size: Int
        let modified, changed: timespec
        let fragment: Bool
        init(_ header: D.Header, _ info: stat, fragment: Bool = false) {
            self.header = header
            identity = Identity(info)
            size = Int(info.st_size)
            modified = info.st_mtimespec
            changed = info.st_ctimespec
            self.fragment = fragment
        }

        func matches(_ info: stat) -> Bool {
            identity == Identity(info) && size == info.st_size &&
            modified.tv_sec == info.st_mtimespec.tv_sec && modified.tv_nsec == info.st_mtimespec.tv_nsec &&
            changed.tv_sec == info.st_ctimespec.tv_sec && changed.tv_nsec == info.st_ctimespec.tv_nsec
        }
    }

    private final class Store {
        private let permitted: @Sendable () -> Bool

        private func checkDeadline() throws {
            guard permitted() else { throw Failure(.timeout) }
        }
        let uid: uid_t
        var chain: [Directory]
        var sources = [Source: Directory]()
        var slots = [Source: [Int: Slot]]()
        var recoveryGaps = Set<Gap>()
        var run: UInt64 = 0
        static let limit = 262144
        static let directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
        static func fileName(_ index: Int) -> String { "segment-\(index).jsonl" }

        static func account(_ permitted: @escaping @Sendable () -> Bool) throws -> Store {
            let uid = getuid()
            guard uid != 0, uid == geteuid() else { throw Failure(.noAccess) }
            var record = passwd()
            var result: UnsafeMutablePointer<passwd>?
            var buffer = [CChar](repeating: 0, count: 32768)
            let home = try buffer.withUnsafeMutableBufferPointer { bytes -> String in
                guard getpwuid_r(uid, &record, bytes.baseAddress!, bytes.count, &result) == 0,
                      result != nil, record.pw_uid == uid, let dir = record.pw_dir,
                      let path = String(validatingUTF8: dir), path.hasPrefix("/") else { throw Failure(.noAccess) }
                return path
            }
            let names = home.dropFirst().split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard !names.isEmpty, names.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." })
            else { throw Failure(.noAccess) }
            guard permitted() else { throw Failure(.timeout) }
            let root = try Descriptor(Darwin.open("/", directoryFlags))
            var chain = [try directory(root, "/", 0, false)]
            for (index, name) in names.enumerated() {
                guard permitted() else { throw Failure(.timeout) }
                let parent = chain[chain.count - 1]
                let child = try Descriptor(openat(parent.handle.fd, name, directoryFlags))
                let owner = try info(child).st_uid
                guard owner == uid || (owner == 0 && index < names.count - 1 && parent.uid == 0)
                else { throw Failure(.noAccess) }
                chain.append(try directory(child, name, owner, false))
            }
            return try Store(uid, chain, permitted)
        }

        static func info(_ handle: Descriptor) throws -> stat {
            var value = stat()
            guard fstat(handle.fd, &value) == 0 else { throw Failure(.noAccess) }
            return value
        }

        // Darwin returns ENOENT for a descriptor without an extended ACL.
        // Existing deny-only entries (e.g. on the home directory) grant no rights.
        static func checkACL(_ handle: Descriptor) throws {
            guard let list = acl_get_fd_np(handle.fd, ACL_TYPE_EXTENDED) else {
                guard errno == ENOENT else { throw Failure(.noAccess) }
                return
            }
            defer { acl_free(UnsafeMutableRawPointer(list)) }
            var entry: acl_entry_t?
            var selector = ACL_FIRST_ENTRY
            while true {
                errno = 0
                let rc = acl_get_entry(list, selector.rawValue, &entry)
                if rc == -1 && (errno == EINVAL || errno == ENOENT || errno == 0) { return }
                var tag = ACL_EXTENDED_ALLOW
                guard rc == 0, let entry, acl_get_tag_type(entry, &tag) == 0,
                      tag == ACL_EXTENDED_DENY else { throw Failure(.noAccess) }
                selector = ACL_NEXT_ENTRY
            }
        }

        static func directory(_ fd: Descriptor, _ name: String, _ uid: uid_t, _ managed: Bool) throws -> Directory {
            let s = try info(fd)
            guard s.st_mode & S_IFMT == S_IFDIR, s.st_uid == uid,
                  s.st_mode & 0o022 == 0, !managed || s.st_mode & 0o7777 == 0o700 else {
                throw Failure(.noAccess)
            }
            try checkACL(fd)
            return Directory(handle: fd, name: name, id: Identity(s), uid: uid, managed: managed)
        }

        func child(_ parent: Directory, _ name: String, _ managed: Bool) throws -> Directory {
            let base = parent.handle.fd
            try checkDeadline()
            if mkdirat(base, name, 0o700) != 0 && errno != EEXIST { throw Failure(.noAccess) }
            try checkDeadline()
            let result = try Self.directory(Descriptor(openat(base, name, Self.directoryFlags)), name, uid, managed)
            try Self.linked(result, parent)
            return result
        }

        static func linked(_ child: Directory, _ parent: Directory) throws {
            var s = stat()
            guard fstatat(parent.handle.fd, child.name, &s, AT_SYMLINK_NOFOLLOW) == 0,
                  Identity(s) == child.id, s.st_mode & S_IFMT == S_IFDIR else { throw Failure(.noAccess) }
        }

        init(_ uid: uid_t, _ home: [Directory], _ permitted: @escaping @Sendable () -> Bool) throws {
            self.permitted = permitted
            self.uid = uid
            chain = home
            try verifyChain()
            for name in ["Library", "Application Support", "ClaudeGuard", "Diagnostics40"] {
                let node = try child(chain[chain.count - 1], name, name == "Diagnostics40")
                chain.append(node)
            }
            let root = chain[chain.count - 1]
            try checkDeadline()
            try root.handle.exclusive()
            try recover(root)
        }

        func verifyChain(_ source: Source? = nil) throws {
            guard uid == getuid(), uid == geteuid(), uid != 0 else { throw Failure(.noAccess) }
            var nodes = chain
            if let source, let dir = sources[source] { nodes.append(dir) }
            var parent: Directory?
            for node in nodes {
                try checkDeadline()
                let current = try Self.directory(node.handle, node.name, node.uid, node.managed)
                guard current.id == node.id else { throw Failure(.noAccess) }
                if let parent { try Self.linked(node, parent) }
                parent = node
            }
        }

        func entries(_ dir: Directory) throws -> Set<String> {
            try checkDeadline()
            let fd = openat(dir.handle.fd, ".", Self.directoryFlags)
            guard fd >= 0 else { throw Failure(.noAccess) }
            guard let stream = fdopendir(fd) else { close(fd); throw Failure(.noAccess) }
            defer { closedir(stream) }
            var names = Set<String>()
            while true {
                errno = 0
                guard let p = readdir(stream) else {
                    guard errno == 0 else { throw Failure(.noAccess) }
                    return names
                }
                let name = withUnsafeBytes(of: p.pointee.d_name) {
                    String(decoding: $0.prefix(Int(p.pointee.d_namlen)), as: UTF8.self)
                }
                if name != "." && name != ".." { names.insert(name) }
                guard names.count <= 4 else { throw Failure(.invalid) }
            }
        }

        func checkFile(_ s: stat, mode: mode_t = 0o600) throws {
            guard s.st_mode & S_IFMT == S_IFREG, s.st_uid == uid, s.st_nlink == 1,
                  s.st_mode & 0o7777 == mode, s.st_size >= 0, s.st_size <= Self.limit else {
                throw Failure(.noAccess)
            }
        }

        func verify(_ file: Descriptor, _ dir: Directory, _ name: String, mode: mode_t = 0o600) throws -> stat {
            let s = try Self.info(file)
            try checkFile(s, mode: mode)
            try Self.checkACL(file)
            var linked = stat()
            guard fstatat(dir.handle.fd, name, &linked, AT_SYMLINK_NOFOLLOW) == 0,
                  Identity(s) == Identity(linked), s.st_size == linked.st_size else { throw Failure(.noAccess) }
            return s
        }

        func locked(_ dir: Directory, _ name: String, create: Bool) throws -> Descriptor {
            var prior = stat()
            if !create {
                guard fstatat(dir.handle.fd, name, &prior, AT_SYMLINK_NOFOLLOW) == 0 else { throw Failure(.noAccess) }
                try checkFile(prior)
            }
            let flags = O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC | (create ? O_CREAT | O_EXCL : 0)
            try checkDeadline()
            let file = try Descriptor(openat(dir.handle.fd, name, flags, 0o600))
            try checkDeadline()
            try file.exclusive()
            let s = try verify(file, dir, name)
            guard create ? s.st_size == 0 : Identity(prior) == Identity(s) else { throw Failure(.noAccess) }
            return file
        }

        func read(_ file: Descriptor, size: Int) throws -> Data {
            try checkDeadline()
            guard size > 0 else { throw Failure(.invalid) }
            var bytes = Data(count: size)
            let n = bytes.withUnsafeMutableBytes { pread(file.fd, $0.baseAddress!, size, 0) }
            guard n == size else { throw Failure(.invalid) }
            return bytes
        }

        // The prepare record moves with the directory. Its name and mode encode
        // the subsequent phases: active -> preserved (0700) -> sealed (0500).
        // No temporary copies, root enumeration or unbounded journal.
        private static let marker = "com.claudeguard.recovery49"
        private struct Part {
            let index: Int
            let file: Descriptor
            let info: stat
            var name: String { Store.fileName(index) }
            var stamp: String {
                "\(index):\(info.st_dev):\(info.st_ino):\(info.st_size):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec)"
            }
        }

        private struct Inventory {
            let dir: Directory
            let parts: [Part]
            let mode: mode_t
            func record(_ high: UInt64) -> Data {
                let source = dir.name.split(separator: "-").last!
                return Data("\(high) prepared \(source) \(dir.id.dev):\(dir.id.ino) \(parts.map(\.stamp).joined(separator: " "))".utf8)
            }

            func prepared() throws -> UInt64? {
                var data = Data(count: 512)
                let n = data.withUnsafeMutableBytes {
                    fgetxattr(dir.handle.fd, Store.marker, $0.baseAddress, $0.count, 0, 0)
                }
                if n < 0 && errno == ENOATTR { return nil }
                guard n > 0, !parts.isEmpty else { throw Failure(.invalid) }
                data.count = n
                guard let high = UInt64(String(decoding: data.prefix { $0 != 32 }, as: UTF8.self)),
                      high > 0, data == record(high) else { throw Failure(.invalid) }
                return high
            }
        }

        private func inventory(_ root: Directory, _ name: String, archive: Bool) throws -> Inventory? {
            try checkDeadline()
            var prior = stat()
            if fstatat(root.handle.fd, name, &prior, AT_SYMLINK_NOFOLLOW) != 0 {
                guard errno == ENOENT else { throw Failure(.noAccess) }
                return nil
            }
            let dir = try Self.directory(Descriptor(openat(root.handle.fd, name, Self.directoryFlags)), name, uid, false)
            let mode = prior.st_mode & 0o7777
            guard dir.id == Identity(prior), dir.id.dev == root.id.dev,
                  mode == 0o700 || (archive && mode == 0o500) else { throw Failure(.noAccess) }
            let names = try entries(dir)
            guard names.isSubset(of: Set((0..<4).map(Self.fileName))) else { throw Failure(.invalid) }
            var parts = [Part]()
            for index in 0..<4 where names.contains(Self.fileName(index)) {
                let fileName = Self.fileName(index)
                var s = stat()
                guard fstatat(dir.handle.fd, fileName, &s, AT_SYMLINK_NOFOLLOW) == 0,
                      s.st_dev == dir.id.dev else { throw Failure(.noAccess) }
                let access = s.st_mode & 0o7777
                guard access == 0o600 && mode == 0o700 || archive && access == 0o400 else {
                    throw Failure(.noAccess)
                }
                try checkFile(s, mode: access)
                try checkDeadline()
                let file = try Descriptor(openat(dir.handle.fd, fileName, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC))
                try file.exclusive()
                let current = try verify(file, dir, fileName, mode: access)
                guard Identity(s) == Identity(current) else { throw Failure(.noAccess) }
                parts.append(Part(index: index, file: file, info: current))
            }
            return Inventory(dir: dir, parts: parts, mode: mode)
        }

        private func recheck(_ item: Inventory, _ root: Directory) throws {
            try verifyChain()
            let dir = item.dir
            try Self.linked(dir, root)
            _ = try Self.directory(dir.handle, dir.name, uid, false)
            guard try Self.info(dir.handle).st_mode & 0o7777 == item.mode,
                  try entries(dir) == Set(item.parts.map(\.name)) else { throw Failure(.noAccess) }
            for part in item.parts {
                let s = try verify(part.file, dir, part.name, mode: part.info.st_mode & 0o7777)
                guard part.stamp == Part(index: part.index, file: part.file, info: s).stamp,
                      s.st_ctimespec.tv_sec == part.info.st_ctimespec.tv_sec,
                      s.st_ctimespec.tv_nsec == part.info.st_ctimespec.tv_nsec else { throw Failure(.invalid) }
            }
        }

        private func preserve(_ item: Inventory, _ root: Directory, _ name: String, _ high: UInt64) throws {
            let fd = item.dir.handle.fd
            try recheck(item, root)
            if try item.prepared() == nil {
                let data = item.record(high)
                guard data.count <= 512, data.withUnsafeBytes({
                    fsetxattr(fd, Self.marker, $0.baseAddress, $0.count, 0, XATTR_CREATE)
                }) == 0 else { throw Failure(.writeFailed) }
            }
            try checkDeadline()
            guard fsync(fd) == 0, try item.prepared() == high else { throw Failure(.writeFailed) }
            try recheck(item, root)
            let parent = root.handle.fd
            try checkDeadline()
            guard renameatx_np(parent, item.dir.name, parent, name, UInt32(RENAME_EXCL)) == 0 else {
                throw Failure(.writeFailed)
            }
            let moved = Directory(handle: item.dir.handle, name: name, id: item.dir.id, uid: uid, managed: false)
            try seal(Inventory(dir: moved, parts: item.parts, mode: item.mode), root)
        }

        private func seal(_ item: Inventory, _ root: Directory) throws {
            try recheck(item, root)
            guard fsync(root.handle.fd) == 0 else { throw Failure(.writeFailed) }
            for part in item.parts {
                try checkDeadline()
                try Self.linked(item.dir, root)
                let s = try verify(part.file, item.dir, part.name, mode: part.info.st_mode & 0o7777)
                guard Identity(s) == Identity(part.info),
                      fchmod(part.file.fd, 0o400) == 0, fsync(part.file.fd) == 0 else { throw Failure(.writeFailed) }
                _ = try verify(part.file, item.dir, part.name, mode: 0o400)
            }
            try checkDeadline()
            try Self.linked(item.dir, root)
            guard try entries(item.dir) == Set(item.parts.map(\.name)), try item.prepared() != nil,
                  fchmod(item.dir.handle.fd, 0o500) == 0, fsync(item.dir.handle.fd) == 0 else {
                throw Failure(.writeFailed)
            }
        }

        // A broken header cannot reset the run counter. Require at least one
        // canonical header or complete event in each slot, even in a bad source.
        private func upperBound(_ bytes: Data) throws -> UInt64 {
            var high: UInt64 = 0
            var rest = bytes[...]
            while let lf = rest.firstIndex(of: 10) {
                let line = rest[...lf]
                if line.first == 123 {
                    try checkDeadline()
                    if let h = D.Header.decode(line) { high = max(high, h.run) }
                    else if let e = Event.decode(line) { high = max(high, e.run) }
                }
                rest = rest[rest.index(after: lf)...]
            }
            guard high > 0 else { throw Failure(.invalid) }
            return high
        }

        private func recover(_ root: Directory) throws {
            var active = [Source: Inventory](), archived = [Source: Inventory]()
            defer { withExtendedLifetime((active, archived)) {} }
            var damaged = Set<Source>(), maximum: UInt64 = 0
            var seen = [UInt64: Set<UInt64>]()
            func archiveName(_ src: Source) -> String { "Preserved49-" + src.rawValue }
            for src in Source.allCases {
                active[src] = try inventory(root, src.rawValue, archive: false)
                if let saved = try inventory(root, archiveName(src), archive: true) {
                    guard let high = try saved.prepared(), saved.mode == 0o500 || active[src] == nil else {
                        throw Failure(.invalid)
                    }
                    archived[src] = saved
                    recoveryGaps.insert(.rotated)
                    maximum = max(maximum, high)
                }
                guard let item = active[src] else { continue }
                var copies = [D.Segment]()
                for part in item.parts {
                    let data = try read(part.file, size: Int(part.info.st_size))
                    copies.append(.init(source: src, slot: part.index, bytes: data))
                    guard let lf = data.firstIndex(of: 10), let header = D.Header.decode(data[...lf]),
                          header.slot == part.index, header.src == src else { damaged.insert(src); continue }
                    let slot = Slot(header, part.info, fragment: data.last != 10)
                    if slot.fragment, let end = data.lastIndex(of: 10), data.count - end - 1 >= 1024 {
                        damaged.insert(src)
                    }
                    slots[src, default: [:]][part.index] = slot
                }
                let snapshot = D.Snapshot(copies)
                if !snapshot.gaps.isSubset(of: [.incomplete]) { damaged.insert(src) }
                if let high = try item.prepared() {
                    maximum = max(maximum, high)
                    damaged.insert(src)
                }
                if damaged.contains(src) {
                    guard archived[src] == nil else { throw Failure(.invalid) }
                    for copy in copies { maximum = max(maximum, try upperBound(copy.bytes)) }
                    recoveryGaps.insert(.rotated)
                    slots[src] = nil
                } else {
                    maximum = max(maximum, snapshot.headers.map(\.run).max() ?? 0)
                    recoveryGaps.formUnion(snapshot.gaps)
                    for row in snapshot.events {
                        guard seen[row.run, default: []].insert(row.seq).inserted else { throw Failure(.invalid) }
                    }
                }
            }
            guard maximum < .max else { throw Failure(.invalid) }
            for item in Array(active.values) + Array(archived.values) { try recheck(item, root) }
            for src in Source.allCases {
                if let saved = archived[src], saved.mode == 0o700 { try seal(saved, root) }
                if let item = active[src], damaged.contains(src) {
                    try preserve(item, root, archiveName(src), maximum)
                }
                sources[src] = try child(root, src.rawValue, true)
                if let item = active[src], !damaged.contains(src), sources[src]?.id != item.dir.id {
                    throw Failure(.noAccess)
                }
                try verifyChain(src)
                try checkNames(src)
            }
            run = maximum + 1
        }

        func checkNames(_ src: Source) throws {
            let expected = Set((slots[src] ?? [:]).keys.map(Self.fileName))
            guard try entries(sources[src]!) == expected else { throw Failure(.invalid) }
        }

        func checkHeader(_ file: Descriptor, _ slot: Slot) throws {
            guard let bytes = slot.header.encoded(), try read(file, size: bytes.count) == bytes else {
                throw Failure(.invalid)
            }
        }

        #if DIAGNOSTICS40_RECORDER_TEST
        var interruptNext = false
        var failSync = false
        var testPoint: (@Sendable (WriterPoint) -> Void)?
        #endif

        func writeLine(_ bytes: Data, _ file: Descriptor, _ offset: Int) throws {
            #if DIAGNOSTICS40_RECORDER_TEST
            testPoint?(.write)
            if interruptNext && offset > 0 {
                interruptNext = false
                _ = bytes.withUnsafeBytes { pwrite(file.fd, $0.baseAddress!, 1, off_t(offset)) }
                throw Failure(.writeFailed)
            }
            #endif
            let n = bytes.withUnsafeBytes { pwrite(file.fd, $0.baseAddress!, bytes.count, off_t(offset)) }
            guard n == bytes.count else { throw Failure(.writeFailed) }
        }

        private var dirty = Set<Source>()

        func append(_ row: inout Event, allowed: () -> Bool) throws {
            guard allowed() else { throw Failure(.timeout) }
            let src = row.src
            try verifyChain(src)
            try checkNames(src)
            let dir = sources[src]!
            let latest = slots[src]?.values.max { $0.header.segment < $1.header.segment }
            let generation = latest?.header.segment ?? 0
            row.segment = max(1, generation)
            guard row.build == D.Release.current?.build, let estimate = row.encoded(),
                  row.run == run else { throw Failure(.invalid) }
            let rotate = latest?.header.run != run || latest?.fragment == true ||
                (latest?.size ?? 0) + estimate.count > Self.limit
            if rotate {
                if dirty.contains(src) { try syncPending(allowed) }
                guard generation < .max else { throw Failure(.invalid) }
                row.segment = generation + 1
            }
            let index = Int((row.segment - 1) % 4)
            let name = Self.fileName(index)
            let prior = slots[src]?[index]
            let header = rotate ? D.Header(src: src, segment: row.segment, run: run, firstSeq: row.seq) : prior?.header
            guard let header, let head = header.encoded(), let bytes = row.encoded() else { throw Failure(.invalid) }
            if rotate, let prior {
                guard row.segment > 4, prior.header.segment == row.segment - 4,
                      slots[src]?.values.map({ $0.header.segment }).min() == prior.header.segment else {
                    throw Failure(.invalid)
                }
            }
            guard allowed() else { throw Failure(.timeout) }
            // Re-prove the complete retained interval under fixed-order locks.
            // In particular, a replaced newest slot voids the proof of "oldest".
            var history = [Int: Descriptor]()
            if rotate {
                for slot in 0..<4 {
                    guard let saved = slots[src]?[slot] else { continue }
                    guard allowed() else { throw Failure(.timeout) }
                    let existing = Self.fileName(slot)
                    let handle = try locked(dir, existing, create: false)
                    guard try saved.matches(verify(handle, dir, existing)) else { throw Failure(.invalid) }
                    try checkHeader(handle, saved)
                    history[slot] = handle
                }
                try checkNames(src)
            }
            defer { withExtendedLifetime(history) {} }
            guard allowed() else { throw Failure(.timeout) }
            let file = try history[index] ?? locked(dir, name, create: prior == nil)
            let before = try verify(file, dir, name)
            if let prior {
                guard prior.matches(before) else { throw Failure(.invalid) }
                try checkHeader(file, prior)
            }
            var offset = Int(before.st_size)
            if rotate {
                try verifyChain(src)
                guard allowed() else { throw Failure(.timeout) }
                if let prior {
                    guard try prior.matches(verify(file, dir, name)) else { throw Failure(.invalid) }
                    try checkDeadline()
                    guard ftruncate(file.fd, 0) == 0 else {
                        throw Failure(.writeFailed)
                    }
                }
                try checkDeadline()
                try writeLine(head, file, 0)
                offset = head.count
            }
            guard allowed() else { throw Failure(.timeout) }
            guard offset + bytes.count <= Self.limit, try verify(file, dir, name).st_size == offset else {
                throw Failure(.invalid)
            }
            guard allowed() else { throw Failure(.timeout) }
            do {
                try writeLine(bytes, file, offset)
            } catch {
                // A short write is evidence of a fragment. Never append to it.
                let after = try verify(file, dir, name)
                if after.st_size >= offset && after.st_size < offset + bytes.count {
                    slots[src, default: [:]][index] = Slot(header, after, fragment: after.st_size > offset || rotate)
                }
                throw error
            }
            let after = try verify(file, dir, name)
            guard Identity(before) == Identity(after), after.st_size == offset + bytes.count else {
                throw Failure(.invalid)
            }
            let current = Slot(header, after)
            try checkHeader(file, current)
            try verifyChain(src)
            slots[src, default: [:]][index] = current
            dirty.insert(src)
            if row.critical || row.kind == .runOpen {
                do { try sync(file, dir, name, current, allowed) }
                catch { throw Failure((error as? Failure)?.gap ?? .writeFailed, persisted: true) }
                dirty.remove(src)
            }
        }

        func sync(_ file: Descriptor, _ dir: Directory, _ name: String, _ slot: Slot,
                  _ allowed: () -> Bool) throws {
            guard allowed() else { throw Failure(.timeout) }
            #if DIAGNOSTICS40_RECORDER_TEST
            testPoint?(.sync)
            if failSync { failSync = false; throw Failure(.writeFailed) }
            #endif
            guard fsync(file.fd) == 0, try slot.matches(verify(file, dir, name)) else {
                throw Failure(.writeFailed)
            }
        }

        func syncPending(_ allowed: () -> Bool) throws {
            for src in Source.allCases where dirty.contains(src) {
                guard allowed() else { throw Failure(.timeout) }
                try verifyChain(src)
                guard let slot = slots[src]?.values.max(by: { $0.header.segment < $1.header.segment }),
                      let index = slot.header.slot else { throw Failure(.invalid) }
                let dir = sources[src]!, name = Self.fileName(index)
                let file = try locked(dir, name, create: false)
                guard try slot.matches(verify(file, dir, name)) else { throw Failure(.invalid) }
                try sync(file, dir, name, slot, allowed)
                dirty.remove(src)
            }
        }
    }
}

#if DIAGNOSTICS40_RECORDER_TEST
extension Diagnostics40Recorder {
    /// Isolated test home only. No account lookup, product paths or real timers.
    static func fixture(_ context: Context, home: String,
                        beforeOpen: (@Sendable () -> Void)? = nil,
                        point: (@Sendable (WriterPoint) -> Void)? = nil,
                        afterWake: (@Sendable () -> Void)? = nil) -> Diagnostics40Recorder {
        let recorder = Diagnostics40Recorder(context)
        let factory: @Sendable () throws -> Store = { [weak recorder] in
            point?(.opening)
            let fd = try Descriptor(Darwin.open(home, Store.directoryFlags))
            let disk = try Store(getuid(), [Store.directory(fd, "fixture", getuid(), true)]) { [weak recorder] in
                recorder?.withinBudget() == true
            }
            disk.testPoint = point
            point?(.opened)
            return disk
        }
        if let afterWake {
            recorder.testPoint = point
            recorder.didDrain = afterWake
            if let beforeOpen { recorder.queue.async(execute: beforeOpen) }
            recorder.activate(periodic: false, factory)
            return recorder
        }
        recorder.wake.activate()
        recorder.timer.activate()
        if let beforeOpen {
            recorder.queue.async {
                beforeOpen()
                recorder.open(factory)
            }
        } else { recorder.open(factory) }
        return recorder
    }

    static func recoveryFixture(home: String, permitted: @escaping @Sendable () -> Bool) -> Gap? {
        do {
            let fd = try Descriptor(Darwin.open(home, Store.directoryFlags))
            _ = try Store(getuid(), [Store.directory(fd, "fixture", getuid(), true)], permitted)
            return nil
        } catch { return (error as? Failure)?.gap ?? .writeFailed }
    }

    func tick() { queue.sync { flush() } }
    func fixtureState() -> String {
        guard lock.try() else { return "memory-lock-busy" }
        defer { lock.unlock() }
        let state = run == 0 ? (finished ? "open-failed" : "opening") :
            (finished ? "finished" : exitRequest.value != 0 ? "exiting" : "active")
        let lost = losses.values.map { $0.value }.reduce(0, +)
        return "\(state) run=\(run) seq=\(seq) actions=\(actions.count) losses=\(lost) gaps=\(gaps)"
    }
    // Emulate the end of a test process only after its writer has stopped.
    // A just-delivered publisher callback may still retain the live adapter.
    func releaseFinishedFixture() {
        queue.sync {
            lock.lock()
            defer { lock.unlock() }
            precondition(finished && !writing && exitRequest.value != 0)
            store = nil
        }
    }
    func interruptWrite() { queue.sync { store?.interruptNext = true } }
    func failNextSync() { queue.sync { store?.failSync = true } }
    func collide(_ body: () -> Void) { lock.lock(); defer { lock.unlock() }; body() }
    func stall(_ body: @escaping @Sendable () -> Void) { queue.async(execute: body) }
}
#endif
