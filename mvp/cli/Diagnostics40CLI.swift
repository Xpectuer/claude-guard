import Darwin
import Foundation

/// The export-only path has no dependency on AgentCLI state or the recorder.
enum Diagnostics40CLI {
    typealias P = Diagnostics40Publisher
    typealias D = Diagnostics40
    typealias Finish = @Sendable (Output) -> Void
    typealias Publish = (P.Destination, D.Context, P.Recorder, P.Budget, @escaping @Sendable (P.Result) -> Void) -> Void

    static let help = """
    claude-guard-mvp --export-logs [--output <目录>]   导出诊断日志（不支持 --json）
      日志仅包含软件与系统版本、可读取时段内的断线或失败记录及关键运行事件，缺失项会标明，不含 TeamKey、账号密码、token 等凭据与链接参数，请发给支持人员排查。
      成功时标准输出仅含文件路径。退出码 0 表示完整，2 表示部分，1 表示未能确认导出。
    """

    static func requested(_ args: [String]) -> Bool {
        if args.contains(where: { $0 == "--export-logs" || $0.hasPrefix("--export-logs=") }) { return true }
        guard let command = args.first(where: { $0 != "--json" }) else { return false }
        return command == "--output" || command.hasPrefix("--output=")
    }

    static func destination(_ args: [Data], downloads: P.Destination) -> P.Destination? {
        guard args.first == Data("--export-logs".utf8) else { return nil }
        if args.count == 1 { return downloads }
        guard args.count == 3, args[1] == Data("--output".utf8),
              case .directory(let path) = P.Destination.directory(utf8: args[2]) else { return nil }
        return .directory(path)
    }

    struct Output: Sendable {
        let code: Int32
        let stdout: Data
        let stderr: Data

        init(_ result: P.Result) {
            guard let receipt = result.receipt, result.status != .unavailable else {
                self.init(error: result.failure ?? .validation)
                return
            }
            var lines = ["诊断日志已导出"]
            if receipt.fallback { lines.append("本次已保存到应用导出文件夹。") }
            if result.status == .complete, receipt.helperVersion == "未涉及" {
                lines.append("后台组件版本未涉及。本次记录的操作未调用后台组件。")
            }
            if result.status == .partial {
                let missing = receipt.helperVersion == "未知" ||
                    !receipt.gaps.isDisjoint(with: [.sourceMissing, .noAccess, .unknown])
                if missing { lines.append("部分后台信息当前未能读取，已在日志中如实标注。") }
                if !missing || !receipt.gaps.subtracting([.sourceMissing, .noAccess, .unknown]).isEmpty {
                    lines.append("部分近期记录因轮转、中断或记录占用未能完整保留，已在日志中如实标注。")
                }
                lines.append("仍可将此文件发给支持人员排查。")
            }
            self.init(code: Int32(result.status.rawValue), path: result.stdout, lines.joined(separator: "\n"))
        }

        init(error: P.Failure) {
            let message: String
            switch error {
            case .empty:
                message = "暂无可导出的运行记录。当前未找到可读的近期运行记录，未生成日志文件。请先进行一次操作后再试，或将当前界面提示截图发给支持人员排查。"
            case .busy: message = "已有另一项诊断日志导出正在进行，请稍候再试"
            case .readTimeout: message = "读取运行记录超时，未生成日志文件。"
            case .deadline: message = "导出诊断日志超时，未生成日志文件。"
            case .unavailable, .unwritable: message = "无法写入目标文件夹，未生成日志文件。"
            case .unsafe: message = "无法确认目录或文件权限，未生成日志文件。"
            case .full: message = "磁盘空间不足，未能导出诊断日志。请释放空间。"
            case .pending: message = "目标文件夹存在未完成的导出临时文件，未自动覆盖，未生成新日志文件"
            case .exhausted: message = "同名日志文件过多，未生成日志文件。"
            case .validation: message = "诊断日志导出失败，未通过写入或校验，未生成日志文件。"
            case .uncertain: message = "未能确认导出结果，请检查目标文件夹"
            case .cleanup: message = "未能清理本次导出临时文件，请检查目标文件夹。"
            }
            self.init(code: 1, message)
        }

        static let usage = Output(code: 1, "用法：claude-guard-mvp --export-logs [--output <目录>]")

        private init(code: Int32, path: Data = Data(), _ message: String) {
            self.code = code
            stdout = path
            stderr = Data((message + "\n").utf8)
        }
    }

    // No synchronous wait on the main queue. A missing callback can only
    // produce an unconfirmed outcome, never a second attempt or a late path.
    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var finish: Finish?
        private final class Alarm: Sendable {}
        private var pending: Alarm?
        init(_ finish: @escaping Finish) { self.finish = finish }

        func arm(_ budget: P.Budget, _ schedule: @escaping Watchdog) {
            let alarm = Alarm()
            lock.lock()
            guard finish != nil, pending == nil else { lock.unlock(); return }
            pending = alarm
            lock.unlock()
            schedule { [self] in
                lock.lock()
                guard pending === alarm, finish != nil else { lock.unlock(); return }
                pending = nil
                lock.unlock()
                if budget.expired {
                    deliver(Output(error: .uncertain), budget: budget)
                } else {
                    // A wake is not a deadline. Avoid recursive scheduling even
                    // when an injected scheduler calls back synchronously.
                    DispatchQueue.global().async { self.arm(budget, schedule) }
                }
            }
        }

        func deliver(_ output: Output, budget: P.Budget) {
            lock.lock()
            let callback = finish
            finish = nil
            pending = nil
            lock.unlock()
            callback?(budget.expired ? Output(error: .uncertain) : output)
        }
    }

    typealias Watchdog = @Sendable (@escaping @Sendable () -> Void) -> Void

    static func start(_ args: [Data], downloads: P.Destination, context: () -> D.Context,
                      now: @escaping @Sendable () -> UInt64, accepted: P.Budget? = nil, publish: Publish,
                      watchdog: @escaping Watchdog,
                      finish: @escaping Finish) {
        guard let target = destination(args, downloads: downloads) else {
            finish(.usage)
            return
        }
        let budget = accepted ?? P.Budget(now: now)
        let once = Once(finish)
        once.arm(budget, watchdog)
        let metadata = context()
        guard !budget.readExpired else {
            once.deliver(Output(error: .readTimeout), budget: budget)
            return
        }
        publish(target, metadata, .exportOnly, budget) { result in
            once.deliver(Output(result), budget: budget)
        }
    }

    private static func context() -> D.Context {
        let date = ISO8601DateFormatter()
        date.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        date.timeZone = TimeZone(secondsFromGMT: 0)
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let version = "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"
        #if arch(arm64)
        let architecture = D.Arch.arm64
        #elseif arch(x86_64)
        let architecture = D.Arch.x86_64
        #else
        let architecture = D.Arch.unknown
        #endif
        return D.Context(generatedUTC: date.string(from: Date()),
                         os: D.validVersion(version) ? version : nil, arch: architecture)
    }

    static func run(downloads: P.Destination) -> Never {
        let budget = P.Budget()
        // The wrapper passes argv[1] == --mvp-cli. Preserve the original bytes
        // so lossy decoding in CommandLine.arguments cannot redirect a path.
        let raw = (2..<Int(CommandLine.argc)).map { index -> Data in
            guard let value = CommandLine.unsafeArgv[index] else { return Data() }
            return Data(bytes: value, count: strlen(value))
        }
        start(raw, downloads: downloads, context: context,
              now: { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }, accepted: budget,
              publish: { target, context, recorder, accepted, done in
            P().publish(to: target, context: context, recorder: recorder, budget: accepted, completion: done)
        }, watchdog: { expired in
            Task.detached {
                do { try await Task.sleep(for: .nanoseconds(budget.remaining)) }
                catch { return }
                guard !Task.isCancelled else { return }
                expired()
            }
        }, finish: { value in
            let output = budget.expired ? Output(error: .uncertain) : value
            if !output.stdout.isEmpty { try? FileHandle.standardOutput.write(contentsOf: output.stdout) }
            try? FileHandle.standardError.write(contentsOf: output.stderr)
            exit(output.code)
        })
        dispatchMain()
    }
}
