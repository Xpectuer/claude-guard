import Foundation
import Darwin
do {
    switch Array(CommandLine.arguments.dropFirst()) {
    case ["inspect"], []: try diagnose()
    #if !REPAIR_ONLY
    case ["prepare"]: try prepare()
    case ["activate"]: try activate()
    case ["finalize"]: try finalizeInstall()
    #else
    case let args where args.count == 2 && args[0] == "repair": try repair(args[1])
    #endif
    default: throw Refusal("未知的安装事务命令")
    }
} catch {
    log("status=paused reason=\(error)；打开 /Applications/Claude Guard 修复.app")
    exit(77)
}
