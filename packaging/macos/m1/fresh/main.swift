import Foundation
import Darwin
do { try firstInstall(CommandLine.arguments.dropFirst().first ?? "") }
catch { log("首装暂停：\(error)"); exit(77) }
