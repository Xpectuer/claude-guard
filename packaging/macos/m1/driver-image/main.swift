import Foundation
import Darwin
let args=Array(CommandLine.arguments.dropFirst())
let raw=Bundle.main.executableURL!
let selfPath=raw.path, resolved=raw.resolvingSymlinksInPath().path
let p=pathAPI(getpid()), h=hashAPI(getpid())
print(reportImage(["role":"diagnostic-self","pid":getpid(),"argv0":CommandLine.arguments[0],"bundle_raw":selfPath,
                   "bundle_raw_utf8_hex":imageHex(selfPath.utf8),"bundle_resolved":resolved,"bundle_resolved_utf8_hex":imageHex(resolved.utf8),
                   "proc_pidpath_rc":p.0,"proc_pidpath_errno":p.0 <= 0 ? p.1 as Any : NSNull(),"proc_pidpath":p.2 as Any? ?? NSNull(),"proc_pidpath_utf8_hex":p.3 as Any? ?? NSNull(),
                   "csops_rc":h.0,"csops_errno":h.0 != 0 ? h.1 as Any : NSNull(),"csops_requested_length":20,"csops_actual_length":NSNull(),"kernel_cdhash":h.2 as Any? ?? NSNull()]))
if args == ["self"] { exit(0) }
guard args.count == 3, args[0]=="frozen", let pid=Int32(args[1]), pid>1 else { fputs("usage: image-inspect self | frozen PID absolute-path\n",stderr); exit(64) }
let r=probeImage(pid:pid,expected:args[2],sha:"224c3076e6a5e169cbded154564a7ccc6bb6728fce8fdd7193a15191a8b40ab7",cdhash:"14fd2e36b29f551d49f7532240c1f51f5a5cbcc5")
print(reportImage(r)); exit(r["code"] as? String=="OK" ? 0 : 77)
