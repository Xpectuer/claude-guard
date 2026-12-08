#if GUEST
import Darwin
import CryptoKit
import Foundation
import Network

func signedDriverIdentity(_ path:String) throws -> (String,String) {
    let url = URL(fileURLWithPath:path).deletingPathExtension().appendingPathExtension("identity")
    let raw = try Data(contentsOf:url)
    guard let wrapper = try JSONSerialization.jsonObject(with:raw) as? [String:String],
          let message = Data(base64Encoded:wrapper["payload"] ?? "!"),
          let signature = Data(base64Encoded:wrapper["signature"] ?? "!"),
          let keyBytes = Data(base64Encoded:guestBuildKey),
          try Curve25519.Signing.PublicKey(rawRepresentation:keyBytes).isValidSignature(signature,for:message),
          let pin = try JSONSerialization.jsonObject(with:message) as? [String:String],
          pin["role"] == "guest-driver", let sha = pin["sha256"], let cdhash = pin["cdhash"] else {
        throw ImageStop("IDENTITY_SIGNATURE_INVALID","驱动构建身份证明无效")
    }
    return (sha,cdhash)
}
func attest(_ pid:Int32,role:String,path:String,pin:(String,String)) throws -> Fields {
    var report = probeImage(pid:pid,expected:path,sha:pin.0,cdhash:pin.1)
    report["role"] = role
    report["bundle_raw"] = Bundle.main.executableURL?.path ?? "未取得"
    report["bundle_resolved"] = Bundle.main.executableURL?.resolvingSymlinksInPath().path ?? "未取得"
    fputs(reportImage(report) + "\n",stderr)
    guard report["code"] as? String == "OK" else {
        throw Failure("\(report["code"] ?? "IMAGE_UNAVAILABLE")：\(report["message"] ?? "映像未核准")")
    }
    return report
}
func attestSelf() throws -> (String,(String,String),Fields) {
    guard let path = Bundle.main.executableURL?.path else { throw ImageStop("BUNDLE_PATH_UNAVAILABLE","无法取得当前驱动路径") }
    let pin = try signedDriverIdentity(path)
    return try (path,pin,attest(getpid(),role:"self",path:path,pin:pin))
}
func protectedGuest() throws {
    let fixed = "/Library/PrivilegedHelperTools/com.claudeguard.guest/guest-driver"
    let handle = try protectedFile(fixed)
    try require(cg_mapped(getpid(),handle.fileDescriptor) == 1,"演练驱动未从受保护对象运行")
    _ = try protectedFile(fixed + ".identity")
    let pin = try signedDriverIdentity(fixed)
    try require(cg_pinned(handle.fileDescriptor,pin.0) == 1,"演练驱动与签发摘要不符")
}
private func capture(_ path: String, _ args: [String]) throws -> String {
    let tool = Process(), pipe = Pipe()
    tool.executableURL = URL(fileURLWithPath: path); tool.arguments = args
    tool.standardOutput = pipe; try tool.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    tool.waitUntilExit()
    try require(tool.terminationStatus == 0, "监听身份查询失败")
    return String(decoding: data, as: UTF8.self)
}
func witness(_ token: String) throws -> Group {
    let (path,pin,local) = try attestSelf()
    var observations: Group = ["boot":try bootID()]
    for port in [19876, 19877] {
        let result = try capture("/usr/sbin/lsof", ["-nP", "-a", "-iTCP:\(port)", "-sTCP:LISTEN", "-Fpn"])
        let lines = result.split(separator: "\n")
        let ids = lines.filter { $0.hasPrefix("p") }, names = lines.filter { $0.hasPrefix("n") }
        guard ids.count == 1, let pid = Int32(ids[0].dropFirst()), names == ["n127.0.0.1:\(port)"] else { throw Failure("实际回环监听不唯一") }
        let peer = try attest(pid,role:"listener-\(port)",path:path,pin:pin)
        try require((peer["expected_dev"] as? UInt64) == (local["expected_dev"] as? UInt64) &&
                    (peer["expected_inode"] as? UInt64) == (local["expected_inode"] as? UInt64),"IMAGE_OBJECT_MISMATCH：自证与监听者不是同一文件")
        let owner = try capture("/bin/ps", ["-p", String(pid), "-o", "uid=,lstart=,command="]).trimmingCharacters(in: .whitespacesAndNewlines)
        try require(owner.split(separator: " ").first == "0" && owner.hasSuffix(" serve " + token), "监听者代次不符")
        let again = try capture("/usr/sbin/lsof", ["-nP", "-a", "-iTCP:\(port)", "-sTCP:LISTEN", "-Fpn"])
        try require(again == result,"监听所有者在复读时变化")
        observations[String(port)] = ["pid":Int(pid),"uid":0,"generation":token,"start":peer["process_start_us"]!,
                                      "kernelCDHash":pin.1,"inode":peer["expected_inode"]!,"device":peer["expected_dev"]!]

    }
    return observations
}
func serve(_ token: String) throws -> Never {
    try require(geteuid() == 0 && UUID(uuidString: token)?.uuidString == token, "需要本轮管理员代次")
    try requireGuest()
    try protectedGuest()
    _ = try attestSelf()
    let queue = DispatchQueue(label: "qa.control")
    var listeners = [NWListener]()
    for port: UInt16 in [19876, 19877] {
        let tcp = NWParameters.tcp
        tcp.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)
        let listener = try NWListener(using: tcp)
        listener.stateUpdateHandler = { state in if case .failed(let error) = state { NSLog("%@", error.localizedDescription); exit(77) } }
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            func read(_ prefix: Data) {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { chunk, _, done, error in
                    var data = prefix
                    if let chunk = chunk { data.append(chunk) }
                    guard error == nil, data.count < 8192 else { connection.cancel(); return }
                    let request = String(decoding: data, as: UTF8.self)
                    guard request.contains("\r\n\r\n") else { if done { connection.cancel() } else { read(data) }; return }
                    let parts = request.components(separatedBy: "\r\n")[0].split(separator: " ")
                    guard parts.count == 3 && parts[0] == "GET" else { connection.cancel(); return }
                    let resource = String(parts[1])
                    let body: String, mime: String
                    if port == 19876 && resource == "/\(token).pac" {
                        body = #"function FindProxyForURL(url,host){if(host=="cg-control.test")return "PROXY 127.0.0.1:19877";return "DIRECT";}"#
                        mime = "application/x-ns-proxy-autoconfig"
                    } else if port == 19877, let url = URL(string: resource), url.host == "cg-control.test", url.path.range(of: #"^/probe/[A-Za-z0-9-]{1,80}$"#, options: .regularExpression) != nil {
                        body = "proxy " + url.path; mime = "text/plain"
                    } else { connection.cancel(); return }
                    NSLog("M1 control port=%u request=%@ peer=%@", port, resource, String(describing: connection.endpoint))
                    let response = "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: \(mime)\r\nContent-Length: \(body.utf8.count)\r\n\r\n" + body
                    connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in connection.cancel() })
                }
            }
            read(Data())
        }
        listeners.append(listener); listener.start(queue: queue)
    }
    return withExtendedLifetime(listeners) { dispatchMain() }
}
#endif
