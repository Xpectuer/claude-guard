#if GUEST
import Darwin
import Foundation
import Network

@_silgen_name("running_image")
private func image(_ pid: pid_t, _ path: UnsafePointer<CChar>, _ digest: UnsafeMutablePointer<UInt8>) -> Int32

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
    let path = Bundle.main.executableURL!.resolvingSymlinksInPath().path
    var local = [UInt8](repeating: 0, count: 20)
    try require(image(getpid(), path, &local) == 0, "QA 驱动映像未核准")
    var observations = Group()
    for port in [19876, 19877] {
        let result = try capture("/usr/sbin/lsof", ["-nP", "-a", "-iTCP:\(port)", "-sTCP:LISTEN", "-Fpn"])
        let lines = result.split(separator: "\n")
        let ids = lines.filter { $0.hasPrefix("p") }, names = lines.filter { $0.hasPrefix("n") }
        guard ids.count == 1, let pid = Int32(ids[0].dropFirst()), names == ["n127.0.0.1:\(port)"] else { throw Failure("实际回环监听不唯一") }
        var peer = [UInt8](repeating: 0, count: 20)
        try require(image(pid, path, &peer) == 0 && peer == local, "监听者映像已换主")
        let owner = try capture("/bin/ps", ["-p", String(pid), "-o", "uid=,lstart=,command="]).trimmingCharacters(in: .whitespacesAndNewlines)
        try require(owner.split(separator: " ").first == "0" && owner.hasSuffix(" serve " + token), "监听者代次不符")
        observations[String(port)] = ["pid": Int(pid), "owner": owner, "kernelCDHash": Data(peer), "path": path]
    }
    return observations
}
func serve(_ token: String) throws -> Never {
    try require(geteuid() == 0 && UUID(uuidString: token)?.uuidString == token, "需要本轮管理员代次")
    try requireGuest()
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
