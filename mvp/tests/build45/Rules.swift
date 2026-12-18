// Ephemeral synthetic issuer. The production decoder is compiled with only
// the admin public-key lookup replaced. No product runtime or key files.
let signer = Curve25519.Signing.PrivateKey()
func envelope(_ domains: [String]?) throws -> Data {
    let relay: [String: Any] = [
        "server":"192.0.2.1", "port":443, "sni":"relay.invalid",
        "uuid":"00000000-0000-4000-8000-000000000001",
        "public_key":String(repeating:"A",count:43),"short_id":"1122334455667788"
    ]
    var constraints: [String: Any] = ["expected_exit_ip":"192.0.2.2","probe_urls":[]]
    constraints["claude_domains"] = domains
    let data = try JSONSerialization.data(withJSONObject: ["relay":relay, "constraints":constraints])
    let key = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: Data("claude-guard:singapore-fixed-exit:release:v1".utf8) + signer.publicKey.rawRepresentation),
        salt: Data("claude-guard:teamkey:aes256gcm:salt:v1".utf8),
        info: Data("claude-guard-teamkey-cipher-v1".utf8), outputByteCount:32)
    let aad = Data("claude-guard.teamkey.v1\0".utf8) + Data([0,0,0,1])
    let box = try AES.GCM.seal(data, using:key, authenticating:aad)
    let nonce = Data(box.nonce)
    let ct = box.ciphertext + box.tag
    var count = UInt32(ct.count).bigEndian
    let bytes = aad + Data([0,0,0,12]) + nonce + Data(bytes:&count,count:4) + ct
    let sig = try signer.signature(for:bytes)
    return try JSONSerialization.data(withJSONObject: ["v":1,"nonce":nonce.base64EncodedString(),
        "ciphertext":ct.base64EncodedString(),"signature":sig.base64EncodedString()])
}

func render(_ raw: Data) throws -> [String] {
    let tk = try TeamKeyReader.decode(raw)
    let tun = try ConfigBuilder.tunConfig(tk,physInterface:"en0")
    let mixed = try ConfigBuilder.mixedConfig(tk,port:10807)
    for yaml in [tun,mixed] {
        precondition(rulesSelftest(yaml,domains:tk.constraints.claudeDomains).ok)
    }
    return [tun,mixed]
}

let cases = ["empty":[],"legacy":["example.org","claude.ai","example.org"],
             "fresh":["example.net"],"apex":["claudemcpcontent.com"]]
let root = URL(fileURLWithPath:CommandLine.arguments[1])
for (name, domains) in cases {
    let path = root.appendingPathComponent(name+".fixture")
    if CommandLine.arguments[2] == "issue" {
        try envelope(domains).write(to:path)
        try signer.publicKey.rawRepresentation.write(to:root.appendingPathComponent("test.pub"))
    }
    if CommandLine.arguments[2] == "issue" { continue }
    for (n,yaml) in try render(Data(contentsOf:path)).enumerated() {
        try yaml.write(to:root.appendingPathComponent(name+String(n)+".yaml"),atomically:false,encoding:.utf8)
    }
}
if CommandLine.arguments[2] == "issue" {
    try envelope(nil).write(to:root.appendingPathComponent("missing"))
    try envelope(["*.claudemcpcontent.com"]).write(to:root.appendingPathComponent("star"))
} else {
    let raw = try Data(contentsOf:root.appendingPathComponent("empty.fixture"))
    var obj = try JSONSerialization.jsonObject(with:raw) as! [String:Any]
    obj["signature"] = Data(repeating:0,count:64).base64EncodedString()
    let bad = try JSONSerialization.data(withJSONObject:obj)
    for invalid in try [Data(),bad,Data(contentsOf:root.appendingPathComponent("missing")),
                     Data(contentsOf:root.appendingPathComponent("star"))] {
        precondition((try? render(invalid)) == nil)
    }
}
