// Build-time only. The private key never leaves the temporary build directory.
import CryptoKit
import Foundation
let args = Array(CommandLine.arguments.dropFirst())
let url = URL(fileURLWithPath:args[1])
if args[0] == "key" {
    let key = Curve25519.Signing.PrivateKey()
    try key.rawRepresentation.write(to:url,options:.withoutOverwriting)
    print(key.publicKey.rawRepresentation.base64EncodedString())
} else {
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(contentsOf:url))
    let message = try Data(contentsOf:URL(fileURLWithPath:args[2]))
    let sig = try key.signature(for:message)
    let out = try JSONSerialization.data(withJSONObject:["payload":message.base64EncodedString(),"signature":sig.base64EncodedString()],options:.sortedKeys)
    try out.write(to:URL(fileURLWithPath:args[3]),options:.withoutOverwriting)
}
