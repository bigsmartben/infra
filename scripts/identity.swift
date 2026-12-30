// macOS only. One selected identity. Data and random password use anonymous pipes.
import Foundation
import Security
import CryptoKit

func stop() -> Never { exit(1) }
let input = FileHandle.standardInput.readDataToEndOfFile()
guard let obj = try JSONSerialization.jsonObject(with: input) as? [String:String],
      let password = obj["password"], !password.isEmpty else { stop() }
if let p12 = obj["p12"], let bytes = Data(base64Encoded: p12) {
    var result: CFArray?
    var options: [String: Any] = [kSecImportExportPassphrase as String: password]
    if let path = obj["temporaryKeychain"] {
        guard !FileManager.default.fileExists(atPath: path) else { stop() }
        var chain: SecKeychain?
        let random = UUID().uuidString + UUID().uuidString
        let status = random.withCString { buffer in
            SecKeychainCreate(path, UInt32(random.utf8.count), buffer, false, nil, &chain)
        }
        guard status == errSecSuccess, let isolated = chain else { stop() }
        options[kSecImportExportKeychain as String] = isolated
    }
    guard SecPKCS12Import(bytes as CFData, options as CFDictionary, &result) == errSecSuccess,
          let identities = result, CFArrayGetCount(identities) == 1 else { stop() }
} else {
    guard let expected = obj["fingerprint"] else { stop() }
    var result: CFTypeRef?
    let query = [kSecClass: kSecClassIdentity, kSecReturnRef: true, kSecMatchLimit: kSecMatchLimitAll] as CFDictionary
    guard SecItemCopyMatching(query, &result) == errSecSuccess,
          let identities = result as? [SecIdentity] else { stop() }
    let selected = identities.filter { identity in
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let leaf = cert else { return false }
        let hash = SHA256.hash(data: SecCertificateCopyData(leaf) as Data)
        return hash.map { String(format: "%02x", $0) }.joined() == expected
    }
    guard selected.count == 1 else { stop() }
    var params = SecItemImportExportKeyParameters()
    params.version = UInt32(SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION)
    let pass = password as CFString
    params.passphrase = Unmanaged.passUnretained(pass as CFTypeRef)
    var output: CFData?
    let status = withExtendedLifetime(pass) {
        SecItemExport(selected[0], .formatPKCS12, [], &params, &output)
    }
    guard status == errSecSuccess, let data = output else { stop() }
    FileHandle.standardOutput.write(data as Data)
}
