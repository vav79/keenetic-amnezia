// Developer Mac only. The PFX lives outside the repository. No sync and no
// permanently trusted CLI tools. Reading it again requires Keychain approval.
import Foundation
import Security
import Darwin

func fail(_ status: OSStatus) -> Never {
    FileHandle.standardError.write(Data("Signing credential unavailable (\(status))\n".utf8))
    exit(1)
}
let label = "ДомСеть · Подпись Windows"
var item: [String:Any] = [
    kSecClass as String:kSecClassGenericPassword,
    kSecAttrService as String:"local.domset.release.windows.v1",
    kSecAttrAccount as String:"DomSet Windows Release"
]
guard CommandLine.arguments.count == 2 else { fail(errSecParam) }
switch CommandLine.arguments[1] {
case "create":
    guard isatty(STDIN_FILENO) == 0 else { fail(errSecParam) }
    var pass = FileHandle.standardInput.readDataToEndOfFile()
    guard pass.count == 64 else { fail(errSecParam) }
    var access: SecAccess?
    let created = SecAccessCreate(label as CFString, [] as CFArray, &access)
    guard created == errSecSuccess, let rules=access else { fail(created) }
    item[kSecAttrLabel as String] = label
    item[kSecAttrAccess as String] = rules
    item[kSecValueData as String] = pass
    let result = SecItemAdd(item as CFDictionary,nil)
    pass.resetBytes(in:0..<pass.count)
    if result != errSecSuccess { fail(result) }
case "read":
    var info = stat()
    guard fstat(STDOUT_FILENO,&info) == 0, info.st_mode & S_IFMT == S_IFIFO else { fail(errSecParam) }
    item[kSecReturnData as String] = true
    var value: CFTypeRef?
    let status = SecItemCopyMatching(item as CFDictionary,&value)
    guard status == errSecSuccess, var data=value as? Data, data.count == 64 else { fail(status) }
    FileHandle.standardOutput.write(data)
    data.resetBytes(in:0..<data.count)
default: fail(errSecParam)
}
