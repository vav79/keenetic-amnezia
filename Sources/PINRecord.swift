import Foundation
import Security
import CommonCrypto

struct PINRecord:Codable {
    let salt:Data
    let proof:Data
    var useTouch:Bool
    var failures=0
    var retry=Date.distantPast
    static func valid(_ pin:String)->Bool { pin.utf8.count==5 && pin.utf8.allSatisfy{ (48...57).contains($0) } }
    static func derive(_ pin:String,salt:Data)throws->Data{
        guard valid(pin),salt.count==32 else {throw Problem.invalid}
        var bytes=[UInt8](repeating:0,count:32)
        let code=pin.withCString { ptr in
            salt.withUnsafeBytes {buf in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),ptr,5,buf.bindMemory(to:UInt8.self).baseAddress,32,CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),300000,&bytes,32)
            }
        }
        guard code==kCCSuccess else {throw Problem.keychain}
        return Data(bytes)
    }
    init(pin:String,touch:Bool)throws {
        var b=[UInt8](repeating:0,count:32)
        guard SecRandomCopyBytes(kSecRandomDefault,b.count,&b)==errSecSuccess else {throw Problem.keychain}
        salt=Data(b);proof=try Self.derive(pin,salt:salt);useTouch=touch
    }
    mutating func check(_ input:String,now:Date=Date())throws->Bool{
        guard now>=retry else{return false}
        let entered=try Self.derive(input,salt:salt)
        guard proof.count==32 else {throw Problem.invalid}
        var diff:UInt8=0
        for (x,y) in zip(proof,entered){diff |= x ^ y}
        if diff==0{failures=0;retry = .distantPast;return true}
        failures=min(failures+1,20)
        if failures>=5{retry=now.addingTimeInterval(min(3600,30*pow(2,Double(failures-5))))}
        return false
    }
}
