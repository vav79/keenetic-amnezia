import Foundation
import Security
import CryptoKit

@main struct ProfileCheck {
    static func main() throws {
        for size in [48, 120000] {
            let pipe=Pipe(), frame=Data(repeating:65,count:size)+Data([10])
            DispatchQueue.global().async {try? pipe.fileHandleForWriting.write(contentsOf:frame)}
            let result=try TunnelSession.readFrame(pipe.fileHandleForReading)
            precondition(result==frame)
            try pipe.fileHandleForWriting.close()
        }
        print("OK · short and large replies arrive without waiting for pipe closure")
        // Every run owns a new UUID. No existing site or credential is opened.
        let id=UUID()
        var site=Site(id:id,name:"Unit",base:"https://router.example.org",upstream:false,autoMode:.enabled)
        let setup=MacTunnel.Setup(owner:id,client:"10.242.38.10",router:"10.242.38.2",endpoint:"192.0.2.1:51820",
                  options:["h1":"100-300"],peerKey:Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation,
                  psk:Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        let publicKey=try MacTunnel.create(setup,for:site)
        defer {try? MacTunnel.remove(id)}
        let profile=try MacTunnel.read(for:site)
        precondition((try? MacTunnel.addImported(profile,management:false))==nil)
        let retained=try MacTunnel.read(for:site)
        precondition(retained.privateKey==profile.privateKey)
        let derived=try Curve25519.KeyAgreement.PrivateKey(rawRepresentation:profile.privateKey).publicKey.rawRepresentation
        precondition(publicKey==derived)
        precondition((try? MacTunnel.create(setup,for:site))==nil)
        site.useMacTunnel=true
        let management=MacTunnel.Setup(owner:id,client:"10.244.47.10",router:"10.244.47.2",endpoint:"192.0.2.1:51321",
            options:["jc":"4","s1":"52","h2":"23500007"],peerKey:setup.peerKey,psk:setup.psk)
        precondition((try? site.select(.management))==nil)
        let pub2=try MacTunnel.create(management,for:site,management:true)
        defer {try? MacTunnel.remove(id,management:true)}
        precondition(pub2 != publicKey)
        let original=site
        site.useManagementTunnel=false
        try site.select(.management)
        let m=try MacTunnel.read(for:site)
        precondition(m.router==management.router && m.options==management.options && site.useMacTunnel==false)
        // Two sites with independent management identities on the same host.
        // Neither the live library nor any enrolled account is opened here.
        do {
            let secondID=UUID()
            var second=Site(id:secondID,name:"Second",base:"https://second.example.org",upstream:true,autoMode:.enabled)
            let secondSetup=MacTunnel.Setup(owner:secondID,client:"10.244.48.10",router:"10.244.48.2",
                endpoint:"192.0.2.1:51322",options:management.options,
                peerKey:Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation,
                psk:Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
            precondition((try? MacTunnel.create(secondSetup,for:site,management:true))==nil)
            let secondPub=try MacTunnel.create(secondSetup,for:second,management:true)
            defer {try? MacTunnel.remove(secondID,management:true)}
            let beforeActivation=second
            second.useManagementTunnel=true
            try second.select(.management)
            let other=try MacTunnel.read(for:second)
            precondition(other.router==secondSetup.router && other.client==secondSetup.client)
            precondition(other.endpoint==secondSetup.endpoint && other.owner==secondID)
            precondition(other.privateKey != m.privateKey && other.peerKey != m.peerKey && secondPub != pub2)
            precondition((try? MacTunnel.discardStaged(beforeActivation,expected:pub2.base64EncodedData()))==nil)
            var mismatched=second
            mismatched.base=site.base
            precondition((try? MacTunnel.read(for:mismatched))==nil)
            try MacTunnel.discardStaged(beforeActivation,expected:secondPub.base64EncodedData())
            precondition((try? MacTunnel.read(for:second))==nil)
            let survivor=try MacTunnel.read(for:site)
            precondition(survivor.privateKey==m.privateKey && survivor.psk==m.psk && survivor.endpoint==m.endpoint)
            print("OK · two management sites, separate keys, cross-site rejection, isolated rollback")
        }
        let round=try JSONDecoder().decode(Site.self,from:JSONEncoder().encode(site))
        precondition(round.link == .management)
        precondition((try? MacTunnel.discardStaged(original,expected:publicKey.base64EncodedData()))==nil)
        precondition((try? MacTunnel.discardStaged(site,expected:pub2.base64EncodedData()))==nil)
        try MacTunnel.discardStaged(original,expected:pub2.base64EncodedData())
        precondition((try? MacTunnel.read(for:site))==nil)
        try site.select(.local)
        precondition(site.link == .local && site.useMacTunnel==false && site.useManagementTunnel==false)
        try site.select(.amnezia)
        let old=try MacTunnel.read(for:site)
        precondition(old.privateKey == profile.privateKey && old.router==setup.router)
        print("OK · management profile, cleanup, no fallback on missing key, previous profile retained")
        let serialized=try JSONEncoder().encode(site)
        let body=String(decoding:serialized,as:UTF8.self)
        precondition(!body.contains(profile.privateKey.base64EncodedString()))
        precondition(!body.contains("psk") && !body.contains("endpoint") && !body.contains("privateKey"))
        site.base="https://another.example.org"
        precondition((try? MacTunnel.read(for:site))==nil)
        try MacTunnel.remove(id)
        site.base="https://router.example.org"
        precondition((try? MacTunnel.read(for:site))==nil)
        try MacTunnel.addImported(profile,management:false)
        let imported=try MacTunnel.read(for:site)
        precondition(imported.router==profile.router && imported.privateKey==profile.privateKey)
        try MacTunnel.remove(id)
        print("OK · ephemeral profile, private key in local Keychain, duplicate refusal, origin binding, cleanup")
    }
}
