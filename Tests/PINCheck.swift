import Foundation

@main struct LockChecks {
    static func main() throws {
        for s in ["1", "1234", "000001","٣٣٣٣٣","32A33"," 0000"]{precondition(!PINRecord.valid(s))}
        let value="01234", start=Date()
        var a=try PINRecord(pin:value,touch:true)
        let other=try PINRecord(pin:value,touch:false)
        precondition(a.proof != other.proof && a.salt != other.salt)
        for i in 1...5{
            let result=try a.check("12345",now:start)
            precondition(!result && a.failures==i)
        }
        let blob=try JSONEncoder().encode(a)
        let fields=try JSONSerialization.jsonObject(with:blob) as! [String:Any]
        precondition(fields["pin"]==nil && fields["proof"] as? String != value)
        var saved=try JSONDecoder().decode(PINRecord.self,from:blob)
        let blocked=try saved.check(value,now:start.addingTimeInterval(29))
        precondition(!blocked && saved.useTouch)
        let allowed=try saved.check(value,now:start.addingTimeInterval(31))
        precondition(allowed && saved.failures==0)
        print("OK · Swift PIN / retry / persistence")
    }
}
