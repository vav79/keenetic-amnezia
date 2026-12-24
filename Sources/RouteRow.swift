import SwiftUI
import AppKit
import Foundation

struct ClientTraffic: Decodable {
    let Total, Unknown: Int
    var Notice:String?
    let Paths: [Path]
    struct Path: Decodable, Identifiable {
        let ID, Name, Local: String
        let Count, Replies: Int
        var id: String { self.ID }
        var title: String { Name.isEmpty || Name == id ? id : "\(Name) (\(id))" }
        var summary: String { "\(title) · соединений \(Count), с ответом \(Replies)" }

        func server(in links: [VPNAnswer.VPNLine]) -> String? {
            let expected = Name.isEmpty ? self.ID : Name
            guard self.ID.range(of:"^Wireguard[0-9]{1,3}$",options:.regularExpression) != nil,
                  let link=links.first(where:{ $0.ID == self.ID }),
                  link.IP==Local, link.Name==expected, !link.Protected, link.Enabled, link.Active else {return nil}
            let pair=link.Endpoint.split(separator:":",omittingEmptySubsequences:false)
            guard pair.count==2,let port=UInt16(pair[1]),port>0,GeoIP.publicV4(String(pair[0])) else{return nil}
            return String(pair[0])
        }
    }
}

struct RouteResult: Identifiable {
    let id=UUID()
    let when=Date()
    let mac:String
    let traffic:ClientTraffic?
    let error:String?
    var summary:String {
        if let error {return error}
        guard let traffic else {return "Проверка недоступна. Обновите список устройств."}
        if traffic.Total==0 {return "Нет внешних IPv4-соединений. Откройте сайт на устройстве и повторите проверку."}
        return "Внешние IPv4-соединения · \(traffic.Total)"
    }
    @MainActor func announce(){
        AccessibilityNotification.Announcement(([summary]+(traffic?.Paths.map(\.summary) ?? [])).joined(separator:". ")).post()
    }
}

struct RouteRow:View {
    let name,mac:String
    let checking:Bool
    let result:RouteResult?
    let links:[VPNAnswer.VPNLine]
    let check:()->Void
    var body: some View {
        VStack(alignment:.leading,spacing:8) {
            HStack(spacing:10){
                Button("Проверить маршрут",action:check)
                    .accessibilityLabel("Проверить маршрут · \(name), \(mac.suffix(5))")
                    .accessibilityHint("Показать активные IPv4-соединения без изменения настроек.")
                    .disabled(checking)
                if checking { ProgressView("Проверяю соединения…").controlSize(.small) }
                if let result { Text(result.when,style:.time).font(.callout).monospacedDigit() }
            }
            if let result {
                VStack(alignment:.leading,spacing:7){
                    Text(result.summary).font(.headline).accessibilityAddTraits(.isHeader)
                    if let traffic=result.traffic,traffic.Total>0 {
                        if let hint=traffic.Notice,!hint.isEmpty{Text(hint).bold()}
                        ForEach(traffic.Paths){ path in
                            Text(path.summary).monospacedDigit()
                            if let ip=path.server(in:links) { RegionRow(ip:ip).id(ip) }
                        }
                        if traffic.Unknown>0 {Text("Не удалось определить выход для \(traffic.Unknown) соединений.")}
                        Text("Снимок NAT за один момент. IPv6 и внешний IP устройства не проверялись.").font(.callout)
                    }
                }.id(result.id).fixedSize(horizontal:false,vertical:true)
            }
        }.frame(maxWidth:.infinity,alignment:.leading)
    }
}

private final class RegionTransport:NSObject,URLSessionTaskDelegate {
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,
                    newRequest request:URLRequest,completionHandler:@escaping(URLRequest?)->Void) {
        completionHandler(nil)
    }
}

enum GeoIP {
    static func publicV4(_ s:String)->Bool {
        let o=s.split(separator:".").compactMap{UInt8($0)}
        guard o.count==4,o.map({String($0)}).joined(separator:".")==s else{return false}
        let (a,b,c)=(o[0],o[1],o[2])
        if a==0 || a>=224 || a==10 || a==127 || (a==169 && b==254) {return false}
        if a==192 && (b==168 || (b==0 && (c==0 || c==2)) || (b==88 && c==99)) {return false}
        if a==172 && (16...31).contains(b) {return false}
        if a==100 && (64...127).contains(b) {return false}
        if a==198 && (b==18 || b==19 || (b==51 && c==100)) {return false}
        return !(a==203 && b==0 && c==113)
    }
    static func parse(_ bytes:Data,ip:String)throws->String{
        struct Reply: Decodable { let ip:String;let success:Bool;let country,region,city:String? }
        let r=try JSONDecoder().decode(Reply.self,from:bytes)
        guard r.success,r.ip==ip,let country=r.country,!country.isEmpty else {throw URLError(.badServerResponse)}
        var fields=[String]()
        for field in [r.city,r.region,country].compactMap({$0}){
            guard field.count<=100,field.unicodeScalars.allSatisfy({!CharacterSet.controlCharacters.contains($0)}) else {
                throw URLError(.cannotParseResponse)
            }
            if !field.isEmpty && !fields.contains(field) {fields.append(field)}
        }
        return fields.joined(separator:", ")
    }
    static func lookup(_ ip:String) async throws->String {
        guard publicV4(ip),let url=URL(string:"https://ipwho.is/\(ip)?lang=ru&fields=ip,success,country,region,city") else {throw URLError(.badURL)}
        let config=URLSessionConfiguration.ephemeral
        config.urlCache=nil;config.httpCookieStorage=nil;config.httpShouldSetCookies=false
        config.urlCredentialStorage=nil;config.timeoutIntervalForResource=10
        let session=URLSession(configuration:config,delegate:RegionTransport(),delegateQueue:nil)
        defer {session.invalidateAndCancel()}
        let (stream,response)=try await session.bytes(from:url)
        guard let http=response as? HTTPURLResponse,http.statusCode==200,http.url==url,
              response.expectedContentLength<=16384 else {throw URLError(.badServerResponse)}
        var buffer=Data()
        for try await byte in stream {
            guard buffer.count<16384 else {throw URLError(.dataLengthExceedsMaximum)}
            buffer.append(byte)
        }
        return try parse(buffer,ip:ip)
    }
}
private struct RegionRow:View {
    let ip:String
    @LocalState private var value=""
    @LocalState private var work:Task<Void,Never>?
    var body:some View {
        VStack(alignment:.leading,spacing:6){
            Text("IPv4 узла подключения · \(ip)").textSelection(.enabled)
            if !value.isEmpty {Text(value).fontWeight(.medium)}
            HStack{
                Button("Проверить регион узла"){
                    work=Task {
                        let description:String
                        do {description=try await GeoIP.lookup(ip)}
                        catch {description="Регион недоступен. Повторите запрос позже."}
                        guard !Task.isCancelled else{return}
                        value=description
                        work=nil
                        AccessibilityNotification.Announcement(description).post()
                    }
                }.disabled(work != nil).accessibilityLabel("Проверить регион узла \(ip)")
                  .accessibilityHint("Передать адрес узла в ipwho.is с этого Mac.")
                if work != nil { ProgressView("Запрашиваю регион…").controlSize(.small) }
            }
            Text("При каскаде показан промежуточный узел. По нажатию ipwho.is получит адрес узла и увидит внешний IP этого Mac. Регион определяется приблизительно.").font(.callout)
        }.onDisappear {work?.cancel();work=nil}
    }
}
