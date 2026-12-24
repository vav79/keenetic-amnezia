import SwiftUI

struct InventoryView:View {
    @EnvironmentObject var model:Overview
    @Environment(\.dismiss) var dismiss
    let site:Site
    @LocalState private var records=[String:Equipment]()
    @LocalState private var query=""
    @LocalState private var note=""
    var rows:[String:Client]{
        let clients=model.state[site.id]?.data?.clients ?? []
        let byKey=Dictionary(grouping:clients){$0.mac.lowercased()}
        return byKey.filter{$0.value.count==1 && $0.key != "00:00:00:00:00:00" && $0.key.range(of:"^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$",options:.regularExpression) != nil}.compactMapValues{$0.first}
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            HStack{
                Text("Инвентарь · "+site.name).font(.title2.bold())
                Spacer()
                Button("Готово"){dismiss()}
            }
            inventory
        }.frame(width:700,height:560,alignment:.topLeading).padding(24)
        .onAppear{records=model.db.read([String:Equipment].self,Equipment.file(site.id)) ?? [:]}
    }
    private var inventory:some View{
        let devices=rows
        let matches=Set(devices.keys).union(records.keys).filter{key in
            let e=records[key] ?? Equipment()
            let c=devices[key]
            let data=[key,e.alias,e.room,e.kind,e.vendor,c?.name ?? "",c?.vendor ?? "",c?.deviceKind ?? ""]
            return query.isEmpty || data.joined(separator:" ").localizedCaseInsensitiveContains(query)
        }
        let rooms=Dictionary(grouping:matches){key in
            let label=records[key]?.room ?? ""
            return label.isEmpty ? "Без комнаты":label
        }
        return VStack(alignment:.leading){
            Text("По уникальному MAC в пределах одного объекта. Изменения хранятся на Mac. После смены частного MAC потребуется новая привязка.").font(.callout).foregroundStyle(.secondary)
            TextField("Поиск по имени, комнате, типу, производителю или MAC",text:$query)
            if !note.isEmpty{Text(note).bold()}
            if rooms.isEmpty{Text("Нет устройств с уникальным MAC по этому запросу.")}
            ScrollView {
                LazyVStack(alignment:.leading,spacing:10){
                    ForEach(rooms.keys.sorted(),id:\.self){room in
                        Text(room).font(.title3.bold())
                        ForEach((rooms[room] ?? []).sorted(),id:\.self){key in
                            DevicePanel(mac:key,client:devices[key],live:model.state[site.id]?.live==true,tag:records[key] ?? Equipment()){value in
                                var next=records
                                next[key]=value==Equipment() ? nil:value
                                do{try model.db.save(next,file:Equipment.file(site.id));records=next;note="Инвентарь обновлён на Mac."}
                                catch{note="Не удалось сохранить инвентарь."}
                            }
                        }
                    }
                }
            }
        }
    }
}
private struct DevicePanel:View{
    let mac:String
    let client:Client?
    let live:Bool
    let tag:Equipment
    let save:(Equipment)->Void
    @LocalState private var draft=Equipment()
    var body:some View{
        let title=tag.alias.isEmpty ? (client?.name ?? mac):tag.alias
        let kind=tag.kind.isEmpty ? (client?.deviceKind ?? "Тип неизвестен"):tag.kind
        let vendor=tag.vendor.isEmpty ? (client?.vendor ?? "Производитель неизвестен"):tag.vendor
        return VStack(alignment:.leading,spacing:5){
            Text(title+" · "+kind+" · "+vendor).bold()
            Text(mac+" · "+(client==nil || !live ? "Нет свежего ответа":client?.active==true ? "В сети":"Вне сети")).font(.caption)
            DisclosureGroup("Изменить подписи"){
                VStack{
                    HStack{TextField("Имя",text:$draft.alias);TextField("Комната",text:$draft.room)}
                    HStack{TextField("Тип",text:$draft.kind);TextField("Производитель",text:$draft.vendor)}
                    HStack{
                        Button("Сохранить"){save(draft.clean)}
                        Button("Сбросить подписи"){draft=Equipment();save(draft)}
                    }
                }.padding(8)
            }
        }.panel().onAppear{draft=tag}.onChange(of:tag){_,new in draft=new}
    }
}
