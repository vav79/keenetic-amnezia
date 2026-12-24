import SwiftUI

private enum Land {
    static let rings:[[CGPoint]]={
        guard let url=Bundle.main.url(forResource:"Land",withExtension:"txt"),let data=try? String(contentsOf:url,encoding:.utf8) else{return []}
        return data.split(separator:"\n").map{line in
            let a=line.split(separator:" ").compactMap{Double($0)}
            return stride(from:0,to:max(0,a.count-1),by:2).map{CGPoint(x:a[$0],y:a[$0+1])}
        }
    }()
}
struct RegionsView:View {
    @EnvironmentObject var model:Overview
    @Environment(\.dismiss) var dismiss
    @LocalState private var records=[UUID:Place]()
    @LocalState private var world=false
    @LocalState private var note=""
    private func title(_ s:Site)->String {
        let label=records[s.id]?.label ?? ""
        return label.isEmpty ? s.name:label
    }
    private var groups:[String:[Site]] {Dictionary(grouping:model.sites,by:title)}
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            HStack{
                Text("География и сеть").font(.title2.bold())
                Spacer()
                Toggle("Весь мир",isOn:$world)
                Button("Готово"){dismiss()}
            }
            ScrollView {
                VStack(alignment:.leading,spacing:12){
                    map.frame(height:270).clipShape(RoundedRectangle(cornerRadius:14))
                    Text("Контуры Natural Earth · локальные координаты. Укажите примерный центр населённого пункта или оставьте оба поля пустыми. Одинаковое название группы объединяет роутеры.").font(.callout).foregroundStyle(.secondary)
                    if !note.isEmpty {Text(note).bold()}
                    ForEach(groups.keys.sorted(),id:\.self){label in
                        Text(label).font(.title3.bold())
                        ForEach(groups[label] ?? []) { site in
                            PlacePanel(site:site,number:(model.sites.firstIndex(of:site) ?? 0)+1,place:records[site.id] ?? Place()){ p in
                                do {try model.db.save(p,file:Place.file(site.id));records[site.id]=p;note="Сохранено на Mac · "+site.name}
                                catch {note="Не удалось сохранить данные."}
                            }.id(site.id)
                        }
                    }
                }
            }
        }.padding(24).frame(width:800,height:720)
        .onAppear {for s in model.sites{records[s.id]=model.db.read(Place.self,Place.file(s.id)) ?? Place()}}
    }
    private var map:some View{
        let points=model.sites.enumerated().compactMap{ i,s -> (Int,CGPoint,Bool)? in
            guard let p=records[s.id]?.point else{return nil}
            return (i+1,p,model.state[s.id]?.live==true)
        }
        let xs=points.map{$0.1.x},ys=points.map{$0.1.y}
        let full=world || points.isEmpty
        let minX=full ? -180:(xs.min() ?? 0),maxX=full ? 180:(xs.max() ?? 0)
        let minY=full ? -90:(ys.min() ?? 0),maxY=full ? 90:(ys.max() ?? 0)
        return Canvas{ctx,size in
            let scale=min((size.width-60)/max(1,maxX-minX),(size.height-60)/max(1,maxY-minY))
            func project(_ p:CGPoint)->CGPoint{
                CGPoint(x:size.width/2+(p.x-(minX+maxX)/2)*scale,y:size.height/2-(p.y-(minY+maxY)/2)*scale)
            }
            for ring in Land.rings {
                var outline=Path()
                outline.addLines(ring.map(project));outline.closeSubpath()
                ctx.fill(outline,with:.color(Color(red:0.74,green:0.85,blue:0.8)))
            }
            let step=pow(10.0,ceil(log10(42/scale)))
            for n in -10...10 {
                for axis in 0...1 {
                    var path=Path()
                    let v=CGFloat(n)*step
                    let a=project(CGPoint(x:floor((minX+maxX)/2/step)*step+v,y:floor((minY+maxY)/2/step)*step+v))
                    path.move(to:axis==0 ? CGPoint(x:a.x,y:0):CGPoint(x:0,y:a.y))
                    path.addLine(to:axis==0 ? CGPoint(x:a.x,y:size.height):CGPoint(x:size.width,y:a.y))
                    ctx.stroke(path,with:.color(.black.opacity(0.08)))
                }
            }
            var used=[CGPoint]()
            for (n,p,live) in points {
                let origin=project(p)
                var a=origin
                while used.contains(where:{hypot($0.x-a.x,$0.y-a.y)<27}) && a.x<size.width-43 {a.x+=28}
                used.append(a)
                if a != origin {var line=Path();line.move(to:origin);line.addLine(to:a);ctx.stroke(line,with:.color(.gray))}
                ctx.fill(Path(ellipseIn:CGRect(x:a.x-13,y:a.y-13,width:26,height:26)),with:.color(live ? teal:.gray))
                ctx.draw(Text(String(n)).font(.caption.bold()).foregroundColor(.white),at:a)
            }
        }.background(Color(red:0.87,green:0.93,blue:0.97))
        .overlay(alignment:.bottomLeading){Text(points.isEmpty ? "Добавьте координаты ниже":"Зелёный · на связи    Серый · нет свежего ответа").font(.caption).padding(5).background(.regularMaterial)}
    }
}

private struct PlacePanel:View{
    @EnvironmentObject var model:Overview
    let site:Site
    let number:Int
    let place:Place
    var save:(Place)->Void
    @LocalState private var draft=Place()
    @LocalState private var error=""
    var body:some View{
        let reading=model.state[site.id]
        let clients=reading?.data?.clients ?? []
        let parts=Dictionary(grouping:clients){$0.segment ?? "Сегмент неизвестен"}
        VStack(alignment:.leading,spacing:10) {
            Text("\(number) · "+site.name+(reading?.live==true ? " · на связи":" · нет свежего ответа")).bold()
            DisclosureGroup("Провайдер → "+(site.upstream ? "роутер провайдера → ":"")+(reading?.data?.model ?? site.name)+" · клиентов \(clients.count)") {
                VStack(alignment:.leading,spacing:6) {
                    if reading?.live != true {Text("Последний доступный снимок").foregroundStyle(.secondary)}
                    if clients.isEmpty{Text("Нет данных о клиентах")}
                    ForEach(parts.keys.sorted(),id:\.self){segment in
                        Text("↳ "+segment).font(.headline)
                        ForEach(parts[segment] ?? []){c in
                            Text("    "+(c.mesh==true ? "Mesh · ":"")+c.name+" · "+c.details+(c.active==true ? " · в сети":" · нет связи"))
                        }
                    }
                }.frame(maxWidth:.infinity,alignment:.leading).padding(8)
            }
            HStack {
                TextField("Группа объектов",text:$draft.label)
                TextField("Широта",text:$draft.lat).frame(width:100)
                TextField("Долгота",text:$draft.lon).frame(width:100)
                Button("Сохранить"){
                    draft.label=String(draft.label.trimmingCharacters(in:.whitespacesAndNewlines).prefix(64))
                    draft.lat=draft.lat.trimmingCharacters(in:.whitespaces)
                    draft.lon=draft.lon.trimmingCharacters(in:.whitespaces)
                    guard (draft.lat.isEmpty && draft.lon.isEmpty) || draft.point != nil else{error="Широта от −90 до 90, долгота от −180 до 180.";return}
                    error="";save(draft)
                }
            }
            if !error.isEmpty {Text(error).foregroundStyle(.red)}
        }.panel().onAppear{draft=place}.onChange(of:place.label){_,_ in draft=place}
    }
}
