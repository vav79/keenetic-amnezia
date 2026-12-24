using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;

namespace DomSet {
partial class MainWindow {
    void Inventory(StackPanel main,Site s) {
        main.Children.Add(Button("Назад к роутеру",()=>{if(!busy){view="overview";Render();}}));
        main.Children.Add(Text("Инвентарь · "+s.Name,22,ink,true));
        var devices=Stack();
        main.Children.Add(devices);
        devices.Children.Add(Text("Подписи хранятся на этом компьютере по уникальному MAC в пределах объекта. При смене частного MAC создайте новую привязку.",14,gray));
        var live=(s.Reading?.Clients??new Client[0]).Where(c=>c.Mac!=null&&c.Mac!="00:00:00:00:00:00"&&Regex.IsMatch(c.Mac,"^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$"))
            .GroupBy(c=>c.Mac).Where(g=>g.Count()==1).ToDictionary(g=>g.Key,g=>g.First());
        var tags=s.Inventory??new Dictionary<string,Equipment>();
        var search=Input(devices,"Поиск по имени, MAC, комнате, типу или производителю");
        var roomRows=Stack();devices.Children.Add(roomRows);
        Action draw=()=>{
            roomRows.Children.Clear();
            var keys=live.Keys.Union(tags.Keys).OrderBy(k=>k);
            var groups=keys.GroupBy(k=>tags.ContainsKey(k)&&!String.IsNullOrEmpty(tags[k].Room)?tags[k].Room:"Без комнаты");
            foreach(var group in groups.OrderBy(g=>g.Key)){
                bool first=true;
                foreach(string key in group){
                    Client c;live.TryGetValue(key,out c);
                    var t=tags.ContainsKey(key)?tags[key]:new Equipment();
                    var title=String.IsNullOrEmpty(t.Alias)?(c?.Name??key):t.Alias;
                    var kind=String.IsNullOrEmpty(t.Kind)?c?.Kind:t.Kind;
                    var vendor=String.IsNullOrEmpty(t.Vendor)?c?.Vendor:t.Vendor;
                    if(String.Join(" ",new[]{group.Key,title,key,c?.Name,kind,vendor}).IndexOf(search.Text,StringComparison.CurrentCultureIgnoreCase)<0)continue;
                    if(first){roomRows.Children.Add(Text(group.Key,17,teal,true));first=false;}
                    var card=Stack();
                    card.Children.Add(Text(title+" · "+(String.IsNullOrEmpty(kind)?"Тип неизвестен":kind)+" · "+(String.IsNullOrEmpty(vendor)?"Производитель неизвестен":vendor),16,ink,true));
                    card.Children.Add(Text(key+" · "+(c==null?"Нет свежего ответа":c.Active?"В сети":"Вне сети"),14,gray));
                    var form=Stack();
                    var name=Input(form,"Имя",t.Alias);var room=Input(form,"Комната",t.Room);
                    var type=Input(form,"Тип",t.Kind);var make=Input(form,"Производитель",t.Vendor);
                    foreach(var f in new[]{name,room,type,make})f.MaxLength=64;
                    form.Children.Add(Button("Сохранить на компьютере",()=>{
                        if(busy||sites==null||s!=sites[index])return;
                        var next=new Dictionary<string,Equipment>(tags);
                        var item=new Equipment{Alias=name.Text.Trim(),Room=room.Text.Trim(),Kind=type.Text.Trim(),Vendor=make.Text.Trim()};
                        if(item.Alias+item.Room+item.Kind+item.Vendor=="")next.Remove(key);else next[key]=item;
                        s.Inventory=next;
                        try{Storage.Put("profiles",sites);}catch{s.Inventory=tags;Error("Подписи не сохранены.");return;}
                        Render();
                    }));
                    card.Children.Add(new Expander{Header="Изменить подписи · очистите все поля для сброса",Content=form,Margin=gap(6)});
                    roomRows.Children.Add(Card(card));
                }
            }
            if(roomRows.Children.Count==0)roomRows.Children.Add(Text("Нет устройств с уникальным MAC по этому запросу.",14,gray));
        };
        search.TextChanged+=(sender,e)=>draw();draw();
    }
}
}
