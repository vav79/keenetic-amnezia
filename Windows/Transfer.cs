using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using Microsoft.Win32;

namespace DomSet {
partial class MainWindow {
    // Whitelist the portable fields before serializing to the shared helper.
    static object PlanFields(Site s,bool labels) => new {
        s.Name,s.Host,s.Router,s.Upstream,s.First,s.Hub,s.HubHost,s.HubPort,s.Place,
        Inventory=labels?s.Inventory:null
    };
    void TransferView(StackPanel main) {
        main.Children.Add(Text("Перенос объектов",26,ink,true));
        main.Children.Add(Text("Файл содержит планы подключения, группы и координаты. Пароли роутеров, ключи VPN, PIN и история остаются на устройстве."));
        var fields=Stack();
        main.Children.Add(Card(fields));
        var key=Secret(fields,"Пароль файла · 14–128 знаков",128);
        var status=Text("",15,warn,true);
        AutomationProperties.SetLiveSetting(status,AutomationLiveSetting.Polite);
        fields.Children.Add(status);
        var fill=Toggle(fields,"Дополнить пустые поля групп, координаты и недостающие подписи при совпадении имени и адреса",false);
        int ticket=epoch;
        fields.Children.Add(Button("Открыть файл и проверить",async ()=>{
            if(busy||ticket!=epoch)return;
            if(key.Password.Length==0){Announce(status,"Введите пароль файла.");key.Focus();return;}
            var choose=new OpenFileDialog{Filter="ДомСеть (*.domset)|*.domset",CheckFileExists=true};
            if(choose.ShowDialog(this)!=true||ticket!=epoch)return;
            string file;
            try {
                using(var stream=File.OpenRead(choose.FileName)){
                    if(stream.Length>524288)throw new IOException();
                    using(var rd=new StreamReader(stream,Encoding.ASCII,false))file=rd.ReadToEnd();
                }
            }catch{Announce(status,"Нужен файл .domset до 512 КБ.");return;}
            var data=new {Password=key.Password, Archive=file,FillMissing=fill.IsChecked==true,Existing=sites.Select(s=>PlanFields(s,fill.IsChecked==true)).ToArray()};
            key.Clear();busy=true;Announce(status,"Проверка…");
            var r=await Call(null,"importPlans",new Dictionary<string,object>{{"Catalogue",data}});
            if(ticket!=epoch)return;
            busy=false;Announce(status,r.Error!=""?r.Error:r.Message);
            if(r.Error!=""||r.Plans==null||r.Plans.Length==0||!Confirm(r.Message+"\nПрименить перенос?")||ticket!=epoch)return;
            var next=new List<Site>(sites);
            foreach(var p in r.Plans){
                if(p.Match>0){
                    if(p.Match>sites.Count)return;
                    var old=sites[p.Match-1];
                    if(old.Name!=p.Name||string.IsNullOrEmpty(p.Host)||!string.Equals(old.Host,p.Host,StringComparison.OrdinalIgnoreCase))return;
                    var loc=old.Place??new Place();
                    var tags=new Dictionary<string,Equipment>(old.Inventory??new Dictionary<string,Equipment>());
                    foreach(var tag in p.Inventory)if(!tags.ContainsKey(tag.Key))tags.Add(tag.Key,tag.Value);
                    next[p.Match-1]=old.WithLabels(new Place{Label=string.IsNullOrEmpty(loc.Label)?p.Place.Label:loc.Label,
                        Lat=string.IsNullOrEmpty(loc.Lat)?p.Place.Lat:loc.Lat,Lon=string.IsNullOrEmpty(loc.Lon)?p.Place.Lon:loc.Lon},tags);
                    continue;
                }
                next.Add(new Site{Name=p.Name,Host=p.Host,Router=p.Router,HubHost=p.HubHost,
                HubPort=p.HubPort,First=p.First,Hub=p.Hub,Upstream=p.Upstream,Place=p.Place,
                Inventory=p.Inventory,Draft=true});
            }
            try {Storage.Put("profiles",next);}catch{Announce(status,"Не удалось сохранить планы.");return;}
            sites=next;view="map";Render();
        }));
        if(sites.Count==0)return;
        var export=Stack();main.Children.Add(Card(export));
        export.Children.Add(Text("Экспорт",20,ink,true));
        var selected=sites.Select(s=>Toggle(export,s.Name,true)).ToArray();
        var labels=Toggle(export,"Включить подписи устройств, комнаты и MAC-адреса",true);
        var repeat=Secret(export,"Повторите пароль файла",128);
        export.Children.Add(Button("Создать зашифрованный файл",async ()=>{
            if(busy||ticket!=epoch)return;
            if(key.Password.Length==0||key.Password!=repeat.Password){
                Announce(status,"Введите одинаковый пароль в обоих полях.");repeat.Focus();return;
            }
            var data=new { Password=key.Password,Plans=sites.Where((s,i)=>selected[i].IsChecked==true)
                    .Select(s=>PlanFields(s,labels.IsChecked==true)).ToArray() };
            key.Clear();repeat.Clear();busy=true;Announce(status,"Шифрование…");
            var r=await Call(null,"exportPlans",new Dictionary<string,object>{{"Catalogue",data}});
            if(ticket!=epoch)return;
            busy=false;Announce(status,r.Error);
            if(r.Error!=""||r.Archive==null||!r.Archive.StartsWith("DOMSET1."))return;
            var save=new SaveFileDialog { Filter="ДомСеть (*.domset)|*.domset",FileName="ДомСеть.domset",DefaultExt=".domset" };
            if(save.ShowDialog(this)!=true||ticket!=epoch)return;
            try{
                using(var stream=new FileStream(save.FileName,FileMode.CreateNew,FileAccess.Write))
                using(var writer=new StreamWriter(stream,Encoding.ASCII))writer.Write(r.Archive);
                Announce(status,"Файл сохранён. Передайте пароль отдельно.");
            }catch{Announce(status,"Запись не удалась. Выберите новое имя файла.");}
        },true));
    }
}
}
