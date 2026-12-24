using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

namespace DomSet {
partial class MainWindow {
    static readonly string[] SetupNames={"Локально","VPN управления","AmneziaWG","Свой VPS","Центральный Keenetic"};
    static readonly string[] SetupModes={"lan","vpn","awg","vps","hub"};
    bool reserveReads;
    void BeginSetup() {
        bool seen=true;
        reserveReads=false;
        try {
            var options=Storage.Get<Dictionary<string,bool>>("setup50");
            seen=options!=null;
            if(seen) options.TryGetValue("reserve",out reserveReads);
        } catch {return;}
        if(!seen && sites.Count==0) Wizard();
    }
    void Wizard(int mode=-1) {
        if(busy || sites==null)return;
        var p=Stack();
        p.MaxWidth=640;
        p.Margin=gap(22);
        mapSearch=null;
        activePage=null;
        frame.Children.Clear();
        frame.Children.Add(Scroll(p));
        int ticket=epoch;
        void SaveOption(bool enabled) {
            Storage.Put("setup50",new Dictionary<string,bool>{{"reserve",enabled}});
            reserveReads=enabled;
        }
        if(mode<0){
            p.Children.Add(Text("Первое подключение",26,ink,true));
            p.Children.Add(Text("1 из 3  ·  Выберите способ доступа",15,teal,true));
            for(int i=0;i<SetupNames.Length;i++){
                if(i==0)p.Children.Add(Text("В своей сети достаточно Wi-Fi или кабеля. Для удалённого входа выберите профиль этого ПК.",15,gray));
                if(i==3)p.Children.Add(Text("Нужен новый VPN? Роутер за NAT может сам подключаться к выбранному узлу.",15,gray));
                int choice=i;
                p.Children.Add(Button(SetupNames[i],()=>Wizard(choice)));
            }
            p.Children.Add(Button("Перенести из .domset",()=>{view="transfer";Render();}));
            if(sites.Count>0){
                var option=Toggle(p,"Резервный VPN при опросе",reserveReads);
                p.Children.Add(Text("Для двух обычных VPN. При подключённом DomSet Hub резерв для опроса включён автоматически.",14,gray));
                option.Click+=(o,e)=>{
                    try{SaveOption(option.IsChecked==true);}
                    catch{option.IsChecked=reserveReads;Error("Настройка не сохранена.");}
                };
            } else {
                try{SaveOption(false);} catch{p.Children.Add(Text("Настройки мастера недоступны.",14,warn));}
            }
        } else {
            p.Children.Add(Text(SetupNames[mode],25,ink,true));
            p.Children.Add(Text("2 из 3  ·  Подготовка",15,teal,true));
            bool hub=mode>=3;
            var input=Stack();
            if(hub){
                p.Children.Add(Text("Проверка плана выполняется на этом ПК. Доступность узла и занятость порта проверяются отдельно.",15,gray));
                p.Children.Add(input);
            }
            var server=Input(input,"Публичный IPv4 узла","");
            var port=Input(input,"Порт UDP","51871");
            var segment=Input(input,"Номер сети · 1–254","1");
            var output=Stack();
            async void Review(){
                if(!p.IsEnabled || ticket!=epoch)return;
                string address=server.Text.Trim(),udp=port.Text.Trim(),network=segment.Text.Trim();
                p.IsEnabled=false;
                var r=await Call(null,"onboard",new Dictionary<string,object>{{"Onboard",
                   new {Mode=SetupModes[mode],Server=address,Port=udp,Segment=network}}});
                if(ticket!=epoch||sites==null||!frame.IsAncestorOf(p))return;
                p.IsEnabled=true;
                output.Children.Clear();
                if(!String.IsNullOrEmpty(r.Error)){output.Children.Add(Text(r.Error,16,warn));return;}
                input.IsEnabled=false;
                output.Children.Add(Text(r.Message,16,ink));
                string net="10.176."+network+".";
                Site draft=hub?new Site{Hub=mode-3,HubHost=address,HubPort=udp,ClientIP=net+"3",Router=net+"2"}:null;
                output.Children.Add(Button(hub?"Профиль готов · продолжить":"Далее · данные объекта",
                    ()=>Editor(null,choice:mode,planSeed:draft),true));
                if(hub)output.Children.Add(Button("Изменить параметры",()=>Wizard(mode)));
            }
            if(hub)input.Children.Add(Button("Проверить план",Review,true));
            p.Children.Add(output);
            p.Children.Add(Button("Другой способ",()=>Wizard()));
            if(!hub)Review();
        }
        p.Children.Add(Button("К карте",()=>{view="map";Render();}));
    }
}
}
