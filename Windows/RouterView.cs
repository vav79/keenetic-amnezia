using System;
using System.Linq;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;

namespace DomSet
{
partial class MainWindow
{
    Border Badge(string text, Brush color)
    {
        var row = new DockPanel();
        DockIn(row,new Border { Width=7,Height=7,CornerRadius=new CornerRadius(4),
            VerticalAlignment=VerticalAlignment.Center,Background=color,Margin=new Thickness(0,0,6,0) },Dock.Left);
        row.Children.Add(Caption(text,12,color,true));
        return new Border { Child=row, Background=color==teal?selectedFill:soft, CornerRadius=new CornerRadius(14),
            Padding=new Thickness(10,4,10,4), Margin=new Thickness(6,0,0,0),VerticalAlignment=VerticalAlignment.Center };
    }

    void RouterHeading(StackPanel main,Site s)
    {
        var header = new DockPanel { Margin=new Thickness(0,0,0,8) };
        var buttons = Stack(true);
        buttons.IsEnabled = !busy;
        if (s.Enrolled) buttons.Children.Add(Tool("Проверить","refresh",()=>{view="overview";Refresh();}));
        if (!s.Draft) buttons.Children.Add(Button("Профиль",()=>Editor(s)));
        buttons.VerticalAlignment=VerticalAlignment.Center;
        DockIn(header,buttons,Dock.Right);
        var name = Stack();
        name.Children.Add(Caption(s.Name,25,ink,true));
        string model = s.Reading?.Model ?? s.Model;
        if (!String.IsNullOrEmpty(model)) name.Children.Add(Caption(model+
            (String.IsNullOrEmpty(s.Reading?.OS)?"":"  ·  KeeneticOS "+s.Reading.OS),14,gray,true));
        header.Children.Add(name);
        main.Children.Add(header);
        if (s.Draft) return;
        var path = new DockPanel {Margin=new Thickness(0,1,0,6)};
        bool failed = s.Reading==null && s.CheckedAt!=null && !busy;
        var badge = Badge(failed ? "Ошибка проверки" : s.Reading!=null ? "На связи" : s.State,
            failed ? amber : s.Reading!=null ? teal : gray);
        DockIn(path,badge,Dock.Right);
        path.Children.Add(LabeledSymbol(s.Managed?"vpn":"globe",
            s.ReadPath+(s.Upstream?"  ·  В настройках указан шлюз провайдера":""),
            s.Managed?teal:gray,13,true));
        main.Children.Add(path);
        if(s.Enrolled && !s.Manual && view=="overview") {
            if(s.Managed && !String.IsNullOrEmpty(s.Pin) && !String.IsNullOrEmpty(s.Model))
                HubControls(main,s);
            if(s.HubActive) return;
            var routes = new WrapPanel { IsEnabled=!busy };
            AutomationProperties.SetName(routes,"Способ подключения");
            for (int i=0;i<3;i++) {
                var trial=s.TryRoute(i);
                if(trial==null) continue;
                var choice=Button(trial.RouteName,async ()=>{
                    int ticket=epoch,slot=index;
                    if(busy||sites[slot]!=s)return;
                    busy=true;routes.IsEnabled=false;
                    var progress=Text("Проверяю подключение · "+trial.RouteName+"…",13,teal);
                    main.Children.Add(progress);
                    var reply=await Call(trial,"read",new Dictionary<string,object>{{"FirstLogin",true}});
                    if(ticket!=epoch)return;
                    busy=false;routes.IsEnabled=true;main.Children.Remove(progress);
                    if(index!=slot||sites[slot]!=s)return;
                    if(reply.Error!="" || !trial.Accepts(reply.Pin,reply.Model)) {
                        Error((String.IsNullOrEmpty(reply.Error)?"Панель или модель не совпала.":reply.Error)+" Прежнее подключение сохранено.");
                        return;
                    }
                    Result(trial,reply);
                    var next=new List<Site>(sites);
                    next[slot]=trial;
                    try { Storage.Put("profiles",next); }
                    catch {Error("Не удалось сохранить подключение. Прежний профиль оставлен.");return;}
                    sites=next;Render();
                });
                Selected(choice,i==s.Route);
                choice.IsEnabled=i!=s.Route;
                if(i==s.Route){choice.Background=strongFill;choice.Foreground=onStrong;}
                AutomationProperties.SetHelpText(choice,"Смена пути только после подтверждения входа и модели.");
                routes.Children.Add(choice);
            }
            if(routes.Children.Count>1)main.Children.Add(routes);
        }
    }

    void RouterSections(StackPanel main,Site s)
    {
        var row = new WrapPanel { Margin=new Thickness(0,7,0,8), IsEnabled=!busy };
        var tabs = Stack(true);
        AutomationProperties.SetName(tabs,"Разделы объекта");
        void Segment(string label,string section) {
            var b=Button(label,()=>Switch(section));
            Selected(b,view==section);
            b.MinWidth=84;
            if (view==section) {
                b.Background=strongFill;
                b.Foreground=onStrong;
            }
            tabs.Children.Add(b);
        }
        Segment("Сводка","overview");
        Segment("VPN","vpn");
        Segment("Устройства","clients");
        row.Children.Add(new Border { Background=soft,CornerRadius=new CornerRadius(10),Child=tabs,
                                      Margin=new Thickness(0,0,9,0) });
        row.Children.Add(Tool("Проверить безопасность","shield",()=>Review(s),view=="security"));
        if (s.Manual) row.Children.Add(Button("Закрыть сеанс",()=>{
            s.Reading=null; s.CheckedAt=null; s.Latest=null;
            s.V4Key=s.Token=s.Digest=s.Realm=null;
            ChangeView("overview");
        }));
        main.Children.Add(row);
    }

    void RouterMetrics(StackPanel main,Answer data)
    {
        var metrics=Metrics(main);
        var o=data.Overview;
        var first=(data.Health??"").Split('\n').FirstOrDefault()??"";
        var parts=first.Split(new[]{"  ·  "},StringSplitOptions.RemoveEmptyEntries);
        string CPU=String.Join(" · ",parts.Skip(1));
        Metric(metrics,"globe","Интернет",SiteMap.Internet(o?.Internet),"Встроенная проверка");
        Metric(metrics,"clock","Время работы",SiteMap.UptimeText(data.Uptime),CPU);
        Metric(metrics,"vpn","VPN на связи",o==null?"—":SiteMap.Ratio(o.VPNUp,o.VPNTotal),"По данным роутера");
        Metric(metrics,"clients","Клиенты в сети",o==null?"—":o.ClientsUp.ToString(),
            o==null?"Нет данных":"Всего известных · "+o.ClientsTotal);
    }

    DockPanel SectionTitle(string name,string label,Action callback)
    {
        var row=new DockPanel { Margin=new Thickness(0,3,0,7) };
        if (callback!=null) {
            var more=Button(label,callback);
            more.Background=Brushes.Transparent;
            more.Foreground=teal;
            AutomationProperties.SetName(more,label+" · "+name);
            DockIn(row,more,Dock.Right);
        }
        row.Children.Add(Caption(name,18,ink,true));
        return row;
    }
    DockPanel ItemTitle(string icon,string name,string detail,string status,Brush accent)
    {
        var row = new DockPanel { Margin=new Thickness(0,1,0,3) };
        var mark = Symbol(icon,accent,20);
        mark.Margin = new Thickness(0,0,12,0);
        DockIn(row,mark,Dock.Left);
        var badge = Badge(status,accent);
        badge.MaxWidth=160;
        DockIn(row,badge,Dock.Right);
        var headings=Stack();
        headings.Children.Add(Caption(name,15,ink,true));
        if (!String.IsNullOrEmpty(detail)) headings.Children.Add(Caption(detail,13,gray));
        row.Children.Add(headings);
        return row;
    }

    void OnlineClients(StackPanel main,Client[] clients)
    {
        main.Children.Add(SectionTitle("Устройства в сети","Все устройства",()=>Switch("clients")));
        var panel=Stack();
        foreach(var c in clients.Where(x=>x.Active).Take(5)) {
            if (panel.Children.Count>0) panel.Children.Add(Divider());
            panel.Children.Add(ItemTitle("clients",c.Name,
                String.Join("  ·  ",new[]{c.Connection,c.IP,c.Mac}.Where(v=>!String.IsNullOrEmpty(v))),"В сети",teal));
        }
        if (panel.Children.Count==0) panel.Children.Add(Text("Нет активных устройств по данным опроса.",14,gray));
        main.Children.Add(Card(panel));
    }
}
}
