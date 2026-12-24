using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Automation;
using System.Windows.Input;
using System.Windows.Media;

namespace DomSet
{
partial class MainWindow
{
    string mapQuery = "";
    bool alertsOnly;
    TextBox mapSearch;
    ScrollViewer activePage;

    void Shortcuts(KeyEventArgs e)
    {
        if (e.Handled || Keyboard.Modifiers != ModifierKeys.Control || sites == null ||
            activePage == null || !activePage.IsVisible) return;
        if (e.Key == Key.F && mapSearch?.IsVisible == true) {
            mapSearch.Focus();
            mapSearch.SelectAll();
            e.Handled = true;
        }
        if (e.Key == Key.R && !busy && (view == "map" || view == "overview" || view == "vpn" || view == "clients")) {
            e.Handled = true;
            Refresh(true);
        }
    }

    void ChangeView(string next)
    {
        if (busy) return;
        view = next;
        Render();
    }

    void Navigation(List<Button> actions, List<Action> updates)
    {
        bool onMap = view == "map";
        bool inSite = !onMap && view != "transfer" && view != "geo" && view != "safety";
        var side = new DockPanel { Background = rail };
        var edge = new Border { Child = side, Width = 242, BorderBrush = line, BorderThickness = new Thickness(0,0,1,0) };
        AutomationProperties.SetName(side, "Объекты и разделы");
        DockIn(frame,edge,Dock.Left);
        var menu = Stack();
        menu.Margin = new Thickness(9,18,9,0);
        var header = new DockPanel { Margin = new Thickness(9,1,0,14) };
        var logo = Brand(38);
        logo.Margin = new Thickness(0,0,10,0);
        DockIn(header,logo,Dock.Left);
        var brand = Stack();
        brand.Children.Add(Caption("ДомСеть",20,ink,true));
        brand.Children.Add(Caption("Центр управления",12,gray));
        header.Children.Add(brand);
        menu.Children.Add(header);
        void Page(string name,string icon,string key) {
            var b = Button(name,()=>ChangeView(key));
            bool chosen = view == key;
            Selected(b,chosen);
            b.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            b.Content = LabeledSymbol(icon,name,b.Foreground,14,chosen);
            menu.Children.Add(b);
            actions.Add(b);
        }
        Page("Перенос объектов","transfer","transfer");
        Page("География и сеть","globe","geo");
        Page("Карта объектов","grid","map");
        var caption = new DockPanel { Margin = new Thickness(10,9,2,4) };
        var add = Tool("Добавить объект","add",()=>Editor(null),iconOnly:true);
        add.Foreground = teal;
        Selected(add,false);
        add.Content = Symbol("add",teal,19);
        DockIn(caption,add,Dock.Right);
        actions.Add(add);
        caption.Children.Add(Caption("Объекты · " + sites.Count,13,gray,true));
        menu.Children.Add(caption);
        DockIn(side,menu,Dock.Top);

        var objects = Stack();
        objects.Margin = new Thickness(9,0,9,0);
        for (int i=0; i<sites.Count; i++) {
            var site = sites[i];
            if (!site.Enrolled) site.State = site.Draft ? "План подключения" : "Требуется вход";
            int pick = i;
            bool chosen = inSite && index == i;
            var button = Button(site.Name,()=>{ index = pick; ChangeView("overview"); });
            Selected(button,chosen);
            button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            button.Padding = new Thickness(9,8,9,8);
            var row = new DockPanel();
            var icon = Symbol(site.Upstream ? "network" : "router",chosen ? teal : gray,20);
            icon.Margin = new Thickness(0,0,10,0);
            DockIn(row,icon,Dock.Left);
            var dot = new Border { Width=8, Height=8, CornerRadius=new CornerRadius(4),
                                   VerticalAlignment=VerticalAlignment.Center, Margin=new Thickness(5,0,0,0) };
            DockIn(row,dot,Dock.Right);
            var title = Stack();
            var name = Caption(site.Name,15,ink,true);
            name.ToolTip = site.Name;
            name.TextTrimming = TextTrimming.CharacterEllipsis;
            name.TextWrapping = TextWrapping.NoWrap;
            title.Children.Add(name);
            var state = Caption("",12,gray);
            state.Margin = new Thickness(0,2,0,0);
            title.Children.Add(state);
            row.Children.Add(title);
            button.Content = row;
            Action update = () => {
                bool error = site.Enrolled && site.CheckedAt != null && site.Reading == null && site.State != "Проверка…";
                bool attention = site.Reading?.Overview?.Attention == true;
                state.Text = error ? "Ошибка проверки" : attention ? "На связи · Внимание" :
                    site.Reading != null ? "На связи" : site.State;
                state.Foreground = error || attention ? amber : gray;
                dot.Background = error || attention ? amber : site.Reading != null ? teal : fieldEdge;
                button.ToolTip = site.Name+" · "+site.State;
                AutomationProperties.SetName(button,site.Name+" · "+state.Text);
            };
            update();
            updates.Add(update);
            actions.Add(button);
            objects.Children.Add(button);
            if (chosen) button.Loaded += (sender,args) => button.BringIntoView();
        }
        var footer = Stack();
        footer.Margin = new Thickness(12,5,12,10);
        footer.Children.Add(Divider());
        footer.Children.Add(Text("С адресом · " + sites.Count(s=>!String.IsNullOrEmpty(s.Host))+" из "+sites.Count,12,gray));
        void Utility(Button b) { footer.Children.Add(b); actions.Add(b); }
        if (inSite && sites.Count>0 && !sites[index].Draft)
            Utility(Tool("Инвентарь","box",()=>ChangeView("inventory")));
        else if (sites.Count>0)
            Utility(Tool("Сводка безопасности","shield",()=>ChangeView("safety")));
        Utility(Tool("Проверить файл VPN","file",()=>Import(null)));
        if (!onMap && sites.Any(x=>x.Enrolled))
            Utility(Tool("Обновить все","refresh",()=>Refresh(true),true));
        var account = new DockPanel { Margin=new Thickness(0,5,0,1) };
        var lockNow = Tool("Заблокировать","lock",()=>Lock(),iconOnly:true);
        lockNow.ToolTip = "Заблокировать · Ctrl+L";
        DockIn(account,lockNow,Dock.Right);
        var pin = Button("Сменить PIN",()=>Lock(true));
        actions.Add(pin);
        account.Children.Add(pin);
        footer.Children.Add(account);
        ReleaseControl(footer,actions);
        DockIn(side,footer,Dock.Bottom);
        var list = Scroll(objects);
        AutomationProperties.SetName(list,"Список объектов");
        side.Children.Add(list);
        // Keep all items reachable on short work areas.
        if (MinHeight < 565) {
            edge.Child = null;
            edge.Child = Scroll(side);
        }
        foreach(var b in actions) b.IsEnabled = !busy;
    }

    // Only the latest local results are displayed here. Expanded checks remain explicit per site.
    void SecuritySummary(StackPanel main)
    {
        main.Children.Add(Text("Сводка безопасности",26,ink,true));
        main.Children.Add(Text("По последним опросам на этом компьютере. Для расширенной проверки выберите объект.",14,gray));
        foreach (var site in sites) {
            var body = Stack();
            var item = site.Reading?.Security;
            var title = LabeledSymbol("shield",site.Name,ink,18,true);
            body.Children.Add(title);
            string status = item == null ? (site.Draft ? "План подключения" : "Нет свежих данных") :
                item.Summary+" · "+site.CheckedAt;
            body.Children.Add(Text(status,14,item == null ? gray : item.Findings>0 || item.Partial ? amber : teal,true));
            if (item != null) body.Children.Add(Text(item.Detail,14,ink));
            var previous = site.Audits?.FirstOrDefault();
            if (previous != null) body.Children.Add(Text("Последний расширенный аудит · "+previous.Line()+"\n"+previous.Checks,13,gray));
            if (site.Enrolled) {
                var check = Button("Проверить безопасность",()=>{index=sites.IndexOf(site);Review(site);});
                AutomationProperties.SetName(check,"Проверить безопасность · "+site.Name);
                check.HorizontalAlignment = HorizontalAlignment.Left;
                body.Children.Add(check);
            }
            main.Children.Add(Card(body));
        }
    }

    UniformGrid Metrics(StackPanel main)
    {
        var grid = new UniformGrid { Columns=4, Margin=new Thickness(-5,9,-5,12) };
        main.Children.Add(grid);
        grid.SizeChanged += (sender,e)=>{
            if (e.WidthChanged) grid.Columns = SiteMap.MetricColumns(e.NewSize.Width);
        };
        return grid;
    }
    Action<string,string> Metric(Panel panel, string icon, string label, string value = "",string detail = "")
    {
        var column = Stack();
        column.Children.Add(LabeledSymbol(icon,label,gray,13,true));
        var number = Caption(value,21,ink,true);
        number.Margin = new Thickness(0,4,0,4);
        var note = Caption(detail,12,gray);
        column.Children.Add(number);
        column.Children.Add(note);
        var card = Card(column);
        card.Margin = new Thickness(5,0,5,5);
        card.Padding = new Thickness(14,11,12,11);
        panel.Children.Add(card);
        return (a,b)=>{ number.Text=a; note.Text=b; };
    }
}
}
