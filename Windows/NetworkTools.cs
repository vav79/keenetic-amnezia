using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Collections.Generic;
namespace DomSet {
partial class MainWindow {
    void PolicyGroup(StackPanel main, Site site, Answer data, Client[] clients, bool writable) {
        var response=Text("",14,ink);
        main.Children.Add(Button("Внешний IPv4 этого компьютера…",async ()=>{
            int n=epoch;
            if(busy||!Confirm("api.ipify.org увидит адрес выхода этого компьютера. Для сверки подключитесь к выбранному роутеру. Продолжить?")||n!=epoch)return;
            response.Text="Запрашиваю адрес…";
            busy=true;
            var r=await Call(null,"externalIPv4",new Dictionary<string,object>{{"Confirm",true}});
            if(epoch!=n)return;
            busy=false;
            response.Text=String.IsNullOrEmpty(r.Error)?r.Message:r.Error;
        }));
        main.Children.Add(response);
        var rows=clients.Where(c=>c.Active&&!c.Protected&&c.AccessOp=="blockInternet").ToList();
        if(!writable||data.PolicyLabels==null||data.Policies==null||rows.Count<2)return;
        var panel=Stack();
        var selector=new ComboBox {ItemsSource=data.Policies.Select(p=>data.PolicyLabels[p]).ToList(),MinHeight=36};
        panel.Children.Add(Text("Выберите новую политику и от 2 до 32 устройств",15,ink));
        System.Windows.Automation.AutomationProperties.SetName(selector,"Политика для группы устройств");
        panel.Children.Add(selector);
        var items=new Dictionary<Client,CheckBox>();
        foreach(var c in rows){
            var cb=new CheckBox{Content=c.Name+" · "+c.Mac+" · "+data.PolicyLabels[c.Policy],MinHeight=32,IsEnabled=false};
            items[c]=cb;panel.Children.Add(cb);
        }
        var preview=Button("Просмотреть изменения",()=>{
            if(selector.SelectedIndex<0||site.Reading!=data)return;
            var policy=data.Policies[selector.SelectedIndex];
            var selection=rows.Where(c=>items[c].IsChecked==true&&c.Policy!=policy).ToList();
            if(selection.Count<2||selection.Count>32){Error("Выберите от 2 до 32 устройств.");return;}
            Change(site,"assignGroup","Назначить «"+data.PolicyLabels[policy]+"»?\n"+
                String.Join("\n",selection.Select(c=>items[c].Content.ToString()))+
                "\nСвязь может прерваться. Исключите узлы Mesh и устройства управления.",
                new Dictionary<string,object>{{"Policy",policy},{"Selected",selection.Select(c=>c.Mac).ToArray()}});
        });
        selector.SelectionChanged+=(sender,eventArgs)=>{
            foreach(var pair in items){
                pair.Value.IsChecked=false;
                pair.Value.IsEnabled=selector.SelectedIndex>=0&&pair.Key.Policy!=data.Policies[selector.SelectedIndex];
            }
        };
        panel.Children.Add(preview);
        main.Children.Add(new Expander{Header="Назначить политику группе",Content=panel,Margin=gap(8)});
    }
}
}
