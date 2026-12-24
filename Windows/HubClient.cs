using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

namespace DomSet
{
partial class MainWindow
{
    void HubControls(StackPanel panel, Site site) {
        bool missing=String.IsNullOrEmpty(site.HubClient);
        var row=new WrapPanel{IsEnabled=!busy};
        var status=Text(site.HubActive
            ? "DomSet Hub · резерв для опроса — "+site.BaseName+". Следующая проверка начнётся с Hub."
            : missing ? "DomSet Hub · нужен отдельный клиентский .conf для этого ПК."
                      : "Профиль Hub сохранён. Основной путь — "+site.BaseName+".",13,gray);
        panel.Children.Add(status);
        panel.Children.Add(row);
        row.Children.Add(Button(missing ? "Подключить DomSet Hub…" :
            site.HubActive ? "Вернуться на "+site.BaseName : "Проверить и включить Hub",
            ()=>ChangeHub(site,status,row,missing)));
        if(!missing&&!site.HubActive) row.Children.Add(Button("Удалить профиль Hub с ПК",()=>{
            if(!Confirm("Удалить только локальную копию профиля Hub? Для отзыва ключа на сервере удалите клиента отдельно."))return;
            var cleared=site.WithHub(null,null,false);
            if(cleared!=null && sites[index]==site)CommitHub(cleared,index);
        }));
    }
    void CommitHub(Site nextSite,int slot){
        var next=new List<Site>(sites);
        next[slot]=nextSite;
        try{Storage.Put("profiles",next);}
        catch{Error("Не удалось записать профиль Hub. Прежнее подключение сохранено.");return;}
        sites=next;Render();
    }
    async void ChangeHub(Site site,TextBlock status,WrapPanel row,bool pick){
        int ticket=epoch,slot=index;
        bool current()=>ticket==epoch && index==slot && sites!=null && slot>=0 &&
            slot<sites.Count && sites[slot]==site;
        if(!current()||busy)return;
        string config=site.HubClient,router=site.HubAddress;
        if(pick){
            try{config=Choose(out _,true);}
            catch{Error("Выберите отдельный клиентский файл .conf DomSet Hub.");return;}
            if(config==null || !current())return;
        }
        bool use=!site.HubActive;
        if(use && !Confirm("После проверки входа DomSet Hub станет основным. "+site.BaseName+
            " останется резервом для опроса. Запись настроек через резерв не повторяется."))return;
        if(!current())return;
        busy=true;row.IsEnabled=false;
        try{
            if(use){
                Announce(status,"Проверяю клиентский профиль…");
                var check=await Call(null,"inspectHub",new Dictionary<string,object>{{"File",config},{"Management",site.BaseConfig}});
                if(!current())return;
                if(check.Error!="" || check.Setup==null){Announce(status,check.Error??"Проверьте клиентский файл Hub.");return;}
                router=check.Setup.Router;
            }
            var trial=site.WithHub(config,router,use);
            if(trial==null){Announce(status,"Сначала настройте рабочий VPN и автовход.");return;}
            Announce(status,"Проверяю вход через "+trial.RouteName+"…");
            var reply=await Call(trial,"read",new Dictionary<string,object>{{"FirstLogin",true}});
            if(!current())return;
            if(reply.Error!=""||reply.ReserveUsed||!trial.Accepts(reply.Pin,reply.Model)){
                Announce(status,(String.IsNullOrEmpty(reply.Error)?"Панель или модель не совпала.":reply.Error)+
                    " Прежний путь и автовход сохранены.");return;
            }
            Result(trial,reply);
            busy=false;
            CommitHub(trial,slot);
        }finally{if(ticket==epoch){busy=false;row.IsEnabled=true;}}
    }
}
}
