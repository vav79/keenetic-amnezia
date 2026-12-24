using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Globalization;
using System.Collections.Generic;

namespace DomSet {
public partial class Place {
    public Point? Coordinates(){
        double x,y;
        if(!Double.TryParse((Lon??"").Replace(',','.'),NumberStyles.Float,CultureInfo.InvariantCulture,out x)
          ||!Double.TryParse((Lat??"").Replace(',','.'),NumberStyles.Float,CultureInfo.InvariantCulture,out y)
          ||!(Math.Abs(x)<=180&&Math.Abs(y)<=90))return null;
        return new Point(x,y);
    }
}
partial class MainWindow {
    bool world;
    void Geography(StackPanel main) {
        main.Children.Add(Text("География и сеть",26,ink,true));
        var toggle=new CheckBox{Content="Весь мир",IsChecked=world,Margin=gap(8)};
        toggle.Click+=(sender,e)=>{world=toggle.IsChecked==true;Render();};
        main.Children.Add(toggle);
        var map=new Canvas{Background=contrast?bg:ColorOf(dark?"#202A32":"#DEEFF5"),ClipToBounds=true,Height=280};
        main.Children.Add(map);
        map.SizeChanged+=(sender,e)=>DrawLand(map);
        main.Children.Add(Text("Контуры Natural Earth · зелёный — на связи, серый — нет свежего ответа. Координаты хранятся на компьютере. Укажите примерный центр населённого пункта или оставьте оба поля пустыми. Одинаковая группа объединяет роутеры.",14,gray));
        foreach(var cluster in sites.GroupBy(x=>String.IsNullOrEmpty(x.Place?.Label)?x.Name:x.Place.Label).OrderBy(g=>g.Key)){
            main.Children.Add(Text(cluster.Key,19,ink,true));
            foreach(var site in cluster) {
                var place=site.Place??new Place();
                var box=Stack();
                box.Children.Add(Text((sites.IndexOf(site)+1)+" · "+site.Name+" · "+site.State,17,ink,true));
                var clients=site.Reading?.Clients??new Client[0];
                var tree=Stack();
                if(clients.Length==0)tree.Children.Add(Text("Нет данных о клиентах",14,gray));
                foreach(var seg in clients.GroupBy(c=>c.Segment)){
                    tree.Children.Add(Text("↳ "+seg.Key,15,teal,true));
                    foreach(var c in seg)tree.Children.Add(Text("    "+(c.Mesh?"Mesh · ":"")+c.Name+" · "+c.Connection+(c.Active?" · в сети":" · нет связи"),14,c.Active?ink:gray));
                }
                box.Children.Add(new Expander{Header="Провайдер → "+(site.Upstream?"роутер провайдера → ":"")+(site.Model??site.Name)+" · клиентов "+clients.Length,Content=tree,Margin=gap(5)});
                var form=Stack();
                var group=Input(form,"Группа объектов",place.Label);
                group.MaxLength=64;
                var lat=Input(form,"Широта",place.Lat);
                var lon=Input(form,"Долгота",place.Lon);
                form.Children.Add(Button("Сохранить на компьютере",()=>{
                    if(busy)return;
                    var p=new Place{Label=group.Text.Trim(),Lat=lat.Text.Trim(),Lon=lon.Text.Trim()};
                    if((p.Lat!=""||p.Lon!="")&&!p.Coordinates().HasValue){Error("Широта от −90 до 90, долгота от −180 до 180.");return;}
                    site.Place=p;
                    try{Storage.Put("profiles",sites);}catch{site.Place=place;Error("Данные не сохранены.");return;}
                    Render();
                }));
                box.Children.Add(new Expander{Header=place.Coordinates().HasValue?place.Lat+" · "+place.Lon+" · Изменить":"Добавить координаты или группу",Content=form,Margin=gap(5)});
                main.Children.Add(Card(box));
            }
        }
    }
    static readonly Lazy<List<double[]>> land=new Lazy<List<double[]>>(()=>{
        var polygons=new List<double[]>();
        using(var reader=new StreamReader(typeof(MainWindow).Assembly.GetManifestResourceStream("Land.txt"))){
            string line;
            while((line=reader.ReadLine())!=null)
                polygons.Add(line.Split(' ').Select(n=>Double.Parse(n,CultureInfo.InvariantCulture)).ToArray());
        }
        return polygons;
    });
    void DrawLand(Canvas map){
        if(sites==null||map.ActualWidth<80)return;
        map.Children.Clear();
        var points=sites.Select(s=>s.Place?.Coordinates()).Where(p=>p.HasValue).Select(p=>p.Value).ToList();
        bool full=world||points.Count==0;
        double w=map.ActualWidth,h=map.Height;
        double x1=full?-180:points.Min(p=>p.X),x2=full?180:points.Max(p=>p.X);
        double y1=full?-90:points.Min(p=>p.Y),y2=full?90:points.Max(p=>p.Y);
        double k=Math.Min((w-54)/Math.Max(1,x2-x1),(h-54)/Math.Max(1,y2-y1));
        Func<double,double,Point> project=(x,y)=>new Point(w/2+(x-(x1+x2)/2)*k,h/2-(y-(y1+y2)/2)*k);
        var shore=new StreamGeometry{FillRule=FillRule.Nonzero};
        using(var pen=shore.Open()){
            foreach(var row in land.Value){
                pen.BeginFigure(project(row[0],row[1]),true,true);
                for(int i=2;i+1<row.Length;i+=2)pen.LineTo(project(row[i],row[i+1]),false,false);
            }
        }
        shore.Freeze();
        map.Children.Add(new System.Windows.Shapes.Path{Data=shore,Fill=contrast?fieldEdge:ColorOf(dark?"#3B5652":"#BCD9CC")});
        var used=new List<Point>();
        foreach(var site in sites){
            var p=site.Place?.Coordinates();
            if(!p.HasValue)continue;
            var a=project(p.Value.X,p.Value.Y);
            while(used.Any(b=>(a-b).Length<27)&&a.X<w-42)a.X+=28;
            used.Add(a);
            var mark=new Border{Background=site.Reading==null?gray:teal,CornerRadius=new CornerRadius(14),Width=27,Height=27,ToolTip=site.Name,Child=new TextBlock{Text=(sites.IndexOf(site)+1).ToString(),Foreground=contrast?bg:paper,HorizontalAlignment=HorizontalAlignment.Center,VerticalAlignment=VerticalAlignment.Center}};
            Canvas.SetLeft(mark,a.X-13.5);Canvas.SetTop(mark,a.Y-13.5);map.Children.Add(mark);
        }
    }
}
}
