package local.domset.monitor;
import android.graphics.*;
import android.view.*;
import android.widget.*;
import java.util.*;
import java.io.*;
import org.json.*;
import static local.domset.monitor.Home.*;

final class Regions {
    final Home h;
    boolean world;
    Regions(Home home){h=home;}
    static PointF point(JSONObject place){
        if(place==null)return null;
        try{
            double x=Double.parseDouble(place.optString("Lon").replace(',','.'));
            double y=Double.parseDouble(place.optString("Lat").replace(',','.'));
            if(Math.abs(x)<=180&&Math.abs(y)<=90)return new PointF((float)x,(float)y);
        }catch(NumberFormatException ignored){}
        return null;
    }
    void show(){
        if(h.busy||h.sites==null)return;
        h.editor=false;h.reset();
        h.ui.header(false);
        h.ui.navigation(false);
        h.text(h.root,"География и сеть",24,h.INK);
        Plot plot=new Plot();
        h.check(h.root,"Весь мир",world).setOnCheckedChangeListener((btn,v)->{world=v;plot.invalidate();});
        h.root.addView(plot,new LinearLayout.LayoutParams(-1,h.dp(240)));
        h.text(h.root,"Контуры Natural Earth · зелёный — на связи, серый — нет свежего ответа. Координаты хранятся на телефоне. Укажите примерный центр населённого пункта или оставьте оба поля пустыми. Одинаковая группа объединяет роутеры.",14,h.MUTED);
        Map<String,List<Integer>> groups=new TreeMap<>();
        for(int i=0;i<h.sites.length();i++){
            JSONObject s=h.sites.optJSONObject(i),p=s.optJSONObject("Place");
            String label=p==null?"":p.optString("Label");
            groups.computeIfAbsent(label.isEmpty()?h.name(s):label,k->new ArrayList<>()).add(i);
        }
        for(String label:groups.keySet()){
            h.text(h.root,label,20,h.TEAL);
            for(int i:groups.get(label))panel(i);
        }
    }
    void panel(int i){
        JSONObject s=h.sites.optJSONObject(i),p=s.optJSONObject("Place");
        JSONObject place=p==null?new JSONObject():p;
        JSONObject report=h.responses.get(h.host(s));
        LinearLayout box=h.card();
        h.text(box,(i+1)+" · "+h.name(s)+(h.success(report)?" · на связи":" · нет свежего ответа"),17,h.INK);
        JSONArray clients=h.success(report)?array(report,"Clients"):new JSONArray();
        LinearLayout tree=h.group(null,false);
        h.disclosure(box,"Провайдер → "+(s.optBoolean("Upstream")?"роутер провайдера → ":"")+s.optString("Model",h.name(s))+" · клиентов "+clients.length(),tree,false);
        if(clients.length()==0)h.text(tree,"Нет данных о клиентах",14,h.MUTED);
        Map<String,List<JSONObject>> parts=new TreeMap<>();
        for(int j=0;j<clients.length();j++){
            JSONObject row=clients.optJSONObject(j);
            parts.computeIfAbsent(row.optString("Segment","Сегмент неизвестен"),k->new ArrayList<>()).add(row);
        }
        for(String key:parts.keySet()){
            h.text(tree,"↳ "+key,15,h.TEAL);
            for(JSONObject c:parts.get(key)){
                boolean online=c.optBoolean("Active");
                h.text(tree,"    "+(c.optBoolean("Mesh")?"Mesh · ":"")+h.name(c)+" · "+c.optString("Connection")+(online?" · в сети":" · нет связи"),14,online?h.INK:h.MUTED);
            }
        }
        LinearLayout form=h.group(null,false);
        h.disclosure(box,point(place)!=null?place.optString("Lat")+" · "+place.optString("Lon")+" · Изменить":"Добавить координаты или группу",form,false);
        EditText label=h.input(form,"Группа объектов",place.optString("Label"),64,false);
        EditText lat=h.input(form,"Широта",place.optString("Lat"),20,false);
        EditText lon=h.input(form,"Долгота",place.optString("Lon"),20,false);
        h.button(form,"Сохранить на телефоне",true,()->{
            if(h.busy||h.sites==null)return;
            String x=lon.getText().toString().trim(),y=lat.getText().toString().trim();
            JSONObject value=Engine.fields("Label",label.getText().toString().trim(),"Lat",y,"Lon",x);
            if((!x.isEmpty()||!y.isEmpty())&&point(value)==null){h.note("Широта от −90 до 90, долгота от −180 до 180.");return;}
            try{
                JSONArray next=new JSONArray(h.sites.toString());next.getJSONObject(i).put("Place",value);
                h.saveSites(next);h.sites=next;show();
            }catch(Exception e){h.note("Не удалось сохранить данные.");}
        });
    }
    final class Plot extends View {
        final List<float[]> rings=new ArrayList<>();
        Plot(){
            super(h);
            setContentDescription("Номера отметок соответствуют списку объектов");
            try(BufferedReader in=new BufferedReader(new InputStreamReader(h.getAssets().open("Land.txt"),"UTF-8"))){
                String line;
                while((line=in.readLine())!=null){
                    String[] coords=line.split(" ");float[] ring=new float[coords.length];
                    for(int i=0;i<coords.length;i++)ring[i]=Float.parseFloat(coords[i]);
                    rings.add(ring);
                }
            }catch(Exception ignored){rings.clear();}
        }
        protected void onDraw(Canvas canvas){
            canvas.drawColor(h.night?0xff202a32:0xffdeeff5);
            if(h.sites==null)return;
            float w=getWidth(),height=getHeight(),minX=180,maxX=-180,minY=90,maxY=-90;
            Map<Integer,PointF> points=new LinkedHashMap<>();
            for(int i=0;i<h.sites.length();i++){
                PointF p=point(h.sites.optJSONObject(i).optJSONObject("Place"));
                if(p==null)continue;
                points.put(i,p);minX=Math.min(minX,p.x);maxX=Math.max(maxX,p.x);
                minY=Math.min(minY,p.y);maxY=Math.max(maxY,p.y);
            }
            if(world||points.isEmpty()){minX=-180;maxX=180;minY=-90;maxY=90;}
            float k=Math.min((w-h.dp(52))/Math.max(1,maxX-minX),(height-h.dp(52))/Math.max(1,maxY-minY));
            float dx=w/2-(minX+maxX)*k/2,dy=height/2+(minY+maxY)*k/2;
            Paint pen=new Paint(Paint.ANTI_ALIAS_FLAG);pen.setColor(h.night?0xff3b5652:0xffbcd9cc);
            for(float[] ring:rings){
                Path path=new Path();path.moveTo(dx+ring[0]*k,dy-ring[1]*k);
                for(int j=2;j+1<ring.length;j+=2)path.lineTo(dx+ring[j]*k,dy-ring[j+1]*k);
                path.close();canvas.drawPath(path,pen);
            }
            pen.setTextAlign(Paint.Align.CENTER);pen.setTextSize(h.dp(13));
            List<PointF> used=new ArrayList<>();
            for(int i:points.keySet()){
                PointF p=points.get(i);
                float x=dx+p.x*k,y=dy-p.y*k;
                for(PointF a:used)if(Math.hypot(a.x-x,a.y-y)<h.dp(26)&&x<w-h.dp(44))x+=h.dp(27);
                used.add(new PointF(x,y));
                boolean ok=h.success(h.responses.get(h.host(h.sites.optJSONObject(i))));
                pen.setColor(ok?STRONG:0xff595b63);canvas.drawCircle(x,y,h.dp(13),pen);pen.setColor(WHITE);
                canvas.drawText(String.valueOf(i+1),x,y+h.dp(4),pen);
            }
        }
    }
}
