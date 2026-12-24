package local.domset.monitor;
import android.text.*;
import android.view.*;
import android.widget.*;
import java.util.*;
import org.json.*;
import static local.domset.monitor.Home.*;
import static local.domset.monitor.Engine.fields;

final class Inventory {
    final Home h;
    final JSONObject site;
    final int opened;
    Inventory(Home h){
        this.h=h;site=h.current();opened=h.epoch;
    }
    boolean ready(){return opened==h.epoch&&!h.busy&&h.sites!=null&&h.current()==site;}
    void watch(EditText input,Runnable task){
        input.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int a,int b,int c){}
            public void onTextChanged(CharSequence s,int a,int b,int c){}
            public void afterTextChanged(Editable s){task.run();}
        });
    }
    void show(){
        if(!ready())return;
        h.editor=true;h.reset();
        h.button(h.root,"К роутеру",false,()->{if(!h.busy)h.render();});
        h.text(h.root,"Устройства · "+h.name(site),22,h.INK);

        h.text(h.root,"Инвентарь",20,h.INK);
        h.text(h.root,"Подписи хранятся на телефоне по уникальному MAC в пределах объекта. При смене частного MAC создайте новую привязку.",14,h.MUTED);
        EditText search=h.input(h.root,"Имя, MAC, комната, тип или производитель","",64,false);
        Map<String,JSONObject> live=new HashMap<>();
        Set<String> seen=new HashSet<>();
        JSONArray clients=h.success(h.data())?array(h.data(),"Clients"):new JSONArray();
        for(int i=0;i<clients.length();i++){
            JSONObject row=clients.optJSONObject(i);
            String key=row.optString("Mac");
            if(!key.matches("[0-9a-f][02468ace](:[0-9a-f]{2}){5}")||key.equals("00:00:00:00:00:00"))continue;
            if(!seen.add(key))live.remove(key);else live.put(key,row);
        }
        JSONObject tags=site.optJSONObject("Inventory");
        if(tags==null)tags=new JSONObject();
        Set<String> keys=new TreeSet<>(live.keySet());
        Iterator<String> stored=tags.keys();
        while(stored.hasNext())keys.add(stored.next());
        Map<String,List<String>> rooms=new TreeMap<>();
        for(String key:keys){
            JSONObject t=tags.optJSONObject(key);
            String room=t==null?"":t.optString("Room");
            rooms.computeIfAbsent(room.isEmpty()?"Без комнаты":room,k->new ArrayList<>()).add(key);
        }
        if(keys.isEmpty())h.text(h.root,"Нет устройств с уникальным MAC.",14,h.MUTED);
        List<Runnable> filters=new ArrayList<>();
        for(String room:rooms.keySet()){
            TextView title=h.text(h.root,room,18,h.TEAL);
            Map<View,String> items=new LinkedHashMap<>();
            for(String key:rooms.get(room)){
                JSONObject c=live.get(key),t=tags.optJSONObject(key);
                JSONObject tag=t==null?new JSONObject():t;
                String alias=tag.optString("Alias"),kind=tag.optString("Kind"),vendor=tag.optString("Vendor");
                if(c!=null){
                    if(alias.isEmpty())alias=h.name(c);
                    if(kind.isEmpty())kind=c.optString("Kind");
                    if(vendor.isEmpty())vendor=c.optString("Vendor");
                }
                LinearLayout box=h.card();
                h.text(box,(alias.isEmpty()?key:alias)+" · "+(kind.isEmpty()?"Тип неизвестен":kind)+
                    " · "+(vendor.isEmpty()?"Производитель неизвестен":vendor),16,h.INK);
                h.text(box,key+" · "+(c==null?"Нет свежего ответа":c.optBoolean("Active")?"В сети":"Вне сети"),14,h.MUTED);
                LinearLayout form=h.group(null,false);
                h.disclosure(box,"Изменить подписи",form,false);
                EditText name=h.input(form,"Имя",tag.optString("Alias"),64,false);
                EditText area=h.input(form,"Комната",tag.optString("Room"),64,false);
                EditText type=h.input(form,"Тип",tag.optString("Kind"),64,false);
                EditText make=h.input(form,"Производитель",tag.optString("Vendor"),64,false);
                h.text(form,"Для сброса очистите все поля и сохраните.",13,h.MUTED);
                h.button(form,"Сохранить на телефоне",true,()->{
                    if(!ready())return;
                    try{
                        JSONArray next=new JSONArray(h.sites.toString());JSONObject value=next.getJSONObject(h.index);
                        JSONObject entries=value.optJSONObject("Inventory");
                        if(entries==null)entries=new JSONObject();
                        String n=name.getText().toString().trim(),r=area.getText().toString().trim();
                        String z=type.getText().toString().trim(),v=make.getText().toString().trim();
                        if((n+r+z+v).isEmpty())entries.remove(key);
                        else entries.put(key,fields("Alias",n,"Room",r,"Kind",z,"Vendor",v));
                        value.put("Inventory",entries);h.saveSites(next);h.sites=next;
                        new Inventory(h).show();
                    }catch(Exception e){h.note("Подписи не сохранены.");}
                });
                items.put(box,(room+" "+key+" "+alias+" "+vendor+" "+kind+" "+(c==null?"":h.name(c))).toLowerCase(Locale.ROOT));
            }
            filters.add(()->{
                boolean any=false;
                for(Map.Entry<View,String> pair:items.entrySet()){
                    boolean match=pair.getValue().contains(search.getText().toString().toLowerCase(Locale.ROOT));
                    pair.getKey().setVisibility(match?View.VISIBLE:View.GONE);any|=match;
                }
                title.setVisibility(any?View.VISIBLE:View.GONE);
            });
        }
        watch(search,()->{for(Runnable filter:filters)filter.run();});
    }
}
