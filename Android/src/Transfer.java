package local.domset.monitor;

import android.content.Intent;
import android.net.Uri;
import android.view.View;
import android.widget.*;
import java.util.ArrayList;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import org.json.*;
import static local.domset.monitor.Engine.fields;
import static local.domset.monitor.Home.*;

final class Transfer {
    private final Home h;
    private final int ticket;
    private TextView status;
    Transfer(Home h){ this.h=h;ticket=h.epoch; }
    private boolean ready(){return h.sites!=null && h.epoch==ticket && !h.busy;}
    private JSONArray plans(ArrayList<CheckBox> chosen,boolean tags) {
        JSONArray list=new JSONArray();
        for(int i=0;i<h.sites.length();i++){
            if(chosen!=null&&!chosen.get(i).isChecked())continue;
            JSONObject s=h.sites.optJSONObject(i);
            list.put(fields("Name",h.name(s),"Host",h.host(s),"Router",s.optString("Router"),
                "HubHost",s.optString("HubHost"),"HubPort",s.optString("HubPort"),
                "Hub",s.optInt("Hub"),"First",s.optInt("First"),"Upstream",s.optBoolean("Upstream"),
                "Place",s.optJSONObject("Place"),"Inventory",tags?s.optJSONObject("Inventory"):null));
        }
        return list;
    }
    void show(){
        if(!ready())return;
        h.editor=true;h.reset();
        h.button(h.root,"Назад",false,h::render);
        h.text(h.root,"Перенос объектов",24,h.INK);
        h.text(h.root,"Только планы подключения, группы и координаты. PIN, пароли роутеров, VPN-ключи и история остаются на устройстве.",15,h.MUTED);
        LinearLayout form=h.card();
        EditText key=h.input(form,"Пароль файла · 14–128 знаков","",128,true);
        status=h.text(form,"",15,h.RED);status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        CheckBox fill=h.check(form,"Дополнить пустые поля групп, координаты и недостающие подписи при совпадении имени и адреса",false);
        h.button(form,"Открыть файл и проверить",false,()->{
            if(key.length()==0){key.setError("Введите пароль файла");key.requestFocus();return;}
            h.pick(file->{
                if(!ready())return;
                if(!file.startsWith("DOMSET1.")){status.setText("Выберите архив .domset.");return;}
                JSONObject spec=fields("Password",key.getText().toString(),"Existing",plans(null,fill.isChecked()),"FillMissing",fill.isChecked(),"Archive",file);
                key.setText("");run("importPlans",spec);
            });
        });
        if(h.sites.length()==0)return;
        LinearLayout group=h.card();
        h.text(group,"Экспорт",20,h.INK);
        ArrayList<CheckBox> selected=new ArrayList<>();
        for(int i=0;i<h.sites.length();i++)selected.add(h.check(group,h.name(h.sites.optJSONObject(i)),true));
        CheckBox tags=h.check(group,"Включить подписи устройств, комнаты и MAC-адреса",true);
        EditText repeat=h.input(group,"Повторите пароль файла","",128,true);
        h.button(group,"Создать зашифрованный файл",true,()->{
            if(!ready())return;
            if(key.length()==0||!key.getText().toString().equals(repeat.getText().toString())){
                repeat.setError("Введите одинаковый пароль в обоих полях");repeat.requestFocus();return;
            }
            JSONObject spec=fields("Password",key.getText().toString(),"Plans",plans(selected,tags.isChecked()));
            key.setText("");repeat.setText("");run("exportPlans",spec);
        });
    }
    private void run(String op,JSONObject spec){
        status.setText("Проверка…");
        h.call(null,op,fields("Catalogue",spec),r->{
            spec.remove("Password");
            if(!ready())return;
            if(!h.success(r)){status.setText(r.optString("Error"));status.requestFocus();h.note(status.getText().toString());return;}
            status.setText("");
            if(op.equals("exportPlans")){
                String body=r.optString("Archive");
                if(!body.startsWith("DOMSET1.")){status.setText("Не удалось создать файл.");return;}
                h.archiveToSave=body;
                try{
                    h.startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
                        .putExtra(Intent.EXTRA_TITLE,"ДомСеть.domset"),45);
                }catch(Exception e){h.archiveToSave=null;status.setText("Нет доступа к выбору файла.");}
                return;
            }
            JSONArray items=array(r,"Plans");
            if(items.length()==0){status.setText(r.optString("Message"));return;}
            h.confirm(r.optString("Message")+"\nПрименить перенос?",()->{
                if(!ready())return;
                try{
                    JSONArray next=new JSONArray(h.sites.toString());
                    for(int i=0;i<items.length();i++) {
                        JSONObject p=items.getJSONObject(i);
                        int match=p.optInt("Match");
                        if(match==0){next.put(p.put("Draft",true));continue;}
                        JSONObject target=next.getJSONObject(match-1);
                        if(!h.name(target).equals(h.name(p))||h.host(p).isEmpty()||!h.host(target).equalsIgnoreCase(h.host(p)))throw new JSONException("site");
                        JSONObject location=target.optJSONObject("Place");
                        if(location==null)location=new JSONObject();
                        JSONObject other=p.getJSONObject("Place");
                        for(String key:new String[]{"Label","Lat","Lon"})
                            if(location.optString(key).isEmpty())location.put(key,other.getString(key));
                        target.put("Place",location);
                        JSONObject tags=target.optJSONObject("Inventory");
                        if(tags==null)tags=new JSONObject();
                        JSONObject values=p.getJSONObject("Inventory");
                        java.util.Iterator<String> keys=values.keys();
                        while(keys.hasNext()){String k=keys.next();if(!tags.has(k))tags.put(k,values.get(k));}
                        target.put("Inventory",tags);
                    }
                    h.saveSites(next);h.sites=next;h.render();h.note("Обработано объектов · "+items.length());
                }catch(Exception e){status.setText("Не удалось сохранить планы.");}
            });
        });
    }
    static void write(Home h,Uri uri,String archive){
        if(uri==null||!"content".equals(uri.getScheme())){h.note("Недопустимый адрес файла.");return;}
        int n=h.epoch;h.busy=true;
        h.worker.execute(()->{
            String result;
            try(OutputStream out=h.getContentResolver().openOutputStream(uri,"wt")){
                out.write(archive.getBytes(StandardCharsets.US_ASCII));
                result="Файл сохранён. Передайте пароль отдельно.";
            }catch(Exception e){result="Запись файла не удалась.";}
            String message=result;
            h.runOnUiThread(()->{if(h.epoch==n){h.busy=false;h.note(message);}});
        });
    }
}
