package local.domset.monitor;

import android.content.*;
import android.view.*;
import android.widget.*;
import org.json.*;
import static local.domset.monitor.Engine.fields;

// Owns only the unsaved choices. Files, credentials and HTTPS proof belong to the editor.
final class SetupWizard {
    static final String[] IDS={"lan","vpn","awg","vps","hub"};
    static final String[] TITLES={"Локально","VPN управления","AmneziaWG","Свой VPS","Центральный Keenetic"};
    final Home h;
    final SharedPreferences prefs;
    SetupWizard(Home h) {
        this.h=h; prefs=h.getSharedPreferences("onboarding",Context.MODE_PRIVATE);
    }
    boolean fresh(){return h.sites.length()==0 && !prefs.getBoolean("seen",false);}
    void start(){
        if(h.busy || h.sites==null)return;
        prefs.edit().putBoolean("seen",true).apply();
        h.reset();h.editor=true;
        h.text(h.root,"Первое подключение",25,h.INK);
        h.text(h.root,"1 из 3  ·  Выберите способ доступа",15,h.TEAL);
        LinearLayout c=h.card();
        h.text(c,"Роутер уже доступен",17,h.INK);
        h.text(c,"В своей сети достаточно Wi-Fi. Для удалённого входа нужен профиль этого телефона.",14,h.MUTED);
        for(int i=0;i<3;i++){final int mode=i;h.button(c,TITLES[i],false,()->review(mode));}
        c=h.card();
        h.text(c,"Нужен новый VPN",17,h.INK);
        h.text(c,"Если роутер за NAT, он сам подключится к выбранному узлу.",14,h.MUTED);
        h.button(c,TITLES[3],false,()->review(3));
        h.button(c,TITLES[4],false,()->review(4));
        h.button(h.root,"Перенести из .domset",false,()->new Transfer(h).show());
        if(h.sites.length()>0){
            CheckBox sw=h.check(h.root,"Резервный VPN при опросе",prefs.getBoolean("reserve",false));
            h.text(h.root,"Для двух обычных VPN. При подключённом DomSet Hub резерв для опроса включён автоматически.",14,h.MUTED);
            sw.setOnCheckedChangeListener((b,on)->prefs.edit().putBoolean("reserve",on).apply());
        }
        h.button(h.root,"К карте",false,h::render);
    }
    void review(int mode){
        if(h.busy)return;
        h.reset();h.editor=true;
        h.text(h.root,TITLES[mode],25,h.INK);
        h.text(h.root,"2 из 3  ·  Подготовка",15,h.TEAL);
        boolean hub=mode>=3;
        LinearLayout c=h.card();
        if(hub) h.text(c,"Проверка плана выполняется на телефоне. Доступность узла и занятость порта проверяются отдельно.",15,h.MUTED);
        EditText server=hub?h.input(c,"Публичный IPv4 узла","",15,false):null;
        EditText port=hub?h.input(c,"Порт UDP","51871",5,false):null;
        EditText net=hub?h.input(c,"Номер сети · 1–254","1",3,false):null;
        LinearLayout output=h.group(h.root,false);
        Runnable run=()->{
            if(h.busy)return;
            JSONObject spec=fields("Mode",IDS[mode],"Server",hub?server.getText().toString().trim():"",
                   "Port",hub?port.getText().toString().trim():"","Segment",hub?net.getText().toString().trim():"");
            output.removeAllViews();
            h.text(output,"Проверка…",15,h.MUTED);
            h.call(null,"onboard",fields("Onboard",spec),result->{
                output.removeAllViews();
                if(!h.success(result)){h.text(output,result.optString("Error"),16,h.RED);return;}
                if(hub){server.setEnabled(false);port.setEnabled(false);net.setEnabled(false);}
                h.text(output,result.optString("Message"),16,h.INK).setTextIsSelectable(true);
                h.button(output,hub?"Профиль готов · продолжить":"Далее · данные объекта",true,
                    ()->h.edit(null,mode,spec));
                if(hub) h.button(output,"Изменить параметры",false,()->review(mode));
            });
        };
        if(hub)h.button(c,"Проверить план",true,run);else{c.setVisibility(View.GONE);run.run();}
        h.button(h.root,"Другой способ",false,this::start);
        h.button(h.root,"К карте",false,h::render);
    }
}
