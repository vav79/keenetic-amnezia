package local.domset.monitor;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.*;
import android.net.Uri;
import android.os.*;
import android.text.*;
import android.view.*;
import android.widget.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.function.BiConsumer;
import org.json.*;
import static local.domset.monitor.Engine.fields;

public final class Home extends Activity {
    int INK = 0xff202124, TEAL = 0xff006e65, BG = 0xfff5f5f7, MUTED = 0xff595b63,
        RED = 0xffa6352b, PAPER = 0xffffffff, LINE = 0xffdcdee1, WARM = 0xff914300,
        SOFT = 0xffe1f1ef, DOWN = 0xffc7e7e4, EDGE = 0xff797e85;
    static final int WHITE = 0xffffffff, STRONG = 0xff006e65;
    boolean night;
    PhoneUI ui;
    LinearLayout shell, nav;
    int page;
    boolean attentionOnly;
    String mapQuery = "";
    void appearance() {
        night=(getResources().getConfiguration().uiMode & android.content.res.Configuration.UI_MODE_NIGHT_MASK)
                ==android.content.res.Configuration.UI_MODE_NIGHT_YES;
        if (night) {
            setTheme(android.R.style.Theme_Material_NoActionBar);
            INK=0xfff4f4f6; TEAL=0xff63dcce; BG=0xff1e1e20; MUTED=0xffc1c1c8;
            RED=0xffff9990; PAPER=0xff2c2c2e; LINE=0xff49494e; WARM=0xffffc16c;
            SOFT=0xff214744; DOWN=0xff1e403d; EDGE=0xff94949c;
        }
    }
    final ExecutorService worker = Executors.newSingleThreadExecutor();
    final ExecutorService readers = Executors.newFixedThreadPool(ReadQueue.LIMIT);
    final Map<JSONObject, CancellationSignal> jobs = new HashMap<>();
    ReadQueue<JSONObject> poll;
    Runnable updateMap;
    String progress = "";
    final Handler timer = new Handler(Looper.getMainLooper());
    final Runnable timeout = () -> lock(false);
    Vault vault;
    LinearLayout root;
    ScrollView scroll;
    AlertDialog dialog;
    Button lockButton;
    JSONArray sites;
    final Map<String, JSONObject> responses = new HashMap<>();
    volatile int epoch;
    int index, tab;
    boolean busy, viaPin, editor, changing;
    CancellationSignal prompt;
    BiConsumer<String,String> picker;
    String archiveToSave;
    final BroadcastReceiver screen = new BroadcastReceiver() {
        @Override
        public void onReceive(Context ctx, Intent i) {
            if (Intent.ACTION_SCREEN_OFF.equals(i.getAction()))
                lock(false);
        }
    };
    long deadline;

    int dp(int n) {
        return Math.round(n * getResources().getDisplayMetrics().density);
    }
    GradientDrawable bg(int color, int radius) {
        GradientDrawable b = new GradientDrawable();
        b.setColor(color);
        b.setCornerRadius(dp(radius));
        return b;
    }
    LinearLayout group(LinearLayout parent, boolean row) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(row ? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
        if (parent != null)
            parent.addView(l, new LinearLayout.LayoutParams(-1, -2));
        return l;
    }
    void reset() {
        updateMap = null;
        nav.removeAllViews();
        nav.setVisibility(View.GONE);
        scroll.removeAllViews();
        root = group(null, false);
        int side = dp(getResources().getConfiguration().screenWidthDp>=600 ? 26 : 16);
        root.setPadding(side, dp(12), side, dp(24));
        scroll.addView(root, new ScrollView.LayoutParams(-1, -2));
        scroll.scrollTo(0, 0);
    }
    LinearLayout card() {
        LinearLayout l = group(root, false);
        l.setBackground(ui.surface());
        int p = dp(15);
        l.setPadding(p, p, p, p);
        ((LinearLayout.LayoutParams) l.getLayoutParams()).setMargins(0, dp(9), 0, dp(4));
        return l;
    }
    TextView text(LinearLayout parent, String value, int size, int color) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setPadding(0, dp(3), 0, dp(6));
        if (size >= 18) {
            t.setAccessibilityHeading(true);
            t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        }
        parent.addView(t);
        return t;
    }
    Button button(LinearLayout parent, String value, boolean primary, Runnable action) {
        Button b = new Button(this);
        b.setText(value);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setStateListAnimator(null);
        b.setElevation(0);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        int fill = primary ? STRONG : SOFT;
        GradientDrawable focus = bg(fill, 11);
        focus.setStroke(dp(3), primary ? WHITE : INK);
        android.graphics.drawable.StateListDrawable states =
            new android.graphics.drawable.StateListDrawable();
        states.addState(new int[] {android.R.attr.state_focused}, focus);
        states.addState(
            new int[] {android.R.attr.state_pressed}, bg(primary ? 0xff004d46 : DOWN, 11));
        states.addState(new int[] {}, bg(fill, 11));
        b.setBackground(states);
        b.setTextColor(primary ? WHITE : TEAL);
        b.setMinHeight(dp(48));
        b.setPadding(dp(8), dp(6), dp(8), dp(6));
        b.setOnClickListener(v -> {
            if (!busy || v == lockButton)
                action.run();
        });
        boolean row = parent.getOrientation() == LinearLayout.HORIZONTAL;
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(row ? 0 : -1, -2, row ? 1 : 0);
        p.setMargins(0, dp(5), row ? dp(6) : 0, dp(3));
        parent.addView(b, p);
        return b;
    }
    EditText input(LinearLayout parent, String label, String initial, int max, boolean secret) {
        TextView caption = text(parent, label, 14, MUTED);
        EditText v = new EditText(this);
        v.setId(View.generateViewId());
        caption.setLabelFor(v.getId());
        v.setSingleLine(true);
        v.setTextSize(17);
        v.setTextColor(INK);
        v.setHintTextColor(MUTED);
        v.setPadding(dp(12),dp(8),dp(12),dp(8));
        v.setBackground(ui.field());
        v.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        int type = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        if (secret)
            type = max == 5 ? InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD
                            : InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;
        v.setInputType(type);
        v.setFilters(new InputFilter[] {new InputFilter.LengthFilter(max)});
        v.setText(initial);
        v.setSaveEnabled(false);
        v.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        v.setMinHeight(dp(48));
        parent.addView(v, new LinearLayout.LayoutParams(-1, -2));
        return v;
    }
    void note(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }
    void confirm(String s, Runnable action) {
        int n = epoch;
        dialog = new AlertDialog.Builder(this)
                     .setTitle("Подтвердите действие")
                     .setMessage(s)
                     .setPositiveButton("Применить",
                         (d, k) -> {
                             if (epoch == n && sites != null && !busy)
                                 action.run();
                         })
                     .setNegativeButton("Отмена", null)
                     .create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
    }
    @Override
    public void onCreate(Bundle b) {
        appearance();
        super.onCreate(b);
        ui=new PhoneUI(this);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        getWindow().getDecorView().post(() -> {
            WindowInsetsController c = getWindow().getInsetsController();
            if (c != null)
                c.setSystemBarsAppearance(night ? 0 : 24, 24);
        });
        shell = group(null,false);
        shell.setBackgroundColor(BG);
        shell.setFilterTouchesWhenObscured(true);
        scroll = new ScrollView(this);
        shell.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        nav = group(shell,true);
        nav.setBackgroundColor(PAPER);
        nav.setElevation(dp(4));
        scroll.setBackgroundColor(BG);
        scroll.setFilterTouchesWhenObscured(true);
        getWindow().setDecorFitsSystemWindows(false);
        shell.setOnApplyWindowInsetsListener((v, i) -> {
            Insets a = i.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.ime()
                | WindowInsets.Type.displayCutout());
            shell.setPadding(a.left, a.top, a.right, a.bottom);
            return i;
        });
        setContentView(shell);
        vault = new Vault(this);
        lock(false);
        registerReceiver(screen, new IntentFilter(Intent.ACTION_SCREEN_OFF));
    }
    @Override
    public void onUserInteraction() {
        super.onUserInteraction();
        if (sites != null)
            arm();
    }
    void arm() {
        deadline = SystemClock.elapsedRealtime() + 300000;
        timer.removeCallbacks(timeout);
        timer.postDelayed(timeout, 300000);
    }
    @Override
    public void onStop() {
        super.onStop();
        if (picker == null && archiveToSave==null)
            lock(false);
    }
    @Override
    public void onResume() {
        super.onResume();
        if (sites != null && SystemClock.elapsedRealtime() >= deadline)
            lock(false);
    }
    @Override
    public void onDestroy() {
        unregisterReceiver(screen);
        epoch++;
        cancelReads();
        readers.shutdown();
        timer.removeCallbacks(timeout);
        worker.shutdown();
        super.onDestroy();
    }
    @Override
    public void onBackPressed() {
        if (changing) {
            lock(false);
            return;
        }
        if (sites != null && !busy && !editor && index < 0 && page != 0) {
            page=0;
            render();
            return;
        }
        if (sites != null && !busy && (index >= 0 || editor)) {
            if (!editor)
                index = -1;
            render();
            return;
        }
        lock(false);
        moveTaskToBack(true);
    }
    boolean supportsBio() {
        return getSystemService(BiometricManager.class)
                   .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            == BiometricManager.BIOMETRIC_SUCCESS;
    }
    void biometric(boolean enroll) {
        if (prompt != null || busy || enroll && !viaPin)
            return;
        final int n = epoch;
        try {
            BiometricPrompt.CryptoObject obj = new BiometricPrompt.CryptoObject(vault.begin(enroll));
            prompt = new CancellationSignal();
            new BiometricPrompt.Builder(this)
                .setTitle(enroll ? "Включить биометрию" : "Войти в ДомСеть")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Отмена", getMainExecutor(),
                    (d, w) -> {
                        if (n == epoch)
                            prompt = null;
                    })
                .build()
                .authenticate(obj, prompt, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationError(int code, CharSequence msg) {
                        if (n == epoch) {
                            prompt = null;
                            note("Биометрия недоступна. Используйте PIN.");
                        }
                    }
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        if (n != epoch)
                            return;
                        prompt = null;
                        try {
                            vault.complete(enroll, result.getCryptoObject().getCipher());
                            if (enroll)
                                render();
                            else
                                open(false);
                        } catch (Exception e) {
                            note("Ошибка биометрии. Войдите по PIN.");
                        }
                    }
                });
        } catch (Exception e) {
            prompt = null;
            note("Биометрия недоступна. Проверьте настройки телефона.");
        }
    }
    void lock(boolean change) {
        launch.clear();
        page=0;
        mapQuery="";
        attentionOnly=false;
        expandHistory=false;
        epoch++;
        cancelReads();
        timer.removeCallbacks(timeout);
        picker = null;
        archiveToSave=null;
        if (dialog != null)
            dialog.dismiss();
        dialog = null;
        if (prompt != null)
            prompt.cancel();
        prompt = null;
        lockButton = null;
        sites = null;
        responses.clear();
        busy = false;
        viaPin = false;
        editor = false;
        changing = change;
        index = -1;
        reset();
        boolean setup = change || vault.first();
        ui.logo(root);
        ui.center(text(root,"ДомСеть",28,INK));
        ui.center(text(root,"Центр управления",15,MUTED));
        LinearLayout c = card();
        text(c, change ? "Смена PIN" : setup ? "Создайте PIN" : "Вход в приложение", 22, INK);
        text(c, "Пять цифр для этого телефона", 15, MUTED);
        EditText old = change ? input(c, "Текущий PIN", "", 5, true) : null;
        EditText pin = input(c, setup ? "Новый PIN" : "PIN", "", 5, true);
        EditText repeat = setup ? input(c, "Повторите PIN", "", 5, true) : null;
        pin.setLetterSpacing(0.35f);
        pin.setGravity(Gravity.CENTER);
        TextView warn = text(c, "", 14, RED);
        warn.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE);
        button(c, setup ? "Сохранить и войти" : "Войти", true, () -> {
            if (busy || prompt != null)
                return;
            String value = pin.getText().toString(), previous = change ? old.getText().toString() : "";
            if (!Pin.valid(value) || change && !Pin.valid(previous)
                || setup && !value.equals(repeat.getText().toString())) {
                warn.setText("Проверьте пять цифр и повтор PIN.");
                return;
            }
            pin.setText("");
            if (change)
                old.setText("");
            if (setup)
                repeat.setText("");
            busy = true;
            int n = epoch;
            warn.setText("Проверка…");
            worker.execute(() -> {
                try {
                    String message = vault.unlock(previous, value, change);
                    runOnUiThread(() -> {
                        if (n == epoch) {
                            busy = false;
                            if (message.isEmpty())
                                open(true);
                            else
                                warn.setText(message);
                        }
                    });
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        if (n == epoch) {
                            busy = false;
                            warn.setText("Не удалось открыть хранилище Android.");
                        }
                    });
                }
            });
        });
        if (!setup && vault.enabled() && supportsBio())
            ui.icon(button(c, "Войти по биометрии", false, () -> biometric(false)),R.drawable.ds_pin,TEAL);
        if (change) {
            text(c, "После смены PIN включите биометрию заново.", 14, MUTED);
            button(c, "Отмена", false, () -> {
                if (!busy)
                    lock(false);
            });
        }
    }
    void open(boolean pin) {
        try {
            sites = vault.sites();
        } catch (Exception e) {
            note("Профили недоступны.");
            lock(false);
            return;
        }
        epoch++;
        viaPin = pin;
        changing = false;
        arm();
        index = -1;
        render();
        SetupWizard wizard=new SetupWizard(this);
        if(wizard.fresh()){wizard.start();return;}
        startupPoll=true; launch.clear(); refresh(true);
    }
    JSONObject current() {
        return sites.optJSONObject(index);
    }
    String host(JSONObject site) {
        return site.optString("Host");
    }
    String name(JSONObject site) {
        return site.optString("Name");
    }
    boolean managed(JSONObject s) {
        return !Engine.config(s).isEmpty();
    }
    boolean enrolled(JSONObject s) {
        return !s.optBoolean("Draft")
            && (!s.optString("Token").isEmpty() || !s.optString("Digest").isEmpty() || !s.optString("V4Key").isEmpty());
    }
    void clearLogin(JSONObject s) {
        ClientTools.clearLogin(s::remove);
    }
    void saveSites(JSONArray next) throws Exception {
        JSONArray stored = new JSONArray(next.toString());
        for (int i = 0; i < stored.length(); i++) {
            JSONObject item = stored.getJSONObject(i);
            if (item.optBoolean("Manual"))
                clearLogin(item);
        }
        vault.put("sites", stored.toString());
    }
    boolean expandHistory;
    void recordCheck(JSONObject s, JSONObject r) throws JSONException {
        JSONObject visit = r.optJSONObject("Check");
        if (visit == null)
            return;
        JSONArray history = array(s, "Checks");
        JSONObject previous = history.optJSONObject(0);
        boolean ok = visit.optBoolean("OK") && success(r);
        boolean vpn = visit.optBoolean("VPN");
        boolean recovered = previous != null && SiteMap.recovered(ok, vpn,
            previous.optBoolean("OK"), previous.optBoolean("VPN"));
        String title = SiteMap.outcome(ok, visit.optInt("Attempts", 1), recovered);
        String note = visit.optString("Notice");
        String summary = visit.optString("Path") + "\nВесь опрос · " + visit.optInt("Millis") + " мс";
        if (visit.optInt("Attempts") > 1 || recovered)
            summary += "\n" + (ok ? title : "Выполнены обе попытки");
        r.put("PathSummary", summary);
        if (!note.isEmpty() && ok && r.optJSONObject("Overview") != null)
            r.getJSONObject("Overview").put("Attention", true);
        String detail = new java.text.SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.ROOT).format(new Date())
            + "  ·  " + title + "\n" + visit.optString("Path");
        String first = visit.optString("First");
        if (!visit.optString("Reason").isEmpty())
            detail += "\n" + visit.optString("Reason");
        if (!first.isEmpty() && !first.equals(visit.optString("Path")))
            detail += "\nПервая попытка · " + first;
        if (!note.isEmpty())
            detail += "\n" + note;
        detail += "\nПопыток · " + visit.optInt("Attempts", 1) + "    Весь опрос · " + visit.optInt("Millis") + " мс";
        JSONArray updated = new JSONArray();
        updated.put(fields("OK",ok,"VPN",vpn,"Text",detail,"Retried",visit.optInt("Attempts") > 1));
        for (int i=0; i<history.length() && updated.length()<SiteMap.HISTORY_LIMIT; i++)
            updated.put(history.getJSONObject(i));
        if(ok && r.optJSONArray("Links")!=null){
            JSONArray log=new JSONArray(),prior=array(s,"VPNJournal"),links=array(r,"Links");
            StringBuilder entry=new StringBuilder(java.text.DateFormat.getDateTimeInstance().format(new Date()));
            for(int i=0;i<Math.min(64,links.length());i++){
                JSONObject t=links.getJSONObject(i);
                String d=t.optString("Detailed");
                entry.append("\n").append(name(t)).append(" (").append(t.optString("ID")).append(") · ")
                    .append(t.optString("Status")).append(" · ").append(d.substring(0,Math.min(180,d.length())));
            }
            log.put(entry.toString());
            for(int i=0;i<Math.min(29,prior.length());i++)log.put(prior.optString(i));
            s.put("VPNJournal",log);
        }
        s.put("Checks", updated);
        if (ok && !r.optString("CounterState").isEmpty())
            s.put("CounterState",r.getString("CounterState"));
    }
    void historyPanel(LinearLayout parent,JSONObject site) {
        LinearLayout content = group(null,false);
        JSONArray rows = array(site,"Checks");
        disclosure(parent, "История доступности", content, expandHistory);
        expandHistory = false;
        int ok=0, retried=0;
        for (int i=0;i<rows.length();i++) {
            JSONObject v=rows.optJSONObject(i);
            if (v!=null && v.optBoolean("OK")) ok++;
            if (v!=null && v.optBoolean("Retried")) retried++;
        }
        text(content, rows.length()==0 ? "Проверок пока нет" :
            "Успешно " + ok + " из " + rows.length() + "  ·  С повтором " + retried,16,INK);
        text(content,"До 50 завершённых опросов на этом устройстве. Время между проверками не учитывается.",14,MUTED);
        if (rows.length()>0)
            button(content,"Очистить историю",false,() -> confirm(
                "Очистить историю этого объекта на телефоне? Снимок и параметры подключения сохранятся.",() -> {
                try {
                    JSONArray next=new JSONArray(sites.toString());
                    next.getJSONObject(index).remove("Checks");
                    next.getJSONObject(index).remove("VPNJournal");
                    next.getJSONObject(index).remove("Pulse");
                    saveSites(next);
                    sites=next;
                    render();
                } catch(Exception e) {note("Не удалось очистить историю.");}
            }));
        for(int i=0;i<rows.length();i++) {
            JSONObject v=rows.optJSONObject(i);
            if(v!=null) text(content,v.optString("Text"),15,v.optBoolean("OK") ? INK : RED);
        }
    }
    void remember(JSONObject s, JSONObject r) {
        responses.put(host(s), r);
        try {
            r.put("CheckedAt", new java.text.SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date()));
            recordCheck(s,r);
            if(success(r)&&r.optJSONObject("Pulse")!=null)s.put("Pulse",r.optJSONObject("Pulse"));
            if (success(r) && !r.optString("Snapshot").isEmpty()) {
                String when = java.text.DateFormat.getDateTimeInstance().format(new Date());
                s.put("Last", when + "\n" + r.getString("Snapshot"));
            } else if (r.optJSONObject("Check") == null)
                return;
            if (poll == null)
                saveSites(sites);
        } catch (Exception e) {
            note("Снимок не удалось сохранить.");
        }
    }
    JSONObject data() {
        return responses.get(host(current()));
    }
    boolean success(JSONObject result) {
        return result != null && "".equals(result.optString("Error", "?"));
    }
    void call(JSONObject site, String op, JSONObject args, Consumer<JSONObject> done) {
        int n = epoch;
        busy = true;
        worker.execute(() -> {
            JSONObject r = Engine.call(this, site, op, args);
            runOnUiThread(() -> {
                if (n == epoch) {
                    busy = false;
                    done.accept(r);
                }
            });
        });
    }
    void refresh(boolean all) {
        if (busy || sites == null || sites.length() == 0)
            return;
        if (all) {
            startReads(null);
        } else {
            JSONObject s = current();
            if (!enrolled(s))
                return;
            boolean overview=tab==0;
            call(s, overview?"read":"control", overview?readOptions(s):new JSONObject(), result -> {
                remember(s, result);
                render();
            });
            render();
        }
    }
    boolean startupPoll;
    final Map<String,String> launch=new HashMap<>();
    String startupStatus(JSONObject s) {
        if(s.optBoolean("Draft")) return "Не настроено";
        if(s.optBoolean("Manual")) return "Ручной вход · для автовхода включите сохранение";
        if(!enrolled(s))return "Нет данных для входа";
        return "Автовход при открытии · "+launch.getOrDefault(host(s),"проверка при следующей разблокировке");
    }
    void startReads(JSONObject only) {
        if (busy || updateMap == null || sites == null)
            return;
        List<JSONObject> targets = new ArrayList<>();
        for (int i = 0; i < sites.length(); i++) {
            JSONObject s = sites.optJSONObject(i);
            if ((only == null || only == s) && enrolled(s)) {
                targets.add(s);
                responses.remove(host(s));
            }
        }
        if (targets.isEmpty()) {startupPoll=false;return;}
        if(startupPoll) for(JSONObject item:targets) launch.put(host(item),"Опрос не завершён");
        busy = true;
        poll = new ReadQueue<>(targets, s -> managed(s) ? Engine.config(s) : Engine.address(s));
        pump();
    }
    void pump() {
        ReadQueue<JSONObject> batch = poll;
        int n = epoch;
        while (true) {
            JSONObject s = batch.take();
            if (s == null)
                break;
            JSONObject request = Engine.readInput(s);
            final JSONObject readArgs=readOptions(s);
            CancellationSignal signal = new CancellationSignal();
            jobs.put(s, signal);
            readers.execute(() -> {
                if (n != epoch || signal.isCanceled())
                    return;
                JSONObject result = Engine.call(this, request, "read", readArgs, signal);
                timer.post(() -> {
                    if (n != epoch || batch != poll || !batch.finish(s))
                        return;
                    if(startupPoll)launch.put(host(s),new java.text.SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date())+
                       " · "+(result.optBoolean("ReserveUsed")?"Резервный VPN":Engine.path(s))+(!s.optString("Token").isEmpty()?" · токен":!s.optString("V4Key").isEmpty()?" · NDW4":" · NDW2")+
                       (success(result)?" · успешно":" · ошибка входа или связи"));
                    jobs.remove(s);
                    remember(s, result);
                    pump();
                });
            });
        }
        progress = SiteMap.progress(batch.completed, batch.total);
        if (batch.completed == batch.total)
            finishReads();
        else
            updateMap.run();
    }
    void cancelReads() {
        startupPoll=false;
        if (poll != null)
            poll.stop();
        poll = null;
        for (CancellationSignal job : jobs.values())
            job.cancel();
        jobs.clear();
        progress = "";
    }
    void finishReads() {
        boolean stopped = poll.completed != poll.total;
        int completed = poll.completed;
        String result = (stopped ? "Опрос остановлен · " : "") + progress;
        cancelReads();
        progress = result;
        busy = false;
        if (completed > 0) {
            try {
                saveSites(sites);
            } catch (Exception e) {
                note("Снимки не удалось сохранить.");
            }
        }
        updateMap.run();
    }
    void render() {
        if (sites == null)
            return;
        editor = false;
        reset();
        if (index==-1 && page==2 && !busy) {
            new Regions(this).show();
            return;
        }
        ui.header(index>=0);
        if (busy) {
            text(root, "Проверка…", 16, TEAL)
                .setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            return;
        }
        if (index==-1) {
            ui.navigation(false);
            if(page==1) securityOverview();
            else if(page==3) moreTools();
            else overview();
        } else details();
    }
    void securityOverview() {
        text(root,"Сводка безопасности",25,INK);
        text(root,"Последние опросы на телефоне. Для расширенной проверки выберите объект.",14,MUTED);
        for(int i=0;i<sites.length();i++) {
            final int selected=i;
            JSONObject s=sites.optJSONObject(i), r=responses.get(host(s));
            JSONObject audit=success(r)?r.optJSONObject("Security"):null;
            LinearLayout body=card();
            ui.title(body,name(s),R.drawable.ds_shield);
            text(body,audit==null?"Нет свежих данных":audit.optString("Summary")+"  ·  "+r.optString("CheckedAt"),
                15,audit==null?MUTED:audit.optInt("Findings")>0||audit.optBoolean("Partial")?WARM:TEAL);
            if(audit!=null) text(body,audit.optString("Detail"),14,INK);
            JSONObject previous=array(s,"Audits").optJSONObject(0);
            if(previous!=null) text(body,"Последний аудит · "+auditLine(previous)+"\n"+previous.optString("Checks"),14,MUTED);
            if(enrolled(s)) button(body,"Проверить безопасность",false,()->{
                index=selected; tab=0; security(s,null);
            }).setContentDescription("Проверить безопасность · "+name(s));
        }
    }
    void moreTools() {
        text(root,"Ещё",26,INK);
        LinearLayout tools=card();
        ui.title(tools,"Управление объектами",R.drawable.ds_grid);
        ui.icon(button(tools,"Мастер подключения",false,()->new SetupWizard(this).start()),R.drawable.ds_grid,TEAL);
        ui.icon(button(tools,"Добавить объект",false,()->edit(null)),R.drawable.ds_add,TEAL);
        ui.icon(button(tools,"Перенос объектов",false,()->new Transfer(this).show()),R.drawable.ds_transfer,TEAL);
        ui.icon(button(tools,"Проверить файл VPN",false,()->pick(this::preview)),R.drawable.ds_file,TEAL);
        LinearLayout c=card();
        ui.title(c,"Защита приложения",R.drawable.ds_lock);
        if (vault.enabled()) button(c,"Выключить биометрию",false,()->{
            try { vault.disable(); render(); } catch(Exception e) { note("Не удалось изменить биометрию."); }
        });
        else if (supportsBio() && viaPin) button(c,"Включить биометрию",false,()->biometric(true));
        button(c,"Сменить PIN",false,()->lock(true));
        text(root,"ДомСеть 1.0.0 · сборка 51",13,MUTED);
    }
    static JSONArray array(JSONObject v, String name) {
        JSONArray a = v.optJSONArray(name);
        return a == null ? new JSONArray() : a;
    }
    void overview() {
        progress = "";
        List<Button> actions = new ArrayList<>();
        List<Consumer<SiteMap>> rows = new ArrayList<>();
        LinearLayout heading=group(root,ui.roomy());
        heading.setGravity(Gravity.CENTER_VERTICAL);
        TextView title=text(heading,"Карта объектов",ui.roomy()?23:25,INK);
        if(ui.roomy()) ui.expand(title);
        Button refresh=button(heading,"Обновить все",true,()->refresh(true));
        refresh.setTextSize(14);
        if(ui.roomy()) refresh.setLayoutParams(new LinearLayout.LayoutParams(dp(140),-2));
        refresh.setOnClickListener(v->{
            if(poll!=null) finishReads();
            else if(!busy) refresh(true);
        });
        PhoneUI.Metric[] tiles=ui.metrics(
            new String[]{"На связи","VPN на связи","Устройства","Внимание"},
            new int[]{R.drawable.ds_router,R.drawable.ds_vpn,R.drawable.ds_clients,R.drawable.ds_warning});
        TextView status = text(root, "", 15, TEAL);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        ProgressBar meter = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        meter.setContentDescription("Ход опроса");
        meter.setIndeterminate(false);
        meter.setProgressTintList(android.content.res.ColorStateList.valueOf(TEAL));
        root.addView(meter, new LinearLayout.LayoutParams(-1, dp(10)));
        EditText search=input(root,"Объект, группа или модель",mapQuery,80,false);
        ui.icon(search,R.drawable.ds_search,MUTED);
        search.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH|android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        int[] shown={0};
        CheckBox filter = check(root, "Только требующие внимания", attentionOnly);
        TextView empty = text(root, "", 15, MUTED);
        Button resetFilter=button(root,"Сбросить фильтры",false,()->{filter.setChecked(false); search.setText("");});
        if(sites.length()==0) actions.add(button(root,"Добавить объект",true,()->new SetupWizard(this).start()));
        for (int i = 0; i < sites.length(); i++) {
            int pos = i;
            JSONObject s = sites.optJSONObject(i);
            boolean draft = s.optBoolean("Draft"), ready = enrolled(s);
            LinearLayout c = card();
            LinearLayout head=group(c,ui.roomy());
            TextView nameTitle=ui.title(head,name(s),R.drawable.ds_router);
            if(ui.roomy()) ui.expand(nameTitle);
            TextView stamp=text(head,"",12,MUTED);
            if (!draft)
                text(c, s.optString("Model") + "  ·  " + Engine.path(s)
                    + (s.optBoolean("Upstream") ? "  ·  За шлюзом провайдера" : ""), 14, MUTED);
            TextView state = text(c, "", 16, INK);
            LinearLayout facts=group(c,false);
            ui.rule(facts);
            TextView internet=ui.fact(facts,R.drawable.ds_globe,"Интернет");
            TextView wanValue=ui.fact(facts,R.drawable.ds_network,"IPv4 WAN");
            TextView securityValue=ui.fact(facts,R.drawable.ds_shield,"Безопасность");
            TextView vpnValue=ui.fact(facts,R.drawable.ds_vpn,"VPN");
            TextView devices=ui.fact(facts,R.drawable.ds_clients,"Устройств в сети");
            TextView time=text(c,"",13,MUTED);
            TextView news=text(c,"",14,TEAL);
            news.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            news.setBackground(bg(SOFT,10));
            news.setPadding(dp(9),dp(8),dp(9),dp(8));
            LinearLayout extra=group(null,false);
            disclosure(c,"Сведения аудита и IPv6",extra,false);
            TextView metrics=text(extra,"",14,MUTED);
            TextView diagnostic = text(c, "", 14, WARM);
            LinearLayout bar = group(c,ui.roomy());
            String label = draft ? "Продолжить настройку" : "Открыть";
            Button open = button(bar, label, false, () -> {
                index = pos;
                tab = 0;
                if (draft)
                    edit(s);
                else if (ready && managed(s) && success(responses.get(host(s))))
                    refresh(false);
                else
                    render();
            });
            open.setContentDescription(label + " · " + name(s));
            actions.add(open);
            if (!draft) {
                Button history = button(bar, "История", false, () -> {
                    index = pos;
                    tab = 0;
                    expandHistory = true;
                    render();
                });
                history.setContentDescription("История доступности · " + name(s));
                actions.add(history);
            }
            if (ready) {
                Button one = button(bar, "Проверить", false, () -> startReads(s));
                one.setContentDescription("Проверить · " + name(s));
                actions.add(one);
            }
            for(int j=0;j<bar.getChildCount();j++) {
                Button b=(Button)bar.getChildAt(j);
                b.setTextSize(14);
                b.setPadding(dp(3),dp(5),dp(3),dp(5));
            }
            rows.add(totals -> {
                JSONObject r = ready ? responses.get(host(s)) : null;
                boolean pending = poll != null && poll.pending(s);
                JSONObject info = !pending && success(r) ? r.optJSONObject("Overview") : null;
                boolean ok = info != null;
                SiteMap.State kind = SiteMap.state(draft, ready, r != null && !pending, ok,
                    ok && info.optBoolean("Attention"));
                boolean alert = totals.add(kind, ok ? info.optInt("VPNUp") : 0,
                    ok ? info.optInt("VPNTotal") : 0, ok ? info.optInt("ClientsUp") : 0,
                    ok ? info.optInt("ClientsTotal") : 0);
                JSONObject reading=ok?r.optJSONObject("Pulse"):null;
                String latest=reading==null?"":reading.optString("Latest");
                news.setText(latest.isEmpty()?"":"Новые события · "+latest);
                news.setVisibility(latest.isEmpty()?View.GONE:View.VISIBLE);
                if(!latest.isEmpty()&&!alert){alert=true;totals.attention++;}
                String line = draft ? "План подключения · опрос отключён"
                    : !ready ? "Требуется вход" : pending ? "Проверка…"
                    : r == null ? "Нет свежих данных" : ok ? "На связи" : "Ошибка проверки";
                stamp.setText(r!=null && !pending?r.optString("CheckedAt"):"");
                if (ok && alert)
                    line += "  ·  Требует внимания";
                state.setText(ok && r.optBoolean("ReserveUsed")?line+" · Резервный VPN":line);
                state.setTypeface(Typeface.DEFAULT, Typeface.BOLD);

                facts.setVisibility(ok?View.VISIBLE:View.GONE);
                int accent=alert?WARM:ok?TEAL:MUTED;
                state.setTextColor(accent);
                ui.icon(state,alert?R.drawable.ds_warning:ok?R.drawable.ds_ok:R.drawable.ds_clock,accent);
                JSONObject v6 = ok ? r.optJSONObject("IPv6") : null;
                JSONObject wan = ok ? r.optJSONObject("WAN") : null;
                JSONObject audit = ok ? r.optJSONObject("Security") : null;
                if(ok) {
                    internet.setText(SiteMap.internet(info.optString("Internet")));
                    wanValue.setText(wan==null?"Нет данных":wan.optString("Summary","Нет данных"));
                    securityValue.setText(audit==null?"Нет данных":audit.optString("Summary","Нет данных"));
                    securityValue.setTextColor(audit!=null&&audit.optInt("Findings")>0?WARM:INK);
                    securityValue.setContentDescription("Безопасность · "+securityValue.getText());
                    vpnValue.setText(SiteMap.ratio(info.optInt("VPNUp"),info.optInt("VPNTotal")));
                    devices.setText(SiteMap.ratio(info.optInt("ClientsUp"),info.optInt("ClientsTotal")));
                    devices.setContentDescription(info.optString("Devices","Устройств в сети · "+devices.getText()));
                }
                JSONObject visit=r==null||pending?null:r.optJSONObject("Check");
                String route=visit==null?"":ok?(managed(s)?"VPS и панель на связи":"Панель на связи")+
                    " · "+visit.optInt("Millis")+" мс":visit.optString("Path");
                time.setText(route);
                time.setVisibility(route.isEmpty()?View.GONE:View.VISIBLE);
                String details = ok ? info.optString("VPN")
                    + "\nIPv6 · "
                    + (v6 == null ? "Нет данных" : v6.optString("MapTitle", v6.optString("Title", "Нет данных")))
                    : r != null ? (success(r) ? "Обновите приложение." : r.optString("Error")) : "";
                if (!ok && !pending && !s.optString("Last").isEmpty())
                    details += (details.isEmpty() ? "" : "\n") + "Последний снимок · "
                        + s.optString("Last").split("\n", 2)[0];
                details+="\n"+startupStatus(s);
                JSONObject lastAudit=array(s,"Audits").optJSONObject(0);
                if(lastAudit!=null)details+="\nПоследний аудит · "+auditLine(lastAudit)+"\n"+lastAudit.optString("Checks");
                String reason = ok ? info.optString("Diagnosis") : r!=null && !pending ? r.optString("Error") : "";
                if (!pending && r != null && !r.optString("PathSummary").isEmpty()) {
                    details += "\n" + r.optString("PathSummary");
                    String notice = visit==null?"":visit.optString("Notice");
                    if (!notice.isEmpty()) reason += (reason.isEmpty() ? "" : "\n") + notice;
                }
                diagnostic.setText(reason);
                diagnostic.setVisibility(reason.isEmpty() ? View.GONE : View.VISIBLE);
                metrics.setText(pending ? "" : details);
                metrics.setVisibility(pending || details.isEmpty() ? View.GONE : View.VISIBLE);
                JSONObject place=s.optJSONObject("Place");
                String key=name(s)+" "+s.optString("Model")+" "+(place==null?"":place.optString("Label"));
                boolean show=(!filter.isChecked()||alert)&&key.toLowerCase(Locale.ROOT).contains(search.getText().toString().trim().toLowerCase(Locale.ROOT));
                if(show)shown[0]++;
                c.setVisibility(show?View.VISIBLE:View.GONE);
            });
        }
        updateMap = () -> {
            shown[0]=0;
            SiteMap totals = new SiteMap();
            for (Consumer<SiteMap> row : rows)
                row.accept(totals);
            int eligible = totals.total - totals.drafts - totals.logins;
            String source="По данным "+SiteMap.ratio(totals.online,eligible);
            tiles[0].set(SiteMap.ratio(totals.online,eligible),"Объектов · "+totals.total);
            tiles[1].set(totals.online==0?"—":SiteMap.ratio(totals.vpnUp,totals.vpnTotal),source);
            tiles[2].set(totals.online==0?"—":SiteMap.ratio(totals.devicesUp,totals.devicesTotal),"Устройств в сети");
            tiles[3].set(Integer.toString(totals.attention),"Требуют проверки");
            tiles[3].big.setTextColor(totals.attention>0?WARM:INK);
            ui.navEnabled(!busy);
            mapQuery=search.getText().toString();
            attentionOnly=filter.isChecked();
            String message = progress.isEmpty() && eligible > 0
                ? SiteMap.progress(totals.checked, eligible) : progress;
            status.setVisibility(message.isEmpty() ? View.GONE : View.VISIBLE);
            status.setText(message);
            meter.setVisibility(poll == null ? View.GONE : View.VISIBLE);
            if (poll != null) {
                meter.setMax(poll.total);
                meter.setProgress(poll.completed);
            }
            refresh.setVisibility(eligible > 0 ? View.VISIBLE : View.GONE);
            refresh.setText(poll == null ? "Обновить все" : "Остановить опрос");
            filter.setVisibility(totals.total == 0 ? View.GONE : View.VISIBLE);
            String hint = totals.total == 0
                ? "Для начала добавьте объект и отдельный профиль этого телефона."
                : filter.isChecked() && totals.attention == 0
                    ? (poll != null ? "Идёт проверка…" : totals.checked < eligible
                        ? "Не все объекты проверены." : "Нет предупреждений по результатам проверок.")
                    : "";
            if(shown[0]==0&&search.length()>0)hint="Совпадений нет. Измените поиск или фильтр.";
            resetFilter.setVisibility(shown[0]==0 && (filter.isChecked()||search.length()>0)?View.VISIBLE:View.GONE);
            empty.setText(hint);
            empty.setVisibility(hint.isEmpty() ? View.GONE : View.VISIBLE);
            for (Button action : actions)
                action.setEnabled(!busy);
        };
        search.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int p,int b,int c){}
            public void onTextChanged(CharSequence s,int p,int b,int c){}
            public void afterTextChanged(Editable s){if(updateMap!=null)updateMap.run();}
        });
        filter.setOnCheckedChangeListener((v, checked) -> updateMap.run());
        updateMap.run();
    }
    String auditLine(JSONObject row) {
        return new java.text.SimpleDateFormat("dd.MM.yyyy HH:mm",Locale.ROOT).format(new Date(row.optLong("At")*1000L))+" · "+row.optString("Head");
    }
    void portPanel(LinearLayout parent,JSONObject s, JSONObject history) {
        LinearLayout content=group(null,false);
        JSONArray rows=history==null ? array(s,"PortEvents") : array(history,"Events");
        boolean stale=history!=null && !history.optBoolean("Updated");
        disclosure(parent,"История UPnP · "+rows.length()+(stale ? " · нет свежих данных" : history!=null && history.optInt("Limit")>0 ? " · выборка до "+history.optInt("Limit")+" записей" : ""),content,false);
        long at=history!=null&&history.optLong("ReadAt")>0?history.optLong("ReadAt"):s.optLong("PortReadAt");
        text(content,at>0?"Последнее чтение UPnP · "+java.text.DateFormat.getDateTimeInstance().format(new Date(at*1000L)):"Время чтения журнала неизвестно",14,MUTED);
        if (history!=null) text(content,history.optString("Notice"),15,stale ? RED : INK);
        text(content,"До 100 событий по часам роутера. Правила могли уже закрыться. Имя определяется по журналу DHCP. Для обновления выберите «Проверить безопасность».",14,MUTED);
        if (rows.length()==0) text(content,"Сохранённых событий нет.",15,INK);
        if (history==null && rows.length()>0) button(content,"Очистить историю UPnP",false,() -> confirm(
            "Очистить историю UPnP на этом телефоне? При новой проверке события из журнала роутера могут появиться снова.",() -> {
            if (busy || sites==null || index<0 || current()!=s) return;
            try {
                JSONArray next=new JSONArray(sites.toString());
                next.getJSONObject(index).remove("PortEvents");
                next.getJSONObject(index).remove("PortReadAt");
                saveSites(next);
                sites=next;
                render();
            } catch(Exception e) {note("Не удалось очистить историю UPnP.");}
        }));
        for(int i=0;i<rows.length();i++) {
            JSONObject item=rows.optJSONObject(i);
            if(item==null) continue;
            text(content,item.optString("When"),14,MUTED);
            text(content,item.optString("Device"),17,INK);
            text(content,item.optString("Mapping")+"  ·  "+item.optString("Proof")+"\n",15,INK);
        }
    }
    void security(JSONObject s, JSONObject changes) {
        if (busy || sites == null || index < 0 || current() != s || !enrolled(s))
            return;
        boolean write = changes != null;
        if (write)
            responses.remove(host(s));
        call(s, write ? "applySecurity" : "securityAudit", write ? changes :
            fields("CollectUPnP",true,"PreviousUPnP",array(s,"PortEvents")), result -> {
            if (sites==null || index<0 || current()!=s) return;
            JSONObject history=result.optJSONObject("UPnP");
            if (!write && success(result) && history!=null && history.optBoolean("Updated") &&
                    history.optJSONArray("Events")!=null && history.optJSONArray("Events").length()<=100) {
                try {
                    JSONArray next=new JSONArray(sites.toString());
                    next.getJSONObject(index).put("PortEvents",history.getJSONArray("Events")).put("PortReadAt",history.optLong("ReadAt"));
                    saveSites(next);
                    sites=next;
                } catch(Exception e) {note("Не удалось сохранить историю UPnP на телефоне.");}
            }
            JSONObject audit=result.optJSONObject("Review");
            if(success(result) && audit!=null)try{
                JSONArray next=new JSONArray(sites.toString()),rows=array(current(),"Audits"),list=new JSONArray();
                list.put(audit);
                for(int i=0;i<rows.length() && list.length()<16;i++){
                    JSONObject old=rows.getJSONObject(i);
                    if(i==0 && audit.optString("Body").equals(old.optString("Body")) && audit.optString("Checks").equals(old.optString("Checks")) && audit.optString("Grade").equals(old.optString("Grade")))continue;
                    list.put(old);
                }
                next.getJSONObject(index).put("Audits",list);
                saveSites(next);sites=next;
            }catch(Exception e){note("Ошибка сохранения истории аудита.");}
            securityResult(current(), result);
        });
        render();
    }

    void securityResult(JSONObject s, JSONObject r) {
        reset();
        editor = true; // Back returns to the object's summary.
        LinearLayout row = group(root, true);
        button(row, "К объекту", false, () -> {
            if (data() == null) refresh(false); else render();
        });
        lockButton = button(row, "Заблокировать", false, () -> lock(false));
        text(root, "Безопасность", 24, INK);
        text(root, name(s) + " · " + s.optString("Model"), 16, MUTED);
        button(root, "Проверить заново", false, () -> security(s, null));
        JSONObject plan = r.optJSONObject("Hardening"), info = r.optJSONObject("Security");
        if (!success(r) || plan == null || info == null) {
            text(root, success(r) ? "Неполный ответ. Проверьте объект заново." : r.optString("Error"), 16, RED);
            return;
        }
        if (!r.optString("Message").isEmpty())
            text(root, r.optString("Message"), 16, TEAL).setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        LinearLayout summary = card();
        text(summary, info.optString("Summary"), 18, INK);
        text(summary, plan.optString("Access"), 15, MUTED);
        text(summary, plan.optString("Tokens"), 16, INK);
        if(r.optJSONObject("Review")!=null)text(summary,r.optJSONObject("Review").optString("Head"),17,INK);
        text(summary, plan.optString("Checks"), 16, INK);
        if (!plan.optString("Storage").isEmpty())
            text(summary, plan.optString("Storage"), 15, INK);
        LinearLayout details = group(null, false);
        disclosure(summary, "Что проверено", details, false);
        text(details, info.optString("Detail"), 15, INK);
        text(details, "Доступность служб из интернета не проверялась.", 14, MUTED);
        portPanel(root,s,r.optJSONObject("UPnP"));
        JSONArray actions = array(plan, "Actions");
        JSONObject labels = plan.optJSONObject("Labels"), effects = plan.optJSONObject("Effects");
        if (r.optBoolean("Writable") && actions.length() > 0 && labels != null && effects != null) {
            LinearLayout options = card();
            text(options, "Выберите действия", 18, INK);
            Set<String> notes = new HashSet<>();
            Map<String,CheckBox> boxes = new LinkedHashMap<>();
            for (int i=0; i<actions.length(); i++) {
                String id = actions.optString(i);
                if (labels.optString(id).isEmpty() || effects.optString(id).isEmpty()) continue;
                boxes.put(id, check(options, labels.optString(id), false));
                if (notes.add(effects.optString(id))) text(options, effects.optString(id), 14, MUTED);
            }
            text(options, "Проверка действует 5 минут. Перед применением настройки будут сверены заново.", 14, MUTED);
            Button apply = button(options, "Применить действия", true, () -> {
                List<String> ids = new ArrayList<>(), titles = new ArrayList<>();
                Set<String> impact = new LinkedHashSet<>();
                for (String id : boxes.keySet()) {
                    if (!boxes.get(id).isChecked()) continue;
                    ids.add(id);
                    titles.add(labels.optString(id));
                    impact.add(effects.optString(id));
                }
                if (ids.isEmpty()) return;
                JSONObject args = fields("Revision", r.optString("Revision"), "Issued", plan.optLong("Issued"),
                    "Selected", new JSONArray(ids), "Confirm", true);
                confirm(name(s) + "\nПрименить действия?\n" + TextUtils.join("\n",titles) + "\n\n"
                    + TextUtils.join("\n",impact) + "\nБудет сохранена текущая конфигурация роутера. Завершите другие изменения перед подтверждением.",
                    () -> security(s, args));
            });
            apply.setEnabled(false);
            apply.setAlpha(0.55f);
            for (CheckBox box : boxes.values())
                box.setOnCheckedChangeListener((v, checked) -> {
                    boolean any = false;
                    for (CheckBox b : boxes.values()) any |= b.isChecked();
                    apply.setEnabled(any);
                    apply.setAlpha(any ? 1f : 0.55f);
                });
        } else {
            text(root, plan.optString("Limit"), 15, INK);
        }
        JSONArray advice = array(plan,"Advice");
        if (advice.length()>0) text(root,"Проверить вручную",19,INK);
        for (int i=0; i<advice.length(); i++)
            text(card(), advice.optString(i), 16, INK);
    }

    JSONObject readOptions(JSONObject s) {
        int route=Engine.route(s);
        int alt=ClientTools.backupSlot(route,Engine.hub(s),
            getSharedPreferences("onboarding",MODE_PRIVATE).getBoolean("reserve",false),
            enrolled(s)&&!s.optBoolean("Manual"));
        if(alt<0||!managed(s)||s.optString("Pin").isEmpty()||s.optString("Model").isEmpty())return new JSONObject();
        String backup=s.optString(ClientTools.configKey(alt));
        String dest=s.optString(ClientTools.addressKey(alt));
        if(backup.isEmpty()||!ClientTools.privateIP(dest))return new JSONObject();
        return fields("Standby",fields("Config",backup,"Router",dest));
    }
    void hubControls(JSONObject s) {
        boolean on=Engine.hub(s),missing=s.optString("HubClient").isEmpty();
        String base=ClientTools.ROUTES[Engine.route(s)];
        LinearLayout box=group(null,false);
        TextView status=text(box,on?"Резерв для опроса — "+base+". Следующая проверка начнётся с Hub.":
            "Нужен отдельный клиентский .conf DomSet Hub для этого телефона. Вход сохранится после проверки.",14,MUTED);
        button(box,missing?"Выбрать файл .conf":on?"Вернуться на "+base:"Проверить и включить Hub",false,()->{
            if(busy||s!=current())return;
            if(on){tryHub(s,false,s.optString("HubClient"),s.optString("HubAddress"),status);return;}
            confirm("После проверки DomSet Hub станет основным. "+base+
              " останется резервом для опроса. Запись настроек через резерв не повторяется.",()->{
                if(s!=current()||busy)return;
                if(missing)pick(file->inspectHub(s,file,status));
                else inspectHub(s,s.optString("HubClient"),status);
            });
        });
        if(!on&&!missing)button(box,"Удалить профиль Hub с телефона",false,()->
            confirm("Удалить только локальный профиль Hub? Для отзыва ключа на сервере удалите клиента отдельно.",()->{
                if(busy||s!=current())return;
                try{
                    JSONArray next=new JSONArray(sites.toString());
                    JSONObject changed=next.getJSONObject(index);
                    changed.remove("HubClient");changed.remove("HubAddress");changed.remove("PreferHub");
                    saveSites(next);sites=next;render();
                }catch(Exception e){note("Прежний профиль сохранён.");}
            }));
        disclosure(root,on?"DomSet Hub · подключён":"DomSet Hub",box,false);
    }
    void inspectHub(JSONObject s,String file,TextView status){
        if(busy||s!=current())return;
        if(file==null||file.length()>65536){note("Выберите клиентский .conf до 64 КБ.");return;}
        status.setText("Проверяю профиль…");
        call(null,"inspectHub",fields("File",file,"Management",Engine.baseConfig(s)),r->{
            if(s!=current())return;
            JSONObject spec=r.optJSONObject("Setup");
            if(!success(r)||spec==null){status.setText(r.optString("Error","Проверьте клиентский .conf."));return;}
            tryHub(s,true,file,spec.optString("Router"),status);
        });
    }
    void tryHub(JSONObject s,boolean use,String file,String address,TextView status){
        int slot=index;
        if(s!=current()||busy||!managed(s)||!enrolled(s)||s.optBoolean("Manual")||Engine.baseConfig(s).isEmpty())return;
        final JSONObject trial;
        try{
            trial=new JSONObject(s.toString()).put("HubClient",file).put("HubAddress",address).put("PreferHub",use);
        }catch(JSONException e){note("Не удалось подготовить профиль.");return;}
        status.setText("Проверяю вход через "+Engine.path(trial)+"…");
        call(trial,"read",fields("FirstLogin",true),r->{
            if(index!=slot||s!=current())return;
            if(!success(r)||r.optBoolean("ReserveUsed")||!ClientTools.accepts(s.optString("Pin"),s.optString("Model"),r.optString("Pin"),r.optString("Model"))){
                status.setText((success(r)?"Панель или модель не совпала.":r.optString("Error"))+" Прежний путь и автовход сохранены.");return;
            }
            try{
                JSONArray next=new JSONArray(sites.toString());
                next.put(slot,trial);saveSites(next);
                sites=next;remember(trial,r);render();
            }catch(Exception e){status.setText("Не удалось сохранить профиль Hub.");}
        });
    }

    void routeSwitch(JSONObject currentSite) {
        if(!enrolled(currentSite)||currentSite.optBoolean("Manual")||currentSite.optString("Pin").isEmpty()
            ||currentSite.optString("Model").isEmpty())return;
        LinearLayout alternatives=group(null,ui.roomy());
        TextView status=text(alternatives,"",14,TEAL);
        status.setVisibility(View.GONE);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        int count=0;
        for(int i=0;i<ClientTools.ROUTES.length;i++) {
            if(i==Engine.route(currentSite) || !ClientTools.privateIP(currentSite.optString(ClientTools.addressKey(i)))
                || (i!=ClientTools.LAN && currentSite.optString(ClientTools.configKey(i)).isEmpty())) continue;
            final int choice=i;
            count++;
            button(alternatives,ClientTools.ROUTES[i],false,()->{
                int slot=index;
                JSONObject trial;
                try {
                    trial=new JSONObject(currentSite.toString()).put("LocalMode",choice==ClientTools.LAN)
                        .put("UseAmnezia",choice==ClientTools.AWG);
                } catch(JSONException e){note("Не удалось подготовить профиль.");return;}
                status.setVisibility(View.VISIBLE);
                status.setText("Проверяю вход…");
                call(trial,"read",fields("FirstLogin",true),result->{
                    if(index!=slot || current()!=currentSite)return;
                    if (!success(result)||!ClientTools.accepts(trial.optString("Pin"),trial.optString("Model"),
                        result.optString("Pin"),result.optString("Model"))) {
                        status.setText((success(result)?"Панель или модель не совпала.":result.optString("Error"))+
                            " Прежнее подключение сохранено.");return;
                    }
                    try {
                        JSONArray next=new JSONArray(sites.toString());
                        next.put(slot,trial);
                        saveSites(next);
                        sites=next;remember(trial,result);render();
                    } catch(Exception e){status.setText("Не удалось сохранить подключение. Прежний профиль оставлен.");}
                });
            });
        }
        if(count>0)disclosure(root,"Сменить подключение",alternatives,false);
    }
    void details() {
        JSONObject s = current(), r = data();
        if (s.optBoolean("Draft")) {
            index = -1;
            render();
            return;
        }
        text(root,name(s),25,INK);
        text(root,s.optString("Model")+(success(r)?"  ·  "+r.optString("OS"):""),14,MUTED);
        TextView path=text(root,(r!=null&&r.optBoolean("ReserveUsed")?"Резервный VPN":Engine.path(s))+
            (r!=null?"  ·  "+r.optString("CheckedAt"):""),14,TEAL);
        ui.icon(path,managed(s)?R.drawable.ds_vpn:R.drawable.ds_globe,TEAL);
        LinearLayout row=group(root,ui.roomy());
        if (enrolled(s)) button(row,"Проверить",false,()->refresh(false));
        button(row,enrolled(s)?"Профиль":"Войти",false,()->edit(s));
        if(tab==0){
            if(enrolled(s)&&!s.optBoolean("Manual")&&managed(s)&&!s.optString("Pin").isEmpty()&&!s.optString("Model").isEmpty())
                hubControls(s);
            if(!Engine.hub(s))routeSwitch(s);
        }
        if(enrolled(s) && success(r)) ui.navigation(true);
        if(tab==0 || !success(r) || !enrolled(s)) {
            LinearLayout journal=group(null,false);
            disclosure(root,"История, события и трафик",journal,expandHistory);
            historyPanel(journal,s);
            portPanel(journal,s,null);
            JSONObject pulse=s.optJSONObject("Pulse");
            if(pulse!=null){
                JSONArray events=array(pulse,"Events");
                LinearLayout timeline=group(null,false);
                disclosure(journal,"События · "+events.length(),timeline,false);
                text(timeline,"До 50 изменений, замеченных во время опросов на этом устройстве.",14,MUTED);
                for(int j=0;j<events.length();j++)text(timeline,events.optString(j),15,INK);
                LinearLayout body=group(null,false);
                disclosure(journal,"Трафик · "+java.text.DateFormat.getDateTimeInstance().format(new Date(pulse.optLong("At")*1000L)),body,false);
                text(body,"RX · принято, TX · передано. Счётчики устройств и VPN могут пересекаться.",14,MUTED);
                text(body,pulse.optString("Usage"),15,INK);
            }
            button(root,"Инвентарь",false,()->{if(!busy)new Inventory(this).show();});
            if (s.optBoolean("Manual") && enrolled(s))
                button(root, "Закрыть сеанс", false, () -> {
                    clearLogin(s);
                    responses.remove(host(s));
                    render();
                });
            if (r != null && !r.optString("PathSummary").isEmpty()) {
                text(journal,r.optString("PathSummary"),15,MUTED);
                String change=r.optJSONObject("Check")==null?"":r.optJSONObject("Check").optString("Notice");
                if (!change.isEmpty()) text(root,change,15,RED);
            }
            if (enrolled(s))
                button(root, "Проверить безопасность", false, () -> security(s, null));
            if (!s.optString("Last").isEmpty()) {
                LinearLayout snapshot = group(null, false);
                disclosure(journal, "Последний снимок · только чтение", snapshot, false);
                snapshot.setVisibility(View.GONE);
                text(snapshot, s.optString("Last"), 15, MUTED);
                button(snapshot, "Удалить снимок", false,
                    () -> confirm("Удалить сохранённый снимок этого объекта?", () -> {
                        try {
                            JSONArray next = new JSONArray(sites.toString());
                            next.getJSONObject(index).remove("Last");
                            saveSites(next);
                            sites = next;
                            render();
                        } catch (Exception e) {
                            note("Не удалось удалить снимок.");
                        }
                    }));
            }
        }
        if (!enrolled(s)) {
            text(root, "Войдите для обновления данных.", 15, MUTED);
            return;
        }
        if (!success(r)) {
            text(root, r == null ? "Нет свежих данных" : r.optString("Error"), 16, RED);
            return;
        }
        JSONArray links=array(r,"Links"),clients=array(r,"Clients");
        if (tab==0) {
            PhoneUI.Metric[] tiles=ui.metrics(new String[]{"Интернет","Время работы","VPN на связи","В сети"},
                new int[]{R.drawable.ds_globe,R.drawable.ds_clock,R.drawable.ds_vpn,R.drawable.ds_clients});
            JSONObject totals=r.optJSONObject("Overview");
            tiles[0].set(totals==null?"—":SiteMap.internet(totals.optString("Internet")),"Проверка роутера");
            tiles[1].set(SiteMap.uptime(r.optLong("Uptime")),"С момента запуска");
            tiles[2].set(totals==null?"—":SiteMap.ratio(totals.optInt("VPNUp"),totals.optInt("VPNTotal")),"Туннели");
            tiles[3].set(totals==null?"—":SiteMap.ratio(totals.optInt("ClientsUp"),totals.optInt("ClientsTotal")),"Устройства");
            JSONArray auditRows=array(current(),"Audits");
            if(auditRows.length()>0){
                LinearLayout contents=group(null,false);
                for(int i=0;i<auditRows.length();i++){
                    JSONObject e=auditRows.optJSONObject(i);
                    if(e!=null)text(contents,auditLine(e)+"\n"+e.optString("Checks")+"\n"+e.optString("Body")+"\n",14,INK);
                }
                disclosure(root,"История расширенных проверок",contents,false);
            }
            text(root, r.optString("Health"), 14, MUTED);
            JSONObject wan = r.optJSONObject("WAN"), audit = r.optJSONObject("Security");
            text(root, "IPv4 WAN · " + (wan == null ? "Нет данных" : wan.optString("Detail")), 15, INK);
            if (audit != null) {
                LinearLayout status = card();
                text(status, "Аудит безопасности · " + audit.optString("Summary"), 17,
                     audit.optInt("Findings") > 0 ? RED : INK).setAccessibilityHeading(true);
                TextView results = text(status, audit.optString("Detail") +
                    "\nУровень public у службы означает разрешение в настройках. Внешняя доступность не проверялась.", 15, MUTED);
                results.setVisibility(View.GONE);
                Button more = button(status, "Показать проверку", false, () -> {});
                more.setOnClickListener(v -> {
                    boolean show = results.getVisibility() != View.VISIBLE;
                    results.setVisibility(show ? View.VISIBLE : View.GONE);
                    more.setText(show ? "Скрыть проверку" : "Показать проверку");
                    more.setStateDescription(show ? "Развёрнуто" : "Свёрнуто");
                });
            }
        }
        JSONObject v6 = r.optJSONObject("IPv6");
        if (v6 != null && (tab==0 || tab==2 && v6.optBoolean("Risk"))) {
            boolean risk = v6.optBoolean("Risk");
            LinearLayout status6 = card();
            text(status6, "IPv6 · " + v6.optString("Title", "Нет данных"), 17, risk ? RED : INK)
                .setAccessibilityHeading(true);
            text(status6, v6.optString("Detail"), 15, MUTED);
            if (v6.has("Evidence")) {
                text(status6, "Маршрут · " + v6.optString("RouteText"), 15, MUTED);
                text(status6, "Домашняя сеть · " + v6.optString("LANText"), 15, MUTED);
                text(status6, "NAT66 · " + v6.optString("NAT66"), 15, MUTED);
                text(status6, "VPN-политика · " + v6.optString("VPNRisk"), 15, INK);
                text(status6, "Блокировка · " + v6.optString("BlockRisk"), 15, INK);
                text(status6, v6.optString("Evidence"), 15, risk ? RED : MUTED)
                    .setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            } else if (risk)
                text(status6, v6.optString("Warning"), 15, RED);
        }
        if (tab==0) {
            LinearLayout tunnels=card();
            ui.title(tunnels,"VPN-туннели",R.drawable.ds_vpn);
            if(links.length()==0) text(tunnels,"В ответе нет туннелей.",14,MUTED);
            for (int i=0;i<links.length();i++) {
                JSONObject t=links.optJSONObject(i);
                if(t==null) continue;
                ui.rule(tunnels);
                ui.line(tunnels,name(t),t.optString("Status","Нет данных"),t.optString("ID"),
                    R.drawable.ds_vpn,t.optBoolean("Active"));
            }
            button(tunnels,"Управление VPN",false,()->{tab=1;render();});
            LinearLayout devices=card();
            ui.title(devices,"Устройства в сети",R.drawable.ds_clients);
            int visible=0;
            for(int i=0;i<clients.length() && visible<5;i++){
                JSONObject v=clients.optJSONObject(i);
                if(v==null || !v.optBoolean("Active")) continue;
                visible++;
                ui.rule(devices);
                ui.line(devices,name(v),"В сети",v.optString("IP")+"  ·  "+v.optString("Connection"),
                    R.drawable.ds_clients,true);
            }
            if(visible==0) text(devices,"В опросе нет активных устройств.",14,MUTED);
            button(devices,"Все устройства",false,()->{tab=2;render();});
            return;
        }
        boolean write = r.optBoolean("Writable") && managed(s) && !r.optString("Revision").isEmpty();
        if (!write)
            text(root,
                r.optString("Message").isEmpty()
                    ? "Только просмотр. Для изменений требуются VPN управления, ОС 5.x и права записи."
                    : r.optString("Message"),
                14, MUTED);
        if (tab == 1) {
            ui.title(root,"VPN-туннели",R.drawable.ds_vpn);
            if (write)
                button(root, "Импорт AmneziaWG / WireGuard · .uu, .conf и другие", false,
                    () -> pick(this::preview));
            JSONArray log=array(s,"VPNJournal");
            if(log.length()>0){
                LinearLayout list=group(null,false);
                disclosure(root,"История VPN · последние 30 опросов",list,false);
                for(int i=0;i<log.length();i++)text(list,log.optString(i),14,INK);
            }
            for (int i = 0; i < links.length(); i++) tunnel(links.optJSONObject(i), write);
        } else {
            LinearLayout commands=group(null,false);
            disclosure(root,"Трафик и групповые политики",commands,false);
            text(commands,
                "Проверка маршрута использует действующую политику. Для смены выхода выберите политику и "
                + "нажмите «Назначить».",
                14, MUTED);
            if(managed(s)){
                TextView usage=text(commands,"",15,INK);
                usage.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
                button(commands,"Сводка трафика роутера",false,()->{
                    usage.setText("Чтение статистики…");
                    call(s,"trafficSummary",new JSONObject(),reply->usage.setText(success(reply)?reply.optString("Message"):reply.optString("Error")));
                });
            }
            policyGroup(commands,r,clients,write);
            EditText query = input(root, "Поиск по имени, IP, MAC или политике", "", 128, false);
            CheckBox only = check(root, "Только в сети", true);
            TextView found = text(root, "", 14, MUTED);
            found.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            Map<View, JSONObject> cards = new LinkedHashMap<>();
            for (boolean online : new boolean[] {true, false})
                for (int i = 0; i < clients.length(); i++) {
                    JSONObject v = clients.optJSONObject(i);
                    if (v.optBoolean("Active") == online) {
                        client(v, write);
                        cards.put(root.getChildAt(root.getChildCount() - 1), v);
                    }
                }
            Runnable filter = () -> {
                int count = 0;
                JSONObject labels = r.optJSONObject("PolicyLabels");
                for (Map.Entry<View, JSONObject> pair : cards.entrySet()) {
                    JSONObject v = pair.getValue();
                    String policy = v.optString("Policy");
                    String label = name(v) + " " + v.optString("IP") + " " + v.optString("Mac") + " "
                        + policy + " " + (labels == null ? "" : labels.optString(policy));
                    boolean show = ClientTools.matches(
                        query.getText().toString(), only.isChecked(), v.optBoolean("Active"), label);
                    pair.getKey().setVisibility(show ? View.VISIBLE : View.GONE);
                    if (show)
                        count++;
                }
                found.setText(count == 0 ? "Нет подходящих устройств"
                                         : "Показано " + count + " из " + clients.length());
            };
            query.addTextChangedListener(new TextWatcher() {
                public void beforeTextChanged(CharSequence s, int a, int b, int c) {
                }
                public void onTextChanged(CharSequence s, int a, int b, int c) {
                }
                public void afterTextChanged(Editable s) {
                    filter.run();
                }
            });
            only.setOnCheckedChangeListener((v, on) -> filter.run());
            filter.run();
        }
    }
    void internetControls(LinearLayout card, LinearLayout actions, JSONObject v, boolean write) {
        String op = v.optString("AccessOp"), mac = v.optString("Mac");
        boolean block = "blockInternet".equals(op), restore = "restoreInternet".equals(op);
        String policy = v.optString("AccessPolicy"), receipt = v.optString("AccessReceipt");
        JSONObject v6 = data().optJSONObject("IPv6");
        String warning = v6 != null ? v6.optString("Warning", "Блокировка IPv6 не проверена.")
                                    : "Блокировка IPv6 не проверена.";
        if (v.optBoolean("IPv6Global"))
            text(card, "Глобальный IPv6-адрес", 15, INK);
        if (restore)
            text(card, warning, 15, MUTED);
        if (!v.optString("Internet").isEmpty())
            text(card, v.optString("Internet"), 15, restore ? RED : MUTED);
        if (!write || (!block && !restore) || policy.isEmpty() || receipt.isEmpty())
            return;
        String title = block ? "Запретить интернет" : "Восстановить доступ";
        Button action = button(actions, title, false, () -> {
            String note = block
                ? "Запретить интернет этому устройству и сохранить политику «" + policy
                    + "» на этом телефоне. Локальная сеть останется доступна. Убедитесь, что это не управляющее устройство или узел Mesh."
                : "Снять запрет и вернуть исходную политику «" + policy
                    + "». Если выход недоступен, интернет может не заработать.";
            if (block)
                note += "\n\n" + warning + " Мобильная сеть работает вне роутера.";
            change(op, name(v) + " · " + mac + "\n" + note,
                   fields("Mac", mac, "ExpectedIP", v.optString("IP")), receipt);
        });
        if (block)
            action.setTextColor(RED);
        action.setContentDescription(title + " · " + name(v) + " · " + mac);
    }
    void prepareInternet(JSONObject site, String op, String mac, String receipt) throws Exception {
        if (receipt == null || receipt.isEmpty() || !managed(site))
            throw new IllegalStateException();
        JSONObject entries = site.optJSONObject("AccessRecords");
        if (entries == null)
            entries = new JSONObject();
        if (entries.has(mac) && !receipt.equals(entries.getString(mac)))
            throw new IllegalStateException();
        if ("blockInternet".equals(op)) {
            entries.put(mac, receipt);
            site.put("AccessRecords", entries);
            saveSites(sites);
        }
        JSONObject stored = vault.sites().getJSONObject(index);
        if (!host(stored).equals(host(site)) || !stored.getString("Pin").equals(site.getString("Pin"))
            || !receipt.equals(stored.getJSONObject("AccessRecords").getString(mac))
            || !receipt.equals(entries.getString(mac)))
            throw new IllegalStateException();
    }
    void change(String op, String info, JSONObject args) {
        change(op, info, args, null);
    }
    void change(String op, String info, JSONObject args, String receipt) {
        if (busy)
            return;
        JSONObject s = current();
        confirm(name(s) + "\n" + info
                + ("recoverVPN".equals(op)?"\nБез сохранения конфигурации.":"\nБудет сохранена текущая конфигурация роутера. Завершите другие изменения перед "
                    + "подтверждением."),
            () -> {
                try {
                    args.put("Confirm", true).put("Revision", data().getString("Revision"));
                } catch (Exception e) {
                    note("Сначала обновите объект.");
                    return;
                }
                if ("blockInternet".equals(op) || "restoreInternet".equals(op)) {
                    try {
                        prepareInternet(s, op, args.getString("Mac"), receipt);
                    } catch (Exception e) {
                        note("Не удалось подтвердить сохранение исходной политики. Команда не отправлена.");
                        return;
                    }
                }
                call(s, op, args, r -> {
                    String saved = r.optString("CascadeSavedKey");
                    if (success(r) && !saved.isEmpty() && args.has("Cascade")) {
                        try {
                            JSONObject routes = s.optJSONObject("Cascades");
                            if (routes == null) routes = new JSONObject();
                            routes.put(saved, args.getString("Endpoint"));
                            s.put("Cascades",routes);
                            saveSites(sites);
                        } catch (Exception e) {
                            note("Каскад применён. Для возврата к прежнему адресу понадобится исходный профиль.");
                        }
                    }
                    if ("restoreInternet".equals(op) && success(r) && !r.optString("Revision").isEmpty()
                        && s.optJSONObject("AccessRecords") != null)
                        s.optJSONObject("AccessRecords").remove(args.optString("Mac"));
                    remember(s, r);
                    render();
                    if (success(r))
                        note(r.optString("Message"));
                });
                render();
            });
    }
    // The local check receives only the two endpoints. The profile, credentials
    // and router revision are used by change() after explicit confirmation.
    void cascadeOption(LinearLayout panel, LinearLayout direct, String from, java.util.function.BiConsumer<String,String> apply) {
        CheckBox use = check(panel, "Каскад Amnezia", false);
        LinearLayout details = group(panel, false);
        details.setVisibility(View.GONE);
        String hint = "В кабинете Amnezia Cloud Hosting дождитесь статуса «Активен». Вставьте строку UDP целиком или адрес VPN и порт слева от стрелки. Строка SSH не подходит.";
        text(details, hint, 15, MUTED);
        EditText socket = input(details, "Адрес VPN и UDP-порт Каскада · обязательно", "", 512, false);
        socket.setHint("IPv4:порт");
        socket.setAccessibilityDelegate(new View.AccessibilityDelegate() {
            @Override public void onInitializeAccessibilityNodeInfo(View view, android.view.accessibility.AccessibilityNodeInfo node) {
                super.onInitializeAccessibilityNodeInfo(view,node);
                node.setHintText("IPv4:порт. " + hint);
            }
        });
        use.setOnCheckedChangeListener((b,on) -> {
            details.setVisibility(on ? View.VISIBLE : View.GONE);
            direct.setVisibility(on ? View.GONE : View.VISIBLE);
            if (on) socket.requestFocus();
        });
        button(details, "Проверить каскад…", true, () -> {
            if (busy) return;
            String value = socket.getText().toString();
            JSONObject site = current();
            call(null, "previewCascade", fields("Endpoint", from, "Cascade", value), r -> {
                if (!socket.isAttachedToWindow() || !use.isChecked() || site != current() ||
                    !value.equals(socket.getText().toString())) return;
                if (!success(r) || r.optString("Message").isEmpty()) {
                    String issue = r.optString("Error");
                    socket.setError(issue.isEmpty() ? "Не удалось проверить строку UDP." : issue);
                    socket.requestFocus();
                    return;
                }
                apply.accept(value,r.optString("Message"));
            });
        });
        panel.addView(direct, new LinearLayout.LayoutParams(-1,-2));
    }
    void tunnel(JSONObject t, boolean write) {
        LinearLayout c = card();
        String id = t.optString("ID"), title = name(t) + " · " + id;
        ui.title(c,title,R.drawable.ds_vpn);
        boolean enabled = t.optBoolean("Enabled");
        text(c, t.optString("Status", "Нет данных"), 15, t.optBoolean("Active") ? TEAL : MUTED);
        text(c, (t.optString("IP") + "   " + t.optString("Endpoint") + "   MTU " + t.optInt("MTU")).trim(),
            14, MUTED);
        if (!t.optString("Detailed").isEmpty())
            text(c, t.optString("Detailed"), 14, MUTED);
        String from = t.optString("Endpoint"), binding = t.optString("CascadeKey");
        JSONObject saved = current().optJSONObject("Cascades");
        String previous = saved == null || binding.isEmpty() ? "" : saved.optString(binding);
        if (!previous.isEmpty()) text(c, "Каскад Amnezia · прежний адрес " + previous, 15, INK);
        regionButton(c, t);
        if(!t.optString("Recovery").isEmpty())text(c,t.optString("Recovery"),15,MUTED);
        if(write&&t.optBoolean("CanRecover"))
            button(c,"Перезапустить VPN",false,()->change("recoverVPN","Перезапустить "+title+"?\n"+t.optString("Recovery"),fields("ID",id)))
                .setContentDescription("Перезапустить VPN · "+title);
        if (!write || t.optBoolean("Protected")) {
            text(c, "Только просмотр", 14, MUTED);
            return;
        }
        String action = enabled ? "Выключить" : "Включить";
        String conflict = t.optString("StartBlock");
        if (!conflict.isEmpty())
            text(c, conflict, 15, RED);
        Button toggle = button(c, action, false,
            ()
                -> change(enabled ? "stop" : "start",
                    action + " " + title + "? Проверьте зависимые устройства.", fields("ID", id)));
        toggle.setContentDescription(action + " · " + title);
        toggle.setEnabled(conflict.isEmpty());
        if (enabled)
            return;
        button(c, "Настроить", false, () -> {
            reset();
            editor = true;
            LinearLayout form = card();
            text(form, title, 20, INK);
            text(form, "Сейчас · " + from, 15, MUTED);
            LinearLayout direct = group(null,false);
            if (!previous.isEmpty()) {
                button(form,"Вернуть прежний адрес",false,() -> change("edit",
                    title + "\n" + from + " → " + previous + "\nТуннель останется выключенным.",
                    fields("ID", id, "MTU", t.optInt("MTU"), "Endpoint", previous)));
            }
            if (!binding.isEmpty() && previous.isEmpty() && !t.optBoolean("Active")) {
                cascadeOption(form,direct,from,(raw,route) -> change("edit",title+"\n"+route,
                    fields("ID",id,"MTU",t.optInt("MTU"),"Endpoint",from,"Cascade",raw)));
            } else form.addView(direct,new LinearLayout.LayoutParams(-1,-2));
            EditText mtu = input(direct, "MTU от 576 до 1500", t.optString("MTU"), 4, false);
            mtu.setInputType(InputType.TYPE_CLASS_NUMBER);
            EditText ep = input(direct, "Сервер и порт", t.optString("Endpoint"), 260, false);
            ep.setEnabled(!t.optString("Endpoint").isEmpty());
            button(direct, "Сохранить", true, () -> {
                int m;
                try {
                    m = Integer.parseInt(mtu.getText().toString());
                } catch (Exception e) {
                    note("Введите MTU.");
                    return;
                }
                String host = ep.getText().toString().trim();
                if (host.isEmpty()) {
                    note("Укажите сервер и порт.");
                    return;
                }
                change("edit", title + "\nMTU " + m + "\n" + host,
                    fields("ID", id, "MTU", m, "Endpoint", host));
            });
            button(form, "Назад", false, this::render);
        }).setContentDescription("Настроить · " + title);
        String reason = t.optString("DeleteBlock", "Обновите объект перед удалением.");
        String impact = t.optString("DeleteNotice");
        if (!reason.isEmpty())
            text(c, reason, 15, MUTED);
        else if (!impact.isEmpty())
            text(c, "При удалении\n" + impact, 15, INK);
        Button remove = button(c, "Удалить", false, () -> change("retire",
            "Удалить " + title + "?\n" + (impact.isEmpty() ? "" : impact + "\n")
                + "Для восстановления потребуется исходный файл.", fields("ID", id)));
        remove.setEnabled(reason.isEmpty() && !t.isNull("DeleteNotice"));
        remove.setTextColor(RED);
        remove.setContentDescription("Удалить · " + title);
    }
    void regionButton(LinearLayout card, JSONObject t) {
        String ip = t.optString("ServerIPv4");
        if (!ClientTools.publicIP(ip) || t.optBoolean("Protected") || !t.optBoolean("Active")
            || !t.optBoolean("Enabled"))
            return;
        text(card, "IPv4 узла подключения · " + ip, 15, INK);
        text(card,
            "При каскаде показан промежуточный узел. По нажатию ipwho.is получит адрес узла и увидит внешний IP телефона. Регион определяется "
            + "приблизительно.",
            14, MUTED);
        TextView result = text(card, "", 15, INK);
        card.removeView(result);
        result.setVisibility(View.GONE);
        result.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        Button action = button(card, "Проверить регион узла", false, () -> {
            int ticket = epoch;
            busy = true;
            result.setVisibility(View.VISIBLE);
            result.setText("Запрашиваю регион…");
            worker.execute(() -> {
                String value;
                try {
                    value = Engine.region(ip);
                } catch (Exception e) {
                    value = "Регион недоступен. Повторите запрос позже.";
                }
                String label = value;
                runOnUiThread(() -> {
                    if (ticket != epoch)
                        return;
                    busy = false;
                    if (result.isAttachedToWindow())
                        result.setText(label);
                });
            });
        });
        action.setContentDescription("Проверить регион узла " + ip + " через ipwho.is");
        card.addView(result);
    }
    void routeCheck(LinearLayout card, JSONObject client) {
        if (!client.optBoolean("CanInspect") || !managed(current())
            || !ClientTools.privateIP(client.optString("IP")))
            return;
        String mac = client.optString("Mac");
        String caption = name(client) + " · " + mac.substring(Math.max(0, mac.length() - 5));
        LinearLayout result = group(null, false);
        result.setVisibility(View.GONE);
        result.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        Button route = button(card, "Проверить маршрут", false, () -> {
            JSONObject site = current();
            result.removeAllViews();
            result.setVisibility(View.VISIBLE);
            text(result, "Проверяю IPv4-соединения…", 15, TEAL);
            call(site, "route",
                fields(
                    "Mac", mac, "ID",client.optString("ExpectedExit"), "ExpectedIP", client.optString("IP"), "Policy", client.optString("Policy")),
                reply -> {
                    if (current() != site || !result.isAttachedToWindow())
                        return;
                    result.removeAllViews();
                    JSONObject r = reply.optJSONObject("Route");
                    if (!success(reply) || r == null) {
                        text(result,
                            success(reply) ? "Нет данных. Обновите список устройств."
                                           : reply.optString("Error"),
                            15, RED);
                        return;
                    }
                    if(!r.optString("Notice").isEmpty())text(result,r.optString("Notice"),15,INK);
                    int total = r.optInt("Total"), unknown = r.optInt("Unknown");
                    text(result,
                        "Внешние IPv4-соединения · " + total + "  ·  "
                            + android.text.format.DateFormat.format("HH:mm:ss", new Date()),
                        17, INK)
                        .setAccessibilityHeading(true);
                    if (total == 0) {
                        text(result, "Откройте сайт на устройстве и повторите проверку.", 15, MUTED);
                        return;
                    }
                    JSONArray paths = array(r, "Paths"), links = array(data(), "Links");
                    for (int i = 0; i < paths.length(); i++) {
                        JSONObject p = paths.optJSONObject(i);
                        String id = p.optString("ID"), label = p.optString("Name");
                        if (label.isEmpty())
                            label = id;
                        text(result,
                            ClientTools.routeLine(label.equals(id) ? id : label + " (" + id + ")",
                                p.optInt("Count"), p.optInt("Replies")),
                            15, INK);
                        for (int j = 0; j < links.length(); j++) {
                            JSONObject t = links.optJSONObject(j);
                            if (id.equals(t.optString("ID")) && label.equals(t.optString("Name"))
                                && p.optString("Local").equals(t.optString("IP")))
                                regionButton(result, t);
                        }
                    }
                    if (unknown > 0)
                        text(result, "Выход не определён для " + unknown + " соединений.", 15, RED);
                    text(result, "Снимок NAT за один момент. IPv6 и внешний IP устройства не проверялись.",
                        14, MUTED);
                });
        });
        route.setContentDescription("Проверить маршрут · " + caption);
        card.addView(result);
    }
    void client(JSONObject v, boolean write) {
        LinearLayout entry=card();
        String mac=v.optString("Mac"),old=v.optString("Policy");
        ui.line(entry,name(v),v.optBoolean("Active")?"В сети":"Вне сети",
            v.optString("IP")+"  ·  "+mac,R.drawable.ds_clients,v.optBoolean("Active"));
        if(!v.optString("Connection").isEmpty()) text(entry,v.optString("Connection"),14,MUTED);
        JSONObject labels=data().optJSONObject("PolicyLabels");
        if(!"restoreInternet".equals(v.optString("AccessOp")))
            text(entry,"Текущая политика · "+(labels==null?old:labels.optString(old,old)),14,TEAL);
        LinearLayout c=group(null,false);
        internetControls(entry,c,v,write);
        Button deviceMenu=disclosure(entry,"Доступ, маршрут и политики",c,false);
        deviceMenu.setContentDescription("Доступ, маршрут и политики · "+name(v));
        if(write&&v.optBoolean("CanSchedule")){
            LinearLayout window=group(null,false);
            disclosure(c,"Расписание доступа · "+name(v),window,false);
            String current=v.optString("Window");
            boolean remove=!current.isEmpty();
            EditText time=remove?null:input(window,"Ежедневный доступ по часам роутера · ЧЧ:ММ-ЧЧ:ММ","08:00-21:30",11,false);
            button(window,remove?"Снять расписание · "+current:"Назначить расписание",false,()->{
                String value=remove?current:time.getText().toString();
                change(remove?"clearSchedule":"schedule",name(v)+" · "+mac+"\n"+(remove?"Снять расписание "+value+"?":"Разрешить интернет только в интервале "+value+" ежедневно по часам роутера?")+"\nСвязь может прерваться. Блокировку IPv6 нужно проверить отдельно.",fields("Mac",mac,"ExpectedIP",v.optString("IP"),"Name",value));
            });
        }
        routeCheck(c, v);
        if (!write || labels == null || v.optBoolean("Protected"))
            return;
        JSONArray list = array(data(), "Policies");
        List<String> titles = new ArrayList<>();
        int selected = -1;
        for (int i = 0; i < list.length(); i++) {
            String p = list.optString(i);
            titles.add(labels.optString(p, p));
            if (p.equals(old))
                selected = i;
        }
        // Keep the current assignment visible above the picker. An empty
        // policy cannot be selected, even if it is still assigned.
        final int offset = selected < 0 ? 1 : 0;
        if (offset > 0) {
            titles.add(0, "Выберите выход");
            selected = 0;
        }
        List<JSONObject> eligible = new ArrayList<>();
        JSONArray links = array(data(), "Links");
        if (v.optBoolean("Active"))
            for (int i = 0; i < links.length(); i++) {
                JSONObject t = links.optJSONObject(i);
                if (t.optBoolean("CanCreatePolicy") && !t.optBoolean("Protected")) {
                    eligible.add(t);
                    titles.add("Новая политика · " + t.optString("ChoiceName", name(t)));
                }
            }
        Spinner select = new Spinner(this);
        select.setId(View.generateViewId());
        text(c, "Политика для " + name(v), 14, MUTED).setLabelFor(select.getId());
        select.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, titles));
        select.setSelection(selected);
        select.setMinimumHeight(dp(54));
        select.setMinimumHeight(dp(48));
        c.addView(select, new LinearLayout.LayoutParams(-1, -2));
        button(c, "Назначить", false, () -> {
            int pos = select.getSelectedItemPosition();
            if (pos < offset || pos >= titles.size())
                return;
            if (pos - offset >= list.length()) {
                JSONObject t = eligible.get(pos - offset - list.length());
                change("assignVPN",
                    name(v) + " · " + mac + "\n" + labels.optString(old, old) + " → " + titles.get(pos)
                        + ("\nДля устройства останется только этот VPN. При его отказе интернет может "
                           + "пропасть. Туннель получит минимальный приоритет и может стать резервом общей "
                           + "сети. Проверьте, что это не узел Mesh или управляющее устройство."),
                    fields("Mac", mac, "Policy", old, "ID", t.optString("ID")));
                return;
            }
            String policy = list.optString(pos - offset);
            if (old.equals(policy))
                return;
            change("assign",
                name(v) + " · " + mac + "\n" + labels.optString(old, old) + " → " + labels.optString(policy)
                    + "\nПроверьте, что это не узел Mesh или управляющее устройство.",
                fields("Mac", mac, "Policy", policy));
        }).setContentDescription("Назначить политику · " + name(v));
    }
    void policyGroup(LinearLayout parent,JSONObject data,JSONArray clients,boolean writable) {
        TextView out=text(parent,"",14,INK);
        button(parent,"Внешний IPv4 этого телефона…",false,()->{
            if(busy)return;
            confirm("api.ipify.org увидит адрес выхода телефона. Для сверки подключитесь к Wi-Fi выбранного роутера. Продолжить?",()->{
                if(busy)return;
                out.setText("Запрашиваю адрес…");
                call(null,"externalIPv4",fields("Confirm",true),r->out.setText(r.optString(success(r)?"Message":"Error")));
            });
        });
        JSONObject labels=data.optJSONObject("PolicyLabels");
        JSONArray policies=array(data,"Policies");
        if(!writable||labels==null||policies.length()==0)return;
        List<JSONObject> eligible=new ArrayList<>();
        for(int i=0;i<clients.length();i++){
            JSONObject row=clients.optJSONObject(i);
            if(row.optBoolean("Active")&&!row.optBoolean("Protected")&&"blockInternet".equals(row.optString("AccessOp")))eligible.add(row);
        }
        if(eligible.size()<2)return;
        LinearLayout box=group(null,false);
        disclosure(parent,"Назначить политику группе",box,false);
        List<String> options=new ArrayList<>();
        options.add("Выберите новую политику");
        for(int i=0;i<policies.length();i++)options.add(labels.optString(policies.optString(i)));
        Spinner select=new Spinner(this);
        select.setAdapter(new ArrayAdapter<String>(this,android.R.layout.simple_spinner_dropdown_item,options));
        select.setMinimumHeight(dp(48));
        select.setContentDescription("Политика для группы устройств");
        box.addView(select);
        Map<JSONObject,CheckBox> chosen=new LinkedHashMap<>();
        for(JSONObject row:eligible){
            CheckBox cb=check(box,name(row)+" · "+row.optString("Mac")+" · "+labels.optString(row.optString("Policy")),false);
            chosen.put(row,cb);cb.setEnabled(false);
        }
        select.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onNothingSelected(AdapterView<?> v){}
            public void onItemSelected(AdapterView<?> v,View item,int pos,long id){
                for(JSONObject row:eligible){
                    CheckBox cb=chosen.get(row);cb.setChecked(false);
                    cb.setEnabled(pos>0&&!policies.optString(pos-1).equals(row.optString("Policy")));
                }
            }
        });
        button(box,"Просмотреть изменения",true,()->{
            if(data()!=data||busy)return;
            String policy=policies.optString(select.getSelectedItemPosition()-1);
            JSONArray selected=new JSONArray();StringBuilder list=new StringBuilder();
            for(JSONObject row:eligible)if(chosen.get(row).isChecked()&&!policy.equals(row.optString("Policy"))){
                selected.put(row.optString("Mac"));list.append("\n").append(chosen.get(row).getText());
            }
            if(policy.isEmpty()||selected.length()<2||selected.length()>32){note("Выберите политику и от 2 до 32 устройств.");return;}
            change("assignGroup","Назначить «"+labels.optString(policy)+"»?"+list+
                "\nСвязь может прерваться. Исключите узлы Mesh и устройства управления.",fields("Policy",policy,"Selected",selected));
        });
    }
    void pick(Consumer<String> done) {
        pickNamed((data, label) -> done.accept(data));
    }
    void pickNamed(BiConsumer<String,String> done) {
        if (picker != null)
            return;
        picker = done;
        try {
            startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                                       .addCategory(Intent.CATEGORY_OPENABLE)
                                       .setType("*/*"),
                44);
        } catch (Exception e) {
            picker = null;
            note("Системный выбор файла недоступен.");
        }
    }
    @Override
    public void onActivityResult(int request, int result, Intent payload) {
        super.onActivityResult(request, result, payload);
        if(request==45){
            String archive=archiveToSave;archiveToSave=null;
            if(archive==null||sites==null||result!=RESULT_OK||payload==null)return;
            if(SystemClock.elapsedRealtime()>=deadline){lock(false);return;}
            Transfer.write(this,payload.getData(),archive);
            return;
        }
        BiConsumer<String,String> done = picker;
        picker = null;
        if (request != 44 || done == null || result != RESULT_OK || sites == null || payload == null)
            return;
        if (SystemClock.elapsedRealtime() >= deadline) {
            lock(false);
            return;
        }
        Uri uri = payload.getData();
        int n = epoch;
        busy = true;
        root.setEnabled(false);
        worker.execute(() -> {
            try {
                String data = Engine.file(this, uri);
                String label = Engine.fileLabel(this, uri);
                runOnUiThread(() -> {
                    if (n == epoch) {
                        busy = false;
                        root.setEnabled(true);
                        done.accept(data, label);
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (n == epoch) {
                        busy = false;
                        root.setEnabled(true);
                        note("Нужен файл до 512 КБ.");
                    }
                });
            }
        });
    }
    void preview(String file) {
        call(null, "preview", fields("File", file), r -> {
            if (!success(r)) {
                render();
                note(r.optString("Error"));
                return;
            }
            editor = true;
            reset();
            LinearLayout c = card();
            if (index < 0) {
                text(c, "Локальная проверка файла", 21, INK);
                text(c, r.optString("Message"), 15, MUTED);
                text(c, "Настройки не отправлялись на роутер.", 14, TEAL);
                button(c, "Готово", true, this::render);
                return;
            }
            text(c, "Новый туннель", 21, INK);
            text(c, r.optString("Message"), 15, MUTED);
            EditText title = input(c, "Имя без пробелов, до 31 знака", "", 31, false);
            LinearLayout direct = group(null,false);
            String from = r.optString("CascadeFrom");
            if (!from.isEmpty()) {
                cascadeOption(c,direct,from,(raw,route) -> change("create",
                    "Создать выключенным · "+title.getText()+"?\n"+r.optString("Message")+"\n"+route,
                    fields("File",file,"Name",title.getText().toString(),"Endpoint",from,"Cascade",raw)));
            } else c.addView(direct,new LinearLayout.LayoutParams(-1,-2));
            button(direct, "Создать выключенным", true,
                ()
                    -> change("create", "Создать " + title.getText() + "?\n" + r.optString("Message"),
                        fields("File", file, "Name", title.getText().toString())));
            button(c, "Отмена", false, this::render);
        });
        render();
    }
    Button disclosure(LinearLayout panel, String label, LinearLayout content, boolean expanded) {
        Button toggle = button(panel, label, false, () -> {});
        panel.addView(content,new LinearLayout.LayoutParams(-1,-2));
        ui.fold(toggle,expanded);
        content.setVisibility(expanded ? View.VISIBLE : View.GONE);
        toggle.setStateDescription(expanded ? "Развёрнуто" : "Свёрнуто");
        toggle.setOnClickListener(v -> {
            if (busy)
                return;
            boolean open = content.getVisibility() == View.GONE;
            content.setVisibility(open ? View.VISIBLE : View.GONE);
            ui.fold(toggle,open);
            toggle.setStateDescription(open ? "Развёрнуто" : "Свёрнуто");
        });
        return toggle;
    }
    CheckBox check(LinearLayout panel, String label, boolean on) {
        CheckBox b = new CheckBox(this);
        b.setText(label);
        b.setTextColor(INK);
        b.setMinHeight(dp(48));
        b.setSaveEnabled(false);
        b.setButtonTintList(android.content.res.ColorStateList.valueOf(TEAL));
        b.setChecked(on);
        panel.addView(b);
        return b;
    }
    Spinner planChoice(LinearLayout p, String label, int selected, String[] titles, String[] guides) {
        Spinner b = new Spinner(this);
        b.setId(View.generateViewId());
        text(p, label, 14, MUTED).setLabelFor(b.getId());
        b.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, titles));
        b.setMinimumHeight(dp(48));
        b.setSelection(selected);
        p.addView(b, new LinearLayout.LayoutParams(-1, -2));
        TextView hint = text(p, guides[selected], 14, MUTED);
        hint.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        b.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            public void onItemSelected(AdapterView<?> v, View child, int i, long row) {
                hint.setText(guides[i]);
            }
            public void onNothingSelected(AdapterView<?> v) {
            }
        });
        return b;
    }
    void edit(JSONObject prev) { edit(prev,-1,new JSONObject()); }
    void edit(JSONObject prev,int choice,JSONObject spec) {
        reset();
        editor = true;
        boolean add = prev == null;
        LinearLayout c = card();
        boolean planned=add && choice>=3;
        String network=planned?"10.176."+spec.optString("Segment")+".":"";
        if(choice>=0)text(c,"3 из 3  ·  "+SetupWizard.TITLES[choice],15,TEAL);
        text(c, add ? "Новый объект" : "Профиль роутера", 22, INK);
        EditText title = input(c, "Название", add ? "" : name(prev), 70, false);
        EditText host = input(c, "Имя HTTPS-сертификата без https://", add ? "" : host(prev), 253, false);
        LinearLayout vpnAddress=group(c,false);
        EditText ip = input(vpnAddress, "IPv4 панели в VPN", planned?network+"2":add ? "" : prev.optString("Router"), 15, false);
        boolean pending = add || prev.optBoolean("Draft");
        host.setEnabled(pending);
        CheckBox behind = check(c, "За роутером провайдера", !add && prev.optBoolean("Upstream"));
        if (pending) {
            LinearLayout plan = group(null, false);
            disclosure(c, "Мастер подключения · план без входа", plan, planned || !add);
            JSONObject initial = planned ? fields("Hub",choice-3,"HubHost",spec.optString("Server"),
                "HubPort",spec.optString("Port"),"ClientIP",network+"3"):add ? new JSONObject() : prev;
            Spinner first = planChoice(plan, "Первый доступ", initial.optInt("First"),
                new String[] {"Я на объекте", "Помощник на месте", "Удалённый доступ"},
                new String[] {"В сети роутера проверьте его модель, имя HTTPS и локальный адрес.",
                    "Попросите помощника проверить компоненты в локальной панели. Не пересылайте секреты.",
                    "Используйте доверенный компьютер объекта или действующий VPN. Публичный вход не "
                    + "нужен."});
            Spinner hub = planChoice(plan, "Постоянный канал", initial.optInt("Hub"),
                new String[] {"Свой VPS", "Keenetic с публичным IP", "ZeroTier", "Уже есть VPN"},
                new String[] {"Добавьте роутер и телефон как отдельных клиентов. Разрешите телефону только "
                              + "HTTPS к панели.",
                    "Подготовьте центральный сервер WireGuard и отдельный профиль телефона.",
                    "Настройте ZeroTier отдельно. Доступ через частную сеть даёт только просмотр.",
                    "Укажите частный адрес роутера. Для записи выберите отдельный профиль управления."});
            EditText client = input(plan, "Адрес телефона в VPN", initial.optString("ClientIP"), 15, false);
            EditText endpoint = input(plan, "Адрес сервера VPN", initial.optString("HubHost"), 253, false);
            EditText port = input(plan, "Порт UDP", initial.optString("HubPort", "51820"), 5, false);
            text(plan,
                "Достаточно названия. План сохраняет адреса и выбранный способ связи без паролей, ключей и "
                + "сетевых запросов.",
                14, MUTED);
            button(plan, "Сохранить план", false, () -> {
                String n = title.getText().toString().trim(),
                       h = host.getText().toString().trim().toLowerCase(Locale.ROOT);
                String r = ip.getText().toString().trim(), ci = client.getText().toString().trim(),
                       server = endpoint.getText().toString().trim().toLowerCase(Locale.ROOT),
                       udp = port.getText().toString().trim();
                if (n.isEmpty() || !ClientTools.planValid(h, r, ci, server, udp)) {
                    note("Проверьте название, адреса и порт плана.");
                    return;
                }
                try {
                    JSONArray next = new JSONArray(sites.toString());
                    next.put(add ? next.length() : index,
                        fields("Name", n, "Host", h, "Router", r, "Upstream", behind.isChecked(), "Draft",
                            true, "First", first.getSelectedItemPosition(), "Hub",
                            hub.getSelectedItemPosition(), "ClientIP", ci, "HubHost", server, "HubPort",
                            udp,"Inventory",initial.optJSONObject("Inventory"),"Place",initial.optJSONObject("Place")));
                    saveSites(next);
                    sites = next;
                    index = -1;
                    render();
                } catch (Exception e) {
                    note("Сохранить план не удалось.");
                }
            });
        }
        JSONObject old=add ? new JSONObject() : prev;
        boolean oldLan=!pending && !old.optBoolean("UseAmnezia") && old.optString("Management").isEmpty();
        ProfileDraft draft=new ProfileDraft(old.optBoolean("LocalMode")||oldLan,old.optBoolean("UseAmnezia"),
            old.optString("LocalIP"),old.optString("Management"),old.optString("Router"),
            old.optString("Amnezia"),old.optString("AmneziaRouter"),old.optString("Pin"));
        if(oldLan && draft.address[0].isEmpty())draft.address[0]=old.optString("Router");
        draft.preferManagementIfMissing(enrolled(old));
        if(add && choice>=0)draft.select(planned?ClientTools.VPN:choice);
        if(planned)draft.address[ClientTools.VPN]=network+"2";
        boolean stored=enrolled(old) && !draft.savedPin.isEmpty() && !old.optString("Model").isEmpty();
        if(Engine.hub(old))text(c,"Сейчас используется DomSet Hub. Если сохранить форму, основным станет выбранный ниже способ. Профиль Hub останется на устройстве.",14,MUTED);
        text(c,"Способ подключения",16,INK);
        RadioGroup routes=new RadioGroup(this);
        routes.setOrientation(RadioGroup.VERTICAL);
        for(int i=0;i<ClientTools.ROUTES.length;i++) {
            RadioButton radio=new RadioButton(this);
            radio.setId(View.generateViewId());
            radio.setText(ClientTools.ROUTES[i]);radio.setTextColor(INK);
            radio.setMinHeight(dp(48));radio.setTextSize(16);
            routes.addView(radio,new RadioGroup.LayoutParams(-1,-2));
            if(draft.route==i) routes.check(radio.getId());
        }
        c.addView(routes,new LinearLayout.LayoutParams(-1,-2));
        LinearLayout localFields=group(c,false);
        EditText localIP=input(localFields,"Локальный IPv4 панели",draft.address[0],15,false);
        TextView selected=text(c,"",15,TEAL);
        selected.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        LinearLayout files=group(c,false);
        text(files,"Используйте профиль этого телефона. В AllowedIPs нужен только адрес панели /32.",14,MUTED);
        CheckBox auto=check(c,"Сохранить данные для автовхода",add || !old.optBoolean("Manual"));
        text(c,"Без автовхода данные входа доступны до блокировки. Профили VPN сохраняются.",14,MUTED);
        LinearLayout probeBox=group(c,false);
        TextView info=text(c,"",15,INK);
        info.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        LinearLayout auth=group(c,false);
        boolean savedLogin=!old.optString("User").isEmpty();
        CheckBox account=check(auth,"Войти по логину и паролю роутера",pending || savedLogin);
        LinearLayout byToken=group(auth,false),byLogin=group(auth,false);
        EditText token=input(byToken,old.optString("Token").isEmpty()?"Токен доступа":
            "Новый токен · пустое поле сохраняет прежний","",4096,true);
        CheckBox legacy=check(byLogin,"Использовать NDW2 для этого роутера",old.optBoolean("ExplicitNDW2"));
        text(byLogin,"Без галочки протокол выбирается автоматически. NDW2 доступен, только если его предлагает роутер.",14,MUTED);
        EditText user=input(byLogin,"Логин",old.optString("User"),128,false);
        EditText password=input(byLogin,stored && savedLogin ? "Пароль · оставьте пустым для прежнего входа":"Пароль","",512,true);
        Runnable mode=()->{
            byLogin.setVisibility(account.isChecked()?View.VISIBLE:View.GONE);
            byToken.setVisibility(account.isChecked()?View.GONE:View.VISIBLE);
            token.setText("");password.setText("");
        };
        mode.run();
        account.setOnCheckedChangeListener((box,on)->mode.run());
        legacy.setOnCheckedChangeListener((box,on)->password.setText(""));
        Button[] save=new Button[1];
        Runnable resetProof=()->{
            draft.invalidate();
            token.setText("");password.setText("");
            auth.setVisibility(View.GONE);
            info.setText("");
            if(save[0]!=null) {
                save[0].setVisibility(stored?View.VISIBLE:View.GONE);
                save[0].setText(stored?"Проверить и использовать сохранённый вход":"Проверить и сохранить");
            }
        };
        TextWatcher changed=new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){}
            public void afterTextChanged(Editable s){resetProof.run();}
        };
        host.addTextChangedListener(changed);
        localIP.addTextChangedListener(changed);
        ip.addTextChangedListener(changed);
        String[] profileClient={"","",""};
        Button picker=button(files,"Выбрать служебный .conf",false,()->{
            int slot=draft.route;
            if(slot==ClientTools.LAN)return;
            pickNamed((data,label)->{
                if(slot!=draft.route || busy)return;
                resetProof.run();
                int gen=draft.generation;
                info.setText("Проверяю файл на телефоне…");
                call(null,"inspectManagement",fields("File",data),r->{
                    if(gen!=draft.generation)return;
                    JSONObject setup=r.optJSONObject("Setup");
                    if(!success(r)||setup==null){info.setText(r.optString("Error","Не удалось прочитать профиль."));return;}
                    String router=setup.optString("Router");
                    if(planned && (!router.equals(network+"2")||!spec.optString("Server").equals(setup.optString("Server"))
                       ||!spec.optString("Port").equals(setup.optString("Port")))){
                        info.setText("Узел или адрес панели отличается от проверенного плана.");return;
                    }
                    profileClient[slot]=setup.optString("Client");
                    String prior=old.optString(ClientTools.addressKey(slot));
                    if((!old.optString(ClientTools.configKey(slot)).isEmpty() || (old.optBoolean("Draft")&&slot==ClientTools.VPN))
                       && !prior.isEmpty() && !prior.equals(router)){
                        info.setText("Адрес панели отличается от указанного в объекте. Прежний профиль сохранён.");return;
                    }
                    if(!draft.stage(slot,data,label,router,setup.optBoolean("Amnezia"))){
                        info.setText("Для этого способа нужен корректный профиль AmneziaWG.");return;
                    }
                    ip.setText(router);ip.setEnabled(false);
                    selected.setText("Выбран файл · "+label);
                    info.setText("Файл проверен. Проверьте HTTPS для выбранного подключения.");
                });
            });
        });
        Runnable updateRoute=()->{
            resetProof.run();
            int slot=draft.route;
            boolean local=slot==ClientTools.LAN;
            localFields.setVisibility(local?View.VISIBLE:View.GONE);
            files.setVisibility(local?View.GONE:View.VISIBLE);
            vpnAddress.setVisibility(local?View.GONE:View.VISIBLE);
            ip.setEnabled(!local && draft.config[slot].isEmpty());
            ip.setText(local ? draft.address[ClientTools.VPN] : draft.address[slot]);
            picker.setText(slot==ClientTools.AWG?"Выбрать .conf AmneziaWG":"Выбрать служебный .conf");
            selected.setText(local ? "Локально · только просмотр" : draft.config[slot].isEmpty() ? "Профиль не выбран" :
                draft.labels[slot].isEmpty()?"Сохранённый профиль · "+ClientTools.ROUTES[slot]:"Выбран файл · "+draft.labels[slot]);
        };
        routes.setOnCheckedChangeListener((g,id)->{
            int next=g.indexOfChild(g.findViewById(id));
            if(next<0||next==draft.route)return;
            draft.select(next);
            updateRoute.run();
        });
        button(probeBox,"Проверить HTTPS",false,()->{
            resetProof.run();
            draft.address[0]=localIP.getText().toString().trim();
            String issue=draft.issue();
            if(!issue.isEmpty()){info.setText(issue);return;}
            String h=host.getText().toString().trim().toLowerCase(Locale.ROOT);
            if(h.isEmpty()){info.setText("Введите имя HTTPS-сертификата.");host.requestFocus();return;}
            int generation=draft.generation;
            JSONObject trial=fields("Host",h,"Pin",draft.savedPin,"Router",draft.address[draft.route],
                "LocalIP",draft.address[0],"LocalMode",draft.route==ClientTools.LAN,"Management",draft.config[draft.route]);
            info.setText("Проверяю сертификат панели без данных входа…");
            call(trial,"probePanel",new JSONObject(),reply->{
                if(generation!=draft.generation)return;
                if(!success(reply)){info.setText(reply.optString("Error"));return;}
                if(!draft.confirm(generation,reply.optString("Pin"),SystemClock.elapsedRealtime())){
                    info.setText("Сертификат не подтверждён.");return;
                }
                info.setText("Сертификат HTTPS проверен. Введите данные в течение пяти минут.");
                auth.setVisibility(View.VISIBLE);
                save[0].setVisibility(View.VISIBLE);save[0].setText("Проверить и сохранить");
                info.post(()->info.requestRectangleOnScreen(new Rect(0,0,info.getWidth(),info.getHeight()+dp(180))));
            });
        });
        // Preserve read-only fields and freeze the editor during the actual login.
        Consumer<Boolean> editing=enabled->{
            for(View v:new View[]{title,behind,auto,account,legacy,user,token,password,localIP})v.setEnabled(enabled);
            for(int i=0;i<routes.getChildCount();i++)routes.getChildAt(i).setEnabled(enabled);
            host.setEnabled(enabled && pending);
            ip.setEnabled(enabled && draft.route!=ClientTools.LAN && draft.config[draft.route].isEmpty());
        };
        save[0]=button(c, "Проверить и сохранить", true, () -> {
            boolean useSaved=stored && draft.verifiedPin.isEmpty();
            if(!useSaved && !draft.valid(SystemClock.elapsedRealtime())) {
                resetProof.run();info.setText("Повторите проверку HTTPS.");return;
            }
            draft.address[0]=localIP.getText().toString().trim();
            String issue=draft.issue();
            if(!issue.isEmpty()){info.setText(issue);return;}
            int slot=draft.route, generation=draft.generation;
            String h=host.getText().toString().trim().toLowerCase(Locale.ROOT), name=title.getText().toString().trim();
            boolean login=useSaved?savedLogin:account.isChecked();
            boolean ndw2=login && (useSaved?old.optBoolean("ExplicitNDW2"):legacy.isChecked());
            String username=!login?"":useSaved?old.optString("User"):user.getText().toString().trim();
            String secret=login && !useSaved?password.getText().toString():"";
            String key=token.getText().toString().trim();
            if(key.isEmpty() || useSaved)key=old.optString("Token");
            boolean reuse=login && secret.isEmpty() && ClientTools.canReuse(username,old.optString("User"),
                ndw2,old.optBoolean("ExplicitNDW2"),old.optString("V4Key"),old.optString("Digest"),old.optString("Realm"));
            if(name.isEmpty()||h.isEmpty()||(login ? username.isEmpty()||username.contains(":")||(!reuse&&secret.isEmpty()) : key.isEmpty())) {
                info.setText(login && !reuse && secret.isEmpty() ? "Для нового входа или смены протокола введите пароль роутера.":
                    "Укажите название, имя HTTPS и данные для входа.");return;
            }
            for(int i=0;i<sites.length();i++){
                JSONObject x=sites.optJSONObject(i);
                if(x!=prev && !x.optBoolean("Draft") && host(x).equalsIgnoreCase(h)){
                    info.setText("Объект уже добавлен.");return;
                }
            }
            String pin=useSaved?draft.savedPin:draft.verifiedPin;
            if(!old.optString("HubClient").isEmpty()&&(!old.optString("Host").equals(h)||!old.optString("Pin").equals(pin))){
                info.setText("Сначала отключите и удалите локальный профиль Hub, чтобы изменить привязку панели.");return;
            }
            JSONObject site;
            try {
                site=new JSONObject(old.toString()).put("PreferHub",false);
                site.put("Name",name).put("Host",h).put("Draft",false).put("Manual",!auto.isChecked())
                    .put("LocalMode",slot==ClientTools.LAN).put("UseAmnezia",slot==ClientTools.AWG)
                    .put("Upstream",behind.isChecked()).put("ExplicitNDW2",ndw2).put("Pin",pin)
                    .put("Token",login?"":key).put("User",username).put("Realm",reuse?old.optString("Realm"):"")
                    .put("V4Key",reuse?old.optString("V4Key"):"").put("Digest",reuse?old.optString("Digest"):"")
                    .put(ClientTools.addressKey(slot),draft.address[slot]);
                if(planned && slot==ClientTools.VPN)site.put("Hub",choice-3).put("ClientIP",profileClient[slot])
                    .put("HubHost",spec.optString("Server")).put("HubPort",spec.optString("Port"));
                if(slot!=ClientTools.LAN)site.put(ClientTools.configKey(slot),draft.config[slot]);
                else if(site.optString("Router").isEmpty())site.put("Router",draft.address[0]);
            } catch(JSONException e){note("Не удалось подготовить копию профиля.");return;}
            token.setText("");
            password.setText("");
            info.setText("Проверка…");
            editing.accept(false);
            JSONObject enrollment = fields("FirstLogin",true);
            Runnable verify = () -> call(site, "read", enrollment, r -> {
                editing.accept(true);
                boolean ndw4 = enrollment.remove("NewPassword") != null;
                if(generation!=draft.generation)return;
                if(!success(r)){
                    String hint=login && !ndw2 && "ndw4-no-challenge".equals(r.optString("AuthIssue"))
                        ? " Если панель поддерживает NDW2, отметьте «Использовать NDW2 для этого роутера» и введите пароль заново." : "";
                    info.setText(r.optString("Error")+hint);
                    return;
                }
                if (!ClientTools.accepts(pin,old.optString("Model"),r.optString("Pin"),r.optString("Model"))) {
                    resetProof.run();info.setText("Панель или модель не совпала. Прежний вход сохранён.");return;
                }
                try {
                    if (ndw4) {
                        if (r.optString("Enrollment").isEmpty() || !"NDW4".equals(r.optString("Scheme"))) {
                            info.setText("Не удалось подтвердить NDW4. Прежний вход сохранён.");
                            return;
                        }
                        site.put("V4Key", r.remove("Enrollment"));
                    }
                    site.put("Pin", r.getString("Pin")).put("Model", r.getString("Model"));
                    JSONArray next = new JSONArray(sites.toString());
                    int dest = add ? sites.length() : index;
                    next.put(dest, site);
                    saveSites(next);
                    sites = next;
                    remember(site, r);
                    index = -1;
                    render();
                } catch (Exception e) {
                    note("Ошибка сохранения профиля.");
                }
            });
            if (!login || reuse) {
                verify.run();
                return;
            }
            call(site, "probeAccount", new JSONObject(), challenge -> {
                editing.accept(true);
                if(generation!=draft.generation)return;
                if (!success(challenge)) {
                    info.setText(challenge.optString("Error"));
                    return;
                }
                if(!draft.valid(SystemClock.elapsedRealtime())){
                    resetProof.run();info.setText("Повторите проверку HTTPS.");return;
                }
                if(!pin.equals(challenge.optString("Pin")) ||
                    ndw2 && !"NDW2".equals(challenge.optString("Scheme")) ||
                    !"NDW4".equals(challenge.optString("Scheme")) && challenge.optString("Realm").isEmpty()){
                    resetProof.run();info.setText("Параметры входа не подтверждены. Прежний профиль сохранён.");return;
                }
                try {
                    site.put("Pin", challenge.getString("Pin"));
                    if ("NDW4".equals(challenge.optString("Scheme"))) {
                        info.setText("Защищённый вход · NDW4");
                        byte[] raw = secret.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                        try {
                            enrollment.put("NewPassword", android.util.Base64.encodeToString(raw, android.util.Base64.NO_WRAP));
                        } finally { java.util.Arrays.fill(raw, (byte)0); }
                    } else {
                        info.setText("Защищённый вход · NDW2");
                        String realm = challenge.getString("Realm");
                        site.put("Realm", realm).put("Digest", ClientTools.accountDigest(username, realm, secret));
                    }
                    editing.accept(false);
                    verify.run();
                } catch (Exception e) {
                    editing.accept(true);
                    info.setText("Не удалось подготовить вход. Профиль не изменён.");
                }
            });
        });
        updateRoute.run();
        button(c, "Отмена", false, () -> {
            if (!busy)
                render();
        });
        if (!add)
            button(c, "Удалить с телефона", false,
                ()
                    -> confirm("Удалить локальный профиль и записи восстановления политик? Запреты и токен останутся на роутере.",
                        () -> {
                            try {
                                JSONArray next = new JSONArray(sites.toString());
                                next.remove(index);
                                saveSites(next);
                                sites = next;
                                if (!prev.optBoolean("Draft"))
                                    responses.remove(host(prev));
                                index = -1;
                                render();
                            } catch (Exception e) {
                                note("Ошибка удаления профиля.");
                            }
                        }))
                .setTextColor(RED);
    }
}
