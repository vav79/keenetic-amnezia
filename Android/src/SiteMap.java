package local.domset.monitor;

import java.util.*;
import java.util.function.Function;

// Owned by the UI thread. Only individual read jobs leave the queue.
final class ReadQueue<T> {
    static final int LIMIT = 3;
    private final List<T> waiting;
    private final Map<T, String> running = new HashMap<>();
    private final Function<T, String> path;
    final int total;
    int completed;

    ReadQueue(List<T> targets, Function<T, String> path) {
        this.path = path;
        waiting = new ArrayList<>(targets);
        total = targets.size();
    }
    T take() {
        if (running.size() >= LIMIT)
            return null;
        for (Iterator<T> it = waiting.iterator(); it.hasNext();) {
            T item = it.next();
            String key = path.apply(item);
            if (running.containsValue(key))
                continue;
            it.remove();
            running.put(item, key);
            return item;
        }
        return null;
    }
    boolean pending(T item) {
        return running.containsKey(item) || waiting.contains(item);
    }
    boolean finish(T item) {
        if (!running.containsKey(item))
            return false;
        running.remove(item);
        completed++;
        return true;
    }
    void stop() {
        waiting.clear();
        running.clear();
    }
}

final class SiteMap {
    static final int HISTORY_LIMIT = 50;
    static String outcome(boolean ok, int attempts, boolean restored) {
        if (!ok) return "Ошибка проверки";
        if (attempts > 1) return "На связи после повтора";
        return restored ? "Связь восстановлена" : "На связи";
    }
    static boolean recovered(boolean ok, boolean vpn, boolean previousOk, boolean previousVPN) {
        return ok && !previousOk && vpn == previousVPN;
    }
    int total, online, attention, drafts, logins, checked, vpnUp, vpnTotal, devicesUp, devicesTotal;
    enum State { PLAN, LOGIN, UNCHECKED, ERROR, ONLINE, WARNING }
    static State state(boolean draft, boolean enrolled, boolean checked, boolean ok, boolean warning) {
        if (draft)
            return State.PLAN;
        if (!enrolled)
            return State.LOGIN;
        if (!checked)
            return State.UNCHECKED;
        if (!ok)
            return State.ERROR;
        return warning ? State.WARNING : State.ONLINE;
    }
    boolean add(State state, int vpn, int tunnels, int devices, int clients) {
        total++;
        if (state == State.PLAN)
            drafts++;
        if (state == State.LOGIN)
            logins++;
        if (state == State.ONLINE || state == State.WARNING) {
            online++;
            checked++;
            vpnUp += vpn;
            vpnTotal += tunnels;
            devicesUp += devices;
            devicesTotal += clients;
        }
        if (state == State.ERROR)
            checked++;
        boolean alert = state == State.LOGIN || state == State.ERROR || state == State.WARNING;
        if (alert)
            attention++;
        return alert;
    }
    String summary() {
        int eligible = total - drafts - logins;
        String result = eligible == 0 ? "Нет объектов для опроса" : "На связи " + online + " из " + eligible;
        result += "  ·  Требуют внимания " + attention;
        if (drafts > 0)
            result += "  ·  Планы " + drafts;
        if (online > 0)
            result += "\nVPN на связи " + vpnUp + " из " + vpnTotal + "  ·  Устройства в сети " + devicesUp
                + " из " + devicesTotal;
        return result;
    }
    static int columns(int width,float scale) {
        float usable=(width-32)/Math.max(1f,scale);
        return usable>=650?4:usable>=280?2:1;
    }
    static String ratio(int up,int total) { return up+" из "+total; }
    static String internet(String text) {
        String prefix="Интернет · ";
        if(text==null) return "Нет данных";
        if(text.startsWith(prefix)) text=text.substring(prefix.length());
        return text.isEmpty()?"Нет данных":Character.toUpperCase(text.charAt(0))+text.substring(1);
    }
    static String uptime(long seconds) {
        if(seconds<=0) return "—";
        if(seconds>=86400) return seconds/86400+" д "+seconds/3600%24+" ч";
        if(seconds>=3600) return seconds/3600+" ч "+seconds/60%60+" мин";
        return seconds<60?seconds+" с":seconds/60+" мин";
    }
    static String progress(int done, int count) {
        return "Проверено " + done + " из " + count;
    }
}
