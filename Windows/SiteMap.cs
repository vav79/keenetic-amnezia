using System;
using System.Collections.Generic;

namespace DomSet
{
// UI-thread queue. A reused VPN profile or local destination gets one reader at a time.
internal sealed class ReadQueue<T> where T : class
{
    internal const int Limit = 3;
    readonly List<T> waiting;
    readonly Dictionary<T, string> running = new Dictionary<T, string>();
    readonly Func<T, string> path;
    public readonly int Total;
    public int Completed { get; private set; }

    public ReadQueue(IEnumerable<T> targets, Func<T, string> path)
    {
        this.path = path;
        waiting = new List<T>(targets);
        Total = waiting.Count;
    }
    public T Take()
    {
        if (running.Count >= Limit)
            return null;
        for (int i = 0; i < waiting.Count; i++)
        {
            var item = waiting[i];
            var key = path(item);
            if (running.ContainsValue(key))
                continue;
            waiting.RemoveAt(i);
            running.Add(item, key);
            return item;
        }
        return null;
    }
    public bool Pending(T item) => running.ContainsKey(item) || waiting.Contains(item);
    public bool Finish(T item)
    {
        if (!running.Remove(item))
            return false;
        Completed++;
        return true;
    }
    public void Stop()
    {
        waiting.Clear();
        running.Clear();
    }
}

internal sealed class SiteMap
{
    public int Total, Online, Attention, Drafts, Logins, Checked, VPNUp, VPNTotal, DevicesUp, DevicesTotal;
    public enum State { Plan, Login, Unchecked, Error, Online, Warning }
    public static State Classify(Site site, bool pending)
    {
        if (site.Draft)
            return State.Plan;
        if (!site.Enrolled)
            return State.Login;
        if (pending || site.CheckedAt == null)
            return State.Unchecked;
        if (site.Reading?.Overview == null)
            return State.Error;
        return site.Reading.Overview.Attention ? State.Warning : State.Online;
    }
    public bool Add(Site site, bool pending)
    {
        var state = Classify(site, pending);
        Total++;
        if (state == State.Plan)
            Drafts++;
        if (state == State.Login)
            Logins++;
        if (state == State.Online || state == State.Warning)
        {
            var info = site.Reading.Overview;
            Online++;
            Checked++;
            VPNUp += info.VPNUp;
            VPNTotal += info.VPNTotal;
            DevicesUp += info.ClientsUp;
            DevicesTotal += info.ClientsTotal;
        }
        if (state == State.Error)
            Checked++;
        bool alert = state == State.Login || state == State.Error || state == State.Warning;
        if (alert)
            Attention++;
        return alert;
    }
    public string Summary()
    {
        int eligible = Total - Drafts - Logins;
        string result = eligible == 0 ? "Нет объектов для опроса" : "На связи " + Online + " из " + eligible;
        result += "  ·  Требуют внимания " + Attention;
        if (Drafts > 0)
            result += "  ·  Планы " + Drafts;
        if (Online > 0)
            result += "\nVPN на связи " + VPNUp + " из " + VPNTotal + "  ·  Устройства в сети " + DevicesUp +
                      " из " + DevicesTotal;
        return result;
    }
    public static int MetricColumns(double width) => width >= 660 ? 4 : width >= 345 ? 2 : 1;
    public static int CardColumns(double width) => Math.Max(1, (int)Math.Floor(width / 324));
    public static string Ratio(int count, int all) => count + " из " + all;
    public static string Internet(string value)
    {
        const string prefix = "Интернет · ";
        if (value != null && value.StartsWith(prefix,StringComparison.Ordinal)) value = value.Substring(prefix.Length);
        return String.IsNullOrWhiteSpace(value) ? "Нет данных" : Char.ToUpperInvariant(value[0]) + value.Substring(1);
    }
    public static bool Matches(Site site, bool alert, bool only, string query)
    {
        string keys = site.Name+" "+site.Model+" "+site.Place?.Label;
        return (!only || alert) && keys.IndexOf((query??"").Trim(),StringComparison.OrdinalIgnoreCase)>=0;
    }
    public static string UptimeText(int seconds)
    {
        if (seconds <= 0) return "—";
        if (seconds >= 86400) return seconds/86400+" д "+seconds/3600%24+" ч";
        if (seconds >= 3600) return seconds/3600+" ч "+seconds/60%60+" мин";
        return seconds < 60 ? seconds+" с" : seconds/60+" мин";
    }
    public static string Progress(int done, int count) => "Проверено " + done + " из " + count;
}
}
