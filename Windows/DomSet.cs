using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Media;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics;
using Microsoft.Win32;
using System.Windows.Automation;
using System.Windows.Automation.Peers;

[assembly:System.Reflection.AssemblyTitle("ДомСеть — управление домашними сетями")]
[assembly:System.Reflection.AssemblyProduct("ДомСеть")]
[assembly:System.Reflection.AssemblyDescription("Мониторинг роутеров и устройств домашней сети")]
[assembly:System.Reflection.AssemblyVersion("1.0.0.52")]
[assembly:System.Reflection.AssemblyFileVersion("1.0.0.52")]

namespace DomSet
{
public class NetworkPulse {public long At;public string Usage,Memory,Latest; public string[] Events;}
public class Portable {
    public string Name, Host, Router, HubHost, HubPort;
    public int First, Hub, Match;
    public bool Upstream;
    public Place Place;
    public Dictionary<string,Equipment> Inventory;
}
public class Equipment {
    public string Alias="",Room="",Kind="",Vendor="";
}
public partial class Place { public string Label="",Lat="",Lon=""; }
public class Site
{
    public string Name, Host, Router, Token, Management, Pin, Model, User, Realm, Digest, V4Key;
    public Dictionary<string, string> Cascades = new Dictionary<string, string>();
    public Dictionary<string, string> AccessRecords = new Dictionary<string, string>();
    public List<Availability> Checks = new List<Availability>();
    public Place Place=new Place();
    public Dictionary<string,Equipment> Inventory=new Dictionary<string,Equipment>();
    public List<string> VPNJournal=new List<string>();
    public List<AuditEntry> Audits=new List<AuditEntry>();
    public long PortReadAt;
    public PortEvent[] PortEvents = new PortEvent[0];
    public NetworkPulse Pulse;
    public string CounterState;
    [ScriptIgnore]
    public Availability Latest;
    public string Last, LocalIP, ClientIP, HubHost, HubPort;
    public bool Manual, Draft, Upstream, LocalMode, ExplicitNDW2;
    public int First, Hub;
    // Build 42 has only Management/Router and LocalMode. Absence of the
    // extra fields retains that exact route, without a migration write.
    public string Amnezia, AmneziaRouter;
    public bool UseAmnezia;
    // The existing route and credentials are left intact. DPAPI protects
    // this extra client in the same store as Management and Amnezia.
    public string HubClient, HubAddress;
    public bool PreferHub;
    [ScriptIgnore] public bool HubActive => PreferHub && !LocalMode;
    [ScriptIgnore] public string BaseConfig => LocalMode ? "" : (UseAmnezia ? Amnezia : Management) ?? "";
    [ScriptIgnore] public string BaseAddress => LocalMode ? LocalIP : UseAmnezia ? AmneziaRouter : Router;
    [ScriptIgnore] public string BaseName => Route == 0 ? "Локально" : Route == 2 ? "AmneziaWG" : "VPN управления";
    [ScriptIgnore] public string ReadPath => Reading?.ReserveUsed==true ? "Резерв · "+(HubActive ? BaseName : (UseAmnezia ? "VPN управления" : "AmneziaWG")) : RouteName;
    public Site WithHub(string file,string router,bool use) {
        if(!Enrolled || Manual || LocalMode || String.IsNullOrEmpty(BaseConfig) || String.IsNullOrEmpty(Pin) ||
           String.IsNullOrEmpty(Model) || !ClientTools.PrivateIP(BaseAddress) ||
           (use && (String.IsNullOrEmpty(file)|| !ClientTools.PrivateIP(router))))return null;
        var copy=(Site)MemberwiseClone();
        copy.HubClient=file;copy.HubAddress=router;copy.PreferHub=use;
        copy.Checks=new List<Availability>(Checks??new List<Availability>());
        return copy;
    }
    public Dictionary<string,object> ReadOptions(bool legacyReserve) {
        if(!Managed || !Enrolled || Manual || (!HubActive && !legacyReserve)) return null;
        var alt=TryRoute(HubActive ? Route : (Route==1?2:1));
        if(alt==null || String.IsNullOrEmpty(alt.ActiveConfig))return null;
        return new Dictionary<string,object>{{"Standby",new {Router=alt.Destination,Config=alt.ActiveConfig}}};
    }
    [ScriptIgnore] public int Route => LocalMode ? 0 : UseAmnezia ? 2 : 1;
    [ScriptIgnore] public int EditorRoute => !Enrolled && !String.IsNullOrEmpty(Management) ? 1 : Route;
    [ScriptIgnore] public string RouteName => HubActive ? "DomSet Hub" : BaseName;
    [ScriptIgnore] public string ActiveConfig => HubActive ? HubClient ?? "" : BaseConfig;
    [ScriptIgnore] public string Destination => HubActive ? HubAddress : BaseAddress;
    [ScriptIgnore] public bool Managed => !String.IsNullOrEmpty(ActiveConfig);
    public bool Accepts(string pin, string model) =>
        !String.IsNullOrEmpty(Pin) && Pin == pin && !String.IsNullOrWhiteSpace(model) &&
        (String.IsNullOrEmpty(Model) || Model == model);
    [ScriptIgnore]
    public bool Enrolled => !Draft && (!String.IsNullOrEmpty(V4Key) || !String.IsNullOrEmpty(Digest) || !String.IsNullOrEmpty(Token));
    public Site TryRoute(int route) {
        if (route<0 || route>2 || !Enrolled || String.IsNullOrEmpty(Pin) || String.IsNullOrEmpty(Model)) return null;
        var copy=(Site)MemberwiseClone();
        copy.PreferHub=false;
        copy.LocalMode=route==0;
        copy.UseAmnezia=route==2;
        if(!ClientTools.PrivateIP(copy.Destination) || !copy.LocalMode && !copy.Managed) return null;
        copy.Checks=new List<Availability>(Checks??new List<Availability>());
        return copy;
    }
    public Site WithLabels(Place place, Dictionary<string,Equipment> labels) {
        var result=(Site)MemberwiseClone();result.Place=place;result.Inventory=labels;return result;
    }
    public Site Stored()
    {
        var stored = (Site)MemberwiseClone();
        if (Manual)
            stored.V4Key = stored.Token = stored.Digest = stored.Realm = null;
        return stored;
    }
    [ScriptIgnore]
    public Answer Reading;
    [ScriptIgnore]
    public string CheckedAt;
    [ScriptIgnore]
    public string State = "Нет свежих данных";
}
public class Tunnel
{
    public string ID, Name, IP, Endpoint, ServerIPv4, Detailed, Status, CascadeKey;
    public bool CanRecover;
    public string Recovery;
    public string DeleteBlock, DeleteNotice, StartBlock, ChoiceName;
    public bool Protected, Active, Enabled, CanCreatePolicy;
    public int MTU;
}
public class Client
{
    public string Name, IP, Mac, Policy, Connection, ExpectedExit, Segment, Vendor, Kind;
    public bool Mesh;
    public string Window;
    public bool CanSchedule;
    public string Internet, AccessOp, AccessReceipt, AccessPolicy;
    public bool Protected, Active, CanInspect, IPv6Global;
}
public class PathStat
{
    public string ID, Name, Local;
    public int Count, Replies;
}
public class Traffic
{
    public int Total, Unknown;
    public string Notice;
    public PathStat[] Paths;
}
public class LocationResult
{
    public string ip, city, region, country;
    public bool success;
}
public class SiteOverview
{
    public string Internet, VPN, Devices, Diagnosis;
    public int VPNUp, VPNTotal, ClientsUp, ClientsTotal;
    public bool Attention;
}
public class WANInfo
{
    public string Summary, Detail;
}
public class PortEvent
{
    public string Key, When, Device, Mapping, Proof;
    public long At;
    public bool Identified;
}
public class AuditEntry {
    public long At;
    public string Head, Body, Checks, Grade;
    public string Line() => DateTimeOffset.FromUnixTimeSeconds(At).LocalDateTime.ToString("g")+" · "+Head;
}
public class PortHistory
{
    public long ReadAt;
    public int Limit;
    public PortEvent[] Events;
    public bool Updated;
    public string Notice;
}
public class SecurityPlan
{
    public long Issued;
    public string Access, Tokens, Limit, Checks, Storage;
    public Dictionary<string,string> Labels, Effects;
    public string[] Advice, Actions;
}
public class SecurityInfo
{
    public string Summary, Detail;
    public int Findings;
    public bool Partial;
}
public class IPv6Info
{
    public string Scope, Title, Detail, Warning, MapTitle, RouteText, LANText, NAT66, VPNRisk, BlockRisk, Evidence;
    public bool PrefixesRead, Risk;
}
public class Availability
{
    public bool OK, VPN, Restored;
    public int Attempts, Millis;
    public string When, Path, First, Notice, Reason;
    [ScriptIgnore]
    public string Title => !OK ? "Ошибка проверки" : Attempts > 1 ? "На связи после повтора" :
                          Restored ? "Связь восстановлена" : "На связи";
    [ScriptIgnore]
    public string Summary => Path + "\nВесь опрос · " + Millis + " мс" +
        (Attempts > 1 || Restored ? "\n" + (OK ? Title : "Выполнены обе попытки") : "");
    [ScriptIgnore]
    public string Detail => When + "  ·  " + Title + "\n" + Path +
        (String.IsNullOrEmpty(Reason) ? "" : "\n" + Reason) +
        (String.IsNullOrEmpty(First) || First == Path ? "" : "\nПервая попытка · " + First) +
        (String.IsNullOrEmpty(Notice) ? "" : "\n" + Notice) +
        "\nПопыток · " + Attempts + "    Весь опрос · " + Millis + " мс";

    public static void Record(Site s, Answer result)
    {
        var row = result.Check;
        s.Latest = row;
        if (row == null) return;
        if (s.Checks == null) s.Checks = new List<Availability>();
        var previous = s.Checks.Count > 0 ? s.Checks[0] : null;
        row.OK = row.OK && result.Error == "";
        row.When = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
        row.Restored = row.OK && previous != null && !previous.OK && previous.VPN == row.VPN;
        if (row.OK && !String.IsNullOrEmpty(result.CounterState)) s.CounterState = result.CounterState;
        if (!String.IsNullOrEmpty(row.Notice) && row.OK && result.Overview != null)
            result.Overview.Attention = true;
        s.Checks.Insert(0,row);
        if (s.Checks.Count > 50) s.Checks.RemoveRange(50,s.Checks.Count-50);
    }
}
public class Answer
{
    public bool ReserveUsed;
    public string CascadeFrom, CascadeSavedKey;
    public string AuthIssue;
    public ManagementSetup Setup;
    public string Archive;
    public Portable[] Plans;
    public AuditEntry Review;
    public Availability Check;
    public NetworkPulse Pulse;
    public string CounterState;
    public IPv6Info IPv6;
    public WANInfo WAN;
    public SecurityInfo Security;
    public SecurityPlan Hardening;
    public PortHistory UPnP;
    public SiteOverview Overview;
    public string Error, Message, Model, OS, Pin, Revision, Health, Realm, Snapshot, Scheme, Enrollment;
    public Traffic Route;
    public int Uptime;
    public bool Writable;
    public Tunnel[] Links;
    public Client[] Clients;
    public string[] Policies;
    public Dictionary<string, string> PolicyLabels;
}
static class Storage
{
    // The portable and packaged clients use the same physical DPAPI store.
    [System.Runtime.InteropServices.DllImport("shell32.dll", ExactSpelling=true)]
    static extern int SHGetKnownFolderPath(ref Guid folder, uint flags, IntPtr token, out IntPtr value);
    static string LocalData()
    {
        Guid local = new Guid("F1B32785-6FBA-4FCF-9D55-7B8E7F157091");
        const uint noPackageRedirection = 0x10000;
        IntPtr value;
        int hr = SHGetKnownFolderPath(ref local, noPackageRedirection, IntPtr.Zero, out value);
        try {
            if (hr != 0 || value == IntPtr.Zero) throw new IOException();
            var folder = System.Runtime.InteropServices.Marshal.PtrToStringUni(value);
            if (String.IsNullOrEmpty(folder) || !Path.IsPathRooted(folder)) throw new IOException();
            return Path.Combine(folder, "DomSet");
        } finally { System.Runtime.InteropServices.Marshal.FreeCoTaskMem(value); }
    }
    public static readonly string Root = LocalData();
    static readonly byte[] purpose = Encoding.UTF8.GetBytes("DomSet-v6");
    public static JavaScriptSerializer Json()
    {
        return new JavaScriptSerializer { MaxJsonLength = 8000000 };
    }
    public static T Get<T>(string file)
        where T : class
    {
        var p = Path.Combine(Root, file);
        if (!File.Exists(p))
            return null;
        var bytes = ProtectedData.Unprotect(File.ReadAllBytes(p), purpose, DataProtectionScope.CurrentUser);
        try
        {
            return Json().Deserialize<T>(Encoding.UTF8.GetString(bytes)) ?? throw new IOException();
        }
        finally
        {
            Array.Clear(bytes, 0, bytes.Length);
        }
    }
    public static void Put(string file, object v)
    {
        if (v is List<Site> list)
            v = list.Select(s => s.Stored()).ToList();
        Directory.CreateDirectory(Root);
        var path = Path.Combine(Root, file);
        var tmp = path + "." + Guid.NewGuid().ToString("N");
        byte[] data = Encoding.UTF8.GetBytes(Json().Serialize(v));
        try
        {
            File.WriteAllBytes(tmp, ProtectedData.Protect(data, purpose, DataProtectionScope.CurrentUser));
            if (File.Exists(path))
                File.Replace(tmp, path, null);
            else
                File.Move(tmp, path);
        }
        finally
        {
            Array.Clear(data, 0, data.Length);
            if (File.Exists(tmp))
                File.Delete(tmp);
        }
    }
}
partial class MainWindow : Window
{
    Brush teal = ColorOf("#006E65"), ink = ColorOf("#202124"), gray = ColorOf("#595B63"),
                   bg = ColorOf("#F7F7F8"), warn = ColorOf("#A6352B");
    readonly DockPanel frame = new DockPanel();
    List<Site> sites;
    int epoch;
    bool busy;
    DateTime last;
    int index;
    string view = "map";
    ReadQueue<Site> poll;
    CancellationTokenSource readCancellation;
    Action updateMap;
    static Brush ColorOf(string hex)
    {
        return (Brush) new BrushConverter().ConvertFromString(hex);
    }
    static Thickness gap(double x)
    {
        return new Thickness(x);
    }
    static StackPanel Stack(bool row = false)
    {
        return new StackPanel { Orientation = row ? Orientation.Horizontal : Orientation.Vertical };
    }
    TextBlock Text(string text, int n = 14, Brush color = null, bool bold = false)
    {
        return new TextBlock { Text = text,
                               FontSize = n,
                               Foreground = color ?? ink,
                               TextWrapping = TextWrapping.Wrap,
                               FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
                               Margin = new Thickness(3, 3, 3, 6) };
    }
    Button Button(string name, Action action, bool strong = false, bool danger = false, bool stopPoll = false)
    {
        var b = new Button { Content = name, Template = roundedButton,
                             FontSize = 13, MinHeight = 32,
                             HorizontalContentAlignment = HorizontalAlignment.Center,
                             FontWeight = strong ? FontWeights.SemiBold : FontWeights.Normal,
                             Padding = new Thickness(10, 5, 10, 5), Margin = gap(1),
                             BorderThickness = gap(1), BorderBrush = contrast ? ink : Brushes.Transparent,
                             Background = strong ? strongFill : soft,
                             Foreground = danger ? warn : strong ? onStrong : ink,
                             Cursor = Cursors.Hand };
        if (name.Length > 35) b.Content = Caption(name,13,b.Foreground,strong);
        AutomationProperties.SetName(b, name);
        b.Click += (s, e) =>
        {
            if (busy && !name.StartsWith("Заблокировать") && !(stopPoll && poll != null))
                return;
            last = DateTime.UtcNow;
            action();
        };
        return b;
    }
    Border Card(UIElement child)
    {
        return new Border { Child = child, Background = paper, CornerRadius = new CornerRadius(13),
                            BorderBrush = line, BorderThickness = gap(1),
                            Padding = gap(17), Margin = new Thickness(0, 0, 0, 13) };
    }
    ScrollViewer Scroll(UIElement v)
    {
        return new ScrollViewer { Content = v, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                                  HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
    }
    TextBox Input(StackPanel panel, string title, string value = "")
    {
        var caption = Text(title, 13, gray);
        panel.Children.Add(caption);
        var t = new TextBox { Text = value, FontSize = 15, Padding = gap(9),
                              Margin = new Thickness(2, 1, 2, 12), MaxLength = 512 };
        AutomationProperties.SetLabeledBy(t, caption);
        panel.Children.Add(t);
        return t;
    }
    PasswordBox Secret(StackPanel panel, string title, int max = 5)
    {
        var caption = Text(title, 13, gray);
        panel.Children.Add(caption);
        var f = new PasswordBox { FontSize = 19, MaxLength = max, Padding = gap(9),
                                  Margin = new Thickness(2, 1, 2, 12) };
        AutomationProperties.SetLabeledBy(f, caption);
        panel.Children.Add(f);
        return f;
    }
    void Error(string s)
    {
        MessageBox.Show(this, s, "ДомСеть", MessageBoxButton.OK, MessageBoxImage.Warning);
    }
    bool Confirm(string s)
    {
        return MessageBox.Show(this, s, "Подтвердите действие", MessageBoxButton.YesNo,
                               MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;
    }
    public MainWindow()
    {
        Title = "ДомСеть 1.0.0 · сборка 52";
        Icon = ApplicationIcon();
        Closed += (s, e) => { epoch++; CancelReads(); };
        Appearance();
        Width = Math.Min(1200, SystemParameters.WorkArea.Width);
        Height = Math.Min(820, SystemParameters.WorkArea.Height);
        MinWidth = Math.Min(840, SystemParameters.WorkArea.Width);
        MinHeight = Math.Min(570, SystemParameters.WorkArea.Height);
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = bg;
        FontFamily = new FontFamily("Segoe UI");
        Content = frame;
        PreviewKeyDown += (s, e) =>
        {
            last = DateTime.UtcNow;
            if (e.Key == Key.L && Keyboard.Modifiers == ModifierKeys.Control) {
                if (sites != null) Lock();
                e.Handled = true;
            } else Shortcuts(e);
        };
        PreviewMouseDown += (s, e) => last = DateTime.UtcNow;
        SystemEvents.SessionSwitch += (s, e) =>
        {
            if (e.Reason == SessionSwitchReason.SessionLock)
                Dispatcher.BeginInvoke(new Action(() => Lock()));
        };
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        timer.Tick += (s, e) =>
        {
            if (sites != null && (DateTime.UtcNow - last).TotalMinutes >= 5)
                Lock();
        };
        timer.Start();
        Loaded += (s, e) => Lock();
    }
    void Lock(bool change = false)
    {
        launch.Clear();
        mapSearch = null;
        activePage = null;
        mapQuery = "";
        alertsOnly = false;
        epoch++;
        CancelReads();
        updateMap = null;
        review = null;
        sites = null;
        index = 0;
        busy = false;
        frame.Children.Clear();
        view = "map";
        Guard g;
        try
        {
            g = Storage.Get<Guard>("guard");
            if (g == null && File.Exists(Path.Combine(Storage.Root, "profiles")))
                throw new IOException();
        }
        catch
        {
            frame.Children.Add(Text("Не удалось открыть хранилище текущего пользователя Windows."));
            return;
        }
        bool create = g == null || change;
        var panel = Stack();
        var card = Card(panel);
        card.MaxWidth = 400;
        card.HorizontalAlignment = HorizontalAlignment.Center;
        card.MinWidth = Math.Min(360, MinWidth - 60);
        card.Margin = gap(18);
        card.VerticalAlignment = VerticalAlignment.Center;
        var brand = Brand(46);
        brand.Margin = new Thickness(0,5,0,9);
        panel.Children.Add(brand);
        var appName = Text("ДомСеть",26,ink,true);
        appName.TextAlignment = TextAlignment.Center;
        panel.Children.Add(appName);
        var prompt = Text(create ? "Задайте PIN из пяти цифр" : "Вход в приложение", 15, gray);
        prompt.TextAlignment = TextAlignment.Center;
        prompt.Margin = new Thickness(0,0,0,15);
        panel.Children.Add(prompt);
        var old = change ? Secret(panel, "Текущий PIN") : null;
        var pin = Secret(panel, create ? "Новый PIN" : "PIN");
        var repeat = create ? Secret(panel, "Повторите PIN") : null;
        var info = Text("", 13, warn);
        AutomationProperties.SetLiveSetting(info,AutomationLiveSetting.Assertive);
        panel.Children.Add(info);
        var enter = Button(create ? "Сохранить и войти" : "Войти",
                           () =>
                           {
                               try
                               {
                                   if (!Guard.Valid(pin.Password) || (change && !Guard.Valid(old.Password)) ||
                                       (create && repeat.Password != pin.Password))
                                   {
                                       Announce(info,"Введите пять цифр и проверьте повтор.");
                                       return;
                                   }
                                   if (g != null)
                                   {
                                       if (g.Until > DateTime.UtcNow.Ticks)
                                       {
                                           Announce(info,"Вход временно заблокирован. Повторите позже.");
                                           return;
                                       }
                                       bool ok = g.Verify(change ? old.Password : pin.Password);
                                       Storage.Put("guard", g);
                                       if (!ok)
                                       {
                                           Announce(info,g.Fail >= 5 ? "Слишком много попыток. Подождите."
                                                                   : "Неверный PIN");
                                           return;
                                       }
                                   }
                                   if (create)
                                       Storage.Put("guard", Guard.New(pin.Password));
                                   sites = Storage.Get<List<Site>>("profiles") ?? new List<Site>();
                                   last = DateTime.UtcNow;
                                   Render();
                                   startupPoll=true; launch.Clear(); Refresh(true); BeginSetup();
                               }
                               catch
                               {
                                   sites = null;
                                   Announce(info,"Хранилище Windows недоступно.");
                               }
                               finally
                               {
                                   pin.Clear();
                                   if (old != null)
                                       old.Clear();
                                   if (repeat != null)
                                       repeat.Clear();
                               }
                           },
                           true);
        enter.IsDefault = true;
        panel.Children.Add(enter);
        if (change)
            panel.Children.Add(Button("Назад", () => Lock()));
        var container = Scroll(card);
        container.VerticalContentAlignment = VerticalAlignment.Center;
        frame.Children.Add(container);
        (old ?? pin).Focus();
    }
    static async Task<Answer> Call(Site site, string op, Dictionary<string, object> fields,
                                   CancellationToken cancel = default(CancellationToken))
    {
        return await Task.Run(
            () =>
            {
                var elapsed = Stopwatch.StartNew();
                try
                {
                    if (cancel.CanBeCanceled && op != "read")
                        throw new InvalidOperationException();
                    cancel.ThrowIfCancellationRequested();
                    string bin = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "DomSetEngine.exe");
                    if (!File.Exists(bin))
                        return new Answer {Error="Файл DomSetEngine.exe недоступен. Проверьте, что извлекли весь архив, и посмотрите журнал защиты Windows."};
                    using (var fs = File.OpenRead(bin)) using (var sha = SHA256.Create())
                    {
                        if (BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "") != Binary.Digest)
                            return new Answer {Error="Контрольная сумма DomSetEngine.exe не совпала. Модуль не запущен. Проверьте источник архива и версию комплекта."};
                        var q = fields ?? new Dictionary<string, object>();
                        q["Op"] = op;
                        if (site != null)
                        {
                            q["Host"] = site.Host;
                            q["Router"] = site.Destination;
                            q["Token"] = site.Token;
                            q["User"] = site.User;
                            q["Digest"] = site.Digest;
                            q["V4Key"] = site.V4Key;
                            if (site.ExplicitNDW2) q["ExplicitNDW2"] = true;
                            q["Realm"] = site.Realm;
                            q["Management"] = site.ActiveConfig;
                            if (site.Managed && op!="probePanel" && op!="trafficSummary" && op != "read" && op != "route" && op != "probeAccount" && op != "securityAudit" && op != "applySecurity")
                                q["AccessRecords"] = site.AccessRecords;
                            q["Model"] = site.Model;
                            q["Pin"] = site.Pin;
                            if (op=="securityAudit") {
                                q["CollectUPnP"]=true;
                                q["PreviousUPnP"]=site.PortEvents;
                            }
                            if (op == "read" || op == "control")
                                q["PreviousCounters"] = site.CounterState;
                            if(op=="read"||op=="control")q["PreviousPulse"]=site.Pulse?.Memory;
                            if (site.LocalMode)
                            {
                                if (op != "read" && op != "control" && op != "probeAccount" && op != "probePanel" && op != "securityAudit")
                                    return new Answer {
                                        Error = "Через локальную сеть доступен только просмотр."
                                    };
                                q["Router"] = site.LocalIP;
                                q["Management"] = "";
                                q["PrivateRead"] = true;
                            }
                        }
                        using (var p = new Process())
                        {
                            p.StartInfo = new ProcessStartInfo(bin, "--control") {
                                UseShellExecute = false,      CreateNoWindow = true,
                                RedirectStandardInput = true, RedirectStandardOutput = true,
                                RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8
                            };
                            p.StartInfo.EnvironmentVariables["GOTRACEBACK"] = "none";
                            cancel.ThrowIfCancellationRequested();
                            try { p.Start(); }
                            catch (System.ComponentModel.Win32Exception e) {
                                return new Answer {Error="Windows не запустила DomSetEngine.exe (код "+e.NativeErrorCode+"). Проверьте комплект и журнал защиты Windows. Данные входа не переданы."};
                            }
                            using var registration = cancel.Register(() =>
                            {
                                try { if (!p.HasExited) p.Kill(); }
                                catch (InvalidOperationException) {}
                                catch (System.ComponentModel.Win32Exception) {}
                            });
                            cancel.ThrowIfCancellationRequested();
                            var output = p.StandardOutput.ReadToEndAsync();
                            var errors = p.StandardError.ReadToEndAsync();
                            byte[] raw = Encoding.UTF8.GetBytes(Storage.Json().Serialize(q));
                            try
                            {
                                p.StandardInput.BaseStream.Write(raw, 0, raw.Length);
                                p.StandardInput.Close();
                            }
                            finally
                            {
                                Array.Clear(raw, 0, raw.Length);
                            }
                            if (!p.WaitForExit(120000))
                            {
                                p.Kill();
                                throw new IOException();
                            }
                            var result = Storage.Json().Deserialize<Answer>(output.Result);
                            return result ?? throw new IOException();
                        }
                    }
                }
                catch
                {
                    if(op=="exportPlans"||op=="importPlans")return new Answer{Error="Не удалось обработать файл переноса. Проверьте размер и доступную память."};
                    if(op=="recoverVPN"||op=="schedule"||op=="clearSchedule"||op=="assignGroup")return new Answer{Error="Результат неизвестен. Перечитайте состояния. Повторных команд не было."};
                    if (op == "applySecurity")
                        return new Answer { Error = "Ответ не получен. Проверьте безопасность заново перед следующей попыткой." };
                    if (op == "blockInternet" || op == "restoreInternet")
                        return new Answer { Error = "Результат неизвестен. Обновите устройства и сверьте правило доступа." };
                    var failure = (site != null && (op == "read" || op == "control")) ? new Availability {
                        OK=false, VPN=site.Managed, Attempts=1, Millis=(int)elapsed.ElapsedMilliseconds,
                        Path="Модуль опроса не ответил. Состояние соединения неизвестно."
                    } : null;
                    return new Answer { Check=failure, Error = "Не удалось проверить комплект файлов или получить ответ. " +
                                                "Проверьте файлы приложения." };
                }
            });
    }
    void Result(Site s, Answer result)
    {
        if(result.Error==""&&result.Links!=null){
            string entry=DateTime.Now.ToString("G")+"\n"+String.Join("\n",result.Links.Take(64).Select(t=>
                t.Name+" ("+t.ID+") · "+t.Status+" · "+String.Join(" · ",(t.Detailed??"").Split('\n').Take(2))));
            s.VPNJournal=new[]{entry}.Concat(s.VPNJournal??new List<string>()).Take(30).ToList();
        }
        if(result.Error==""&&result.Pulse!=null)s.Pulse=result.Pulse;
        Availability.Record(s,result);
        s.Reading = result.Error == "" ? result : null;
        s.CheckedAt = DateTime.Now.ToString("HH:mm:ss");
        s.State = s.Reading != null ? (result.ReserveUsed?"На связи · резервный VPN · ":"На связи  ·  ") + s.CheckedAt :
                  String.IsNullOrEmpty(result.Error) ? "Ошибка проверки" : result.Error;
        if (s.Reading != null && !String.IsNullOrEmpty(result.Snapshot))
            s.Last = DateTime.Now.ToString("g") + "\n" + result.Snapshot;
    }
    void SaveSnapshots()
    {
        try
        {
            Storage.Put("profiles", sites);
        }
        catch
        {
            Error("Сохранить последний снимок не удалось.");
        }
    }
    async void Refresh(bool all = false)
    {
        if (sites == null || busy || sites.Count == 0)
            return;
        if (all)
        {
            if (view != "map")
            {
                view = "map";
                Render();
            }
            StartReads(null);
            return;
        }
        var site = sites[index];
        if (!site.Enrolled)
            return;
        int ticket = epoch;
        busy = true;
        site.Latest = null;
        site.State = "Проверка…";
        site.Reading = null;
        Render();
        var r = await Call(site, view == "overview" ? "read" : "control", view=="overview" ? site.ReadOptions(reserveReads) : null);
        if (ticket != epoch)
            return;
        Result(site, r);
        busy = false;
        SaveSnapshots();
        Render();
    }
    string progress = "";
    bool startupPoll;
    readonly Dictionary<Site,string> launch=new Dictionary<Site,string>();
    string StartupStatus(Site s) {
        if(s.Draft) return "Не настроено";
        if(s.Manual) return "Ручной вход · для автовхода включите сохранение";
        if(!s.Enrolled) return "Нет данных для входа";
        string outcome;
        if(!launch.TryGetValue(s,out outcome)) return "Проверка при следующей разблокировке";
        return "Автовход при открытии · "+outcome;
    }
    void StartReads(Site only)
    {
        if (busy || sites == null || updateMap == null)
            return;
        var targets = sites.Where(s => s.Enrolled && (only == null || s == only)).ToArray();
        if (targets.Length == 0) { startupPoll=false; return; }
        if(startupPoll) foreach(var item in targets) launch[item]="Опрос не завершён";
        busy = true;
        foreach (var s in targets)
        {
            s.Reading = null;
            s.CheckedAt = null;
            s.Latest = null;
            s.State = "Проверка…";
        }
        poll = new ReadQueue<Site>(targets, s => s.Managed ? s.ActiveConfig : s.Destination);
        readCancellation = new CancellationTokenSource();
        Pump();
    }
    void Pump()
    {
        var batch = poll;
        Site next;
        while ((next = batch.Take()) != null)
            ReadCard(batch, next, readCancellation.Token);
        progress = SiteMap.Progress(batch.Completed, batch.Total);
        if (batch.Completed == batch.Total)
            FinishReads();
        else
            updateMap();
    }
    async void ReadCard(ReadQueue<Site> batch, Site s, CancellationToken cancel)
    {
        int ticket = epoch;
        await Task.Yield();
        if (ticket != epoch || poll != batch)
            return;
        var extra=s.ReadOptions(reserveReads);
        var reply = await Call(s, "read", extra, cancel);
        if (ticket != epoch || poll != batch || !batch.Finish(s))
            return;
        if(startupPoll) launch[s]=DateTime.Now.ToString("HH:mm:ss")+" · "+
            (reply.ReserveUsed?"Резервный VPN":s.RouteName)+" · "+(!String.IsNullOrEmpty(s.Token)?"токен":!String.IsNullOrEmpty(s.V4Key)?"NDW4":"NDW2")+
            (reply.Error==""?" · успешно":" · ошибка входа или связи");
        Result(s, reply);
        Pump();
    }
    void CancelReads()
    {
        startupPoll=false;
        poll?.Stop();
        poll = null;
        readCancellation?.Cancel();
        readCancellation?.Dispose();
        readCancellation = null;
    }
    void FinishReads()
    {
        int completed = poll.Completed;
        if (completed != poll.Total)
        {
            progress = "Опрос остановлен · " + progress;
            foreach (var s in sites.Where(poll.Pending))
                s.State = "Нет свежих данных";
        }
        CancelReads();
        busy = false;
        updateMap();
        if (completed > 0)
            SaveSnapshots();
    }
    Answer review;
    async void Review(Site s, Dictionary<string,object> changes=null)
    {
        if (sites == null || busy || sites[index]!=s || !s.Enrolled) return;
        int ticket=epoch;
        busy=true;
        review=null;
        view="security";
        if (changes!=null) {
            s.Reading=null;
            s.Latest=null;
            s.State="Требуется свежий опрос";
        }
        Render();
        var r=await Call(s,changes==null ? "securityAudit" : "applySecurity",changes);
        if (epoch!=ticket) return;
        busy=false;
        if (sites==null || index<0 || index>=sites.Count || sites[index]!=s || view!="security") return;
        if (changes==null && r.Error=="" && r.UPnP?.Updated==true && r.UPnP.Events!=null && r.UPnP.Events.Length<=100) {
            var previous=s.PortEvents;
            var stamp=s.PortReadAt;s.PortReadAt=r.UPnP.ReadAt;
            s.PortEvents=r.UPnP.Events;
            try { Storage.Put("profiles",sites); }
            catch { s.PortReadAt=stamp; s.PortEvents=previous; r.UPnP.Notice+=" Не удалось сохранить историю на компьютере."; }
        }
        if(r.Error=="" && r.Review!=null){
            var old=s.Audits;
            var rows=new List<AuditEntry>(old??new List<AuditEntry>());
            if(rows.Count>0 && rows[0].Body==r.Review.Body && rows[0].Checks==r.Review.Checks && rows[0].Grade==r.Review.Grade) rows.RemoveAt(0);
            rows.Insert(0,r.Review);
            s.Audits=rows.Take(16).ToList();
            try { Storage.Put("profiles",sites); } catch {s.Audits=old;Error("Ошибка сохранения истории аудита.");}
        }
        review=r;
        Render();
    }
    Expander PortPanel(Site s, PortHistory report=null)
    {
        var panel=Stack();
        var rows=report?.Events ?? s.PortEvents ?? new PortEvent[0];
        long at=report?.ReadAt>0?report.ReadAt:s.PortReadAt;
        panel.Children.Add(Text(at>0?"Последнее чтение UPnP · "+DateTimeOffset.FromUnixTimeSeconds(at).LocalDateTime.ToString("G"):"Время чтения журнала неизвестно",14,gray));
        if (report!=null) panel.Children.Add(Text(report.Notice,15,report.Updated ? ink : warn));
        panel.Children.Add(Text("До 100 событий по часам роутера. Правила могли уже закрыться. Имя определяется по журналу DHCP. Для обновления выберите «Проверить безопасность».",14,gray));
        if (rows.Length==0) panel.Children.Add(Text("Сохранённых событий нет.",15,ink));
        if (report==null && rows.Length>0) panel.Children.Add(Button("Очистить историю UPnP",()=>{
            int ticket=epoch;
            if (busy || !Confirm("Очистить историю UPnP на этом компьютере? При новой проверке события из журнала роутера могут появиться снова.") ||
                epoch!=ticket || busy || sites==null || index<0 || index>=sites.Count || sites[index]!=s) return;
            long previousStamp=s.PortReadAt; s.PortReadAt=0;
            s.PortEvents=new PortEvent[0];
            try { Storage.Put("profiles",sites); Render(); }
            catch { s.PortReadAt=previousStamp; s.PortEvents=rows; Error("Не удалось очистить историю UPnP."); }
        }));
        foreach (var row in rows) {
            panel.Children.Add(Text(row.When,14,gray));
            panel.Children.Add(Text(row.Device,16,ink,true));
            panel.Children.Add(Text(row.Mapping+"  ·  "+row.Proof+"\n",15,ink));
        }
        var section=new Expander {Header="История UPnP · "+rows.Length+(report!=null && !report.Updated ? " · нет свежих данных" : report!=null && report.Limit>0 ? " · выборка до "+report.Limit+" записей":""),
                                  Content=Card(panel),Margin=gap(6)};
        AutomationProperties.SetName(section,"История UPnP · "+s.Name);
        return section;
    }
    void RenderReview(StackPanel main, Site s)
    {
        var r=review;
        var plan=r?.Hardening;
        main.Children.Add(Text("Безопасность",22,ink,true));
        if (plan==null || r.Security==null || r.Error!="") {
            main.Children.Add(Text(r?.Error ?? "Проверьте объект заново.",16,warn));
            return;
        }
        if (!String.IsNullOrEmpty(r.Message)) main.Children.Add(Text(r.Message,16,teal,true));
        var summary=Stack();
        if(r.Review!=null) summary.Children.Add(Text(r.Review.Head,17,ink,true));
        summary.Children.Add(Text(r.Security.Summary,17,ink,true));
        summary.Children.Add(Text(plan.Access,15,gray));
        summary.Children.Add(Text(plan.Tokens,15,ink));
        summary.Children.Add(Text(plan.Checks,16,ink,true));
        if (!String.IsNullOrEmpty(plan.Storage)) summary.Children.Add(Text(plan.Storage,15,ink));
        summary.Children.Add(new Expander {Header="Что проверено",Content=Text(r.Security.Detail+
            "\nДоступность служб из интернета не проверялась.",14,gray)});
        main.Children.Add(Card(summary));
        if (r.UPnP!=null) main.Children.Add(PortPanel(s,r.UPnP));
        if (r.Writable && plan.Actions!=null && plan.Actions.Length>0 &&
            plan.Labels!=null && plan.Effects!=null && plan.Actions.All(id=>plan.Labels.ContainsKey(id) && plan.Effects.ContainsKey(id))) {
            var options=Stack();
            options.Children.Add(Text("Выберите действия",17,ink,true));
            var notes=new HashSet<string>();
            var boxes=plan.Actions.Select(id=>{
                var box=Toggle(options,plan.Labels[id],false);
                if (notes.Add(plan.Effects[id])) options.Children.Add(Text(plan.Effects[id],14,gray));
                return box;
            }).ToArray();
            options.Children.Add(Text("Проверка действует 5 минут. Перед применением настройки будут сверены заново.",14,gray));
            var apply=Button("Применить действия",()=>{
                int ticket=epoch;
                var ids=plan.Actions.Where((id,i)=>boxes[i].IsChecked==true).ToArray();
                if (ids.Length==0 || review!=r ||
                    !Confirm(s.Name+"\nПрименить действия?\n"+String.Join("\n",ids.Select(id=>plan.Labels[id]))+
                     "\n\n"+String.Join("\n",ids.Select(id=>plan.Effects[id]).Distinct())+
                     "\nБудет сохранена текущая конфигурация роутера. Завершите другие изменения перед подтверждением.") ||
                    epoch!=ticket || review!=r) return;
                Review(s,new Dictionary<string,object>{
                    {"Confirm",true},{"Revision",r.Revision},{"Selected",ids},{"Issued",plan.Issued}});
            },true);
            apply.IsEnabled=false;
            foreach (var box in boxes)
                box.Click+=(sender,e)=>apply.IsEnabled=boxes.Any(item=>item.IsChecked==true);
            options.Children.Add(apply);
            main.Children.Add(Card(options));
        } else main.Children.Add(Text(plan.Limit,15,ink));
        if (plan.Advice!=null && plan.Advice.Length>0) {
            main.Children.Add(Text("Проверить вручную",18,ink,true));
            foreach (var item in plan.Advice)
                main.Children.Add(Text(item,15,ink));
        }
    }

    void Switch(string tab)
    {
        if (busy)
            return;
        view = tab;
        Render();
        if (sites[index].Reading == null || tab != "overview" && String.IsNullOrEmpty(sites[index].Reading?.Revision))
            Refresh();
    }
    TextBlock MapRow(StackPanel body, string label, string icon)
    {
        var row = new Grid { Margin = new Thickness(0,3,0,3) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width=new GridLength(138) });
        row.ColumnDefinitions.Add(new ColumnDefinition());
        row.Children.Add(LabeledSymbol(icon,label,gray,13));
        var answer = Caption("",13,ink,true);
        answer.TextAlignment = TextAlignment.Right;
        Grid.SetColumn(answer,1);
        row.Children.Add(answer);
        body.Children.Add(row);
        return answer;
    }
    void RenderMap(StackPanel main, List<Button> actions, List<Action> sidebar)
    {
        progress = "";
        var top = new DockPanel();
        var controls = new WrapPanel();
        var add = Tool("Мастер подключения","add",()=>Wizard());
        actions.Add(add);
        controls.Children.Add(add);
        var refresh = Button("Обновить все", () => {
            if (poll != null) FinishReads();
            else StartReads(null);
        },true,stopPoll:true);
        controls.Children.Add(refresh);
        var lockNow = Tool("Заблокировать","lock",()=>Lock(),iconOnly:true);
        lockNow.ToolTip = "Заблокировать · Ctrl+L";
        controls.Children.Add(lockNow);
        controls.VerticalAlignment = VerticalAlignment.Center;
        DockIn(top,controls,Dock.Right);
        top.SizeChanged += (sender,e)=>{
            if (e.WidthChanged) DockPanel.SetDock(controls,e.NewSize.Width<605 ? Dock.Bottom : Dock.Right);
        };
        var heading = Stack();
        heading.Children.Add(Caption("ОБЗОР СЕТИ",12,gray,true));
        heading.Children.Add(Caption("Карта объектов",26,ink,true));
        top.Children.Add(heading);
        main.Children.Add(top);
        var metrics = Metrics(main);
        var online = Metric(metrics,"router","На связи");
        var vpn = Metric(metrics,"vpn","VPN на связи");
        var devices = Metric(metrics,"clients","Устройства");
        var attention = Metric(metrics,"warning","Внимание");
        var filters = new WrapPanel { Margin = new Thickness(0,0,0,10) };
        var searchBox = new DockPanel { Width=230, Margin=new Thickness(0,0,13,3) };
        var magnifier = Symbol("search",gray,17);
        magnifier.Margin = new Thickness(0,0,7,0);
        DockIn(searchBox,magnifier,Dock.Left);
        var search = new TextBox { Text=mapQuery, MaxLength=256, FontSize=14, Padding=new Thickness(7,5,7,5),
                                   MinHeight=32, ToolTip="Поиск по объектам · Ctrl+F" };
        mapSearch = search;
        AutomationProperties.SetName(search,"Поиск по объектам, группам и моделям");
        AutomationProperties.SetAcceleratorKey(search,"Ctrl+F");
        var searchField = new Grid();
        searchField.Children.Add(search);
        var hint = Caption("Объект, группа или модель",13,gray);
        hint.Margin = new Thickness(8,0,0,0);
        hint.IsHitTestVisible = false;
        searchField.Children.Add(hint);
        searchBox.Children.Add(searchField);
        filters.Children.Add(searchBox);
        var filter = new CheckBox { Content="Только требующие внимания",IsChecked=alertsOnly,
            Padding=gap(4), FontSize=14, MinHeight=32,VerticalContentAlignment=VerticalAlignment.Center };
        filters.Children.Add(filter);
        var meter = new ProgressBar { Height=5,Width=90,Minimum=0, Maximum=1, Foreground=teal, Margin=gap(7) };
        AutomationProperties.SetName(meter,"Ход опроса");
        filters.Children.Add(meter);
        var status = Caption("",13,gray);
        status.Margin = new Thickness(12,5,0,5);
        AutomationProperties.SetLiveSetting(status, AutomationLiveSetting.Polite);
        filters.Children.Add(status);
        main.Children.Add(filters);
        var noMatch = Stack();
        var empty = Text("",15,gray);
        noMatch.Children.Add(empty);
        var reset = Button("Сбросить фильтры",()=>{
            filter.IsChecked=false;
            search.Clear();
            updateMap?.Invoke();
            search.Focus();
        });
        reset.HorizontalAlignment = HorizontalAlignment.Left;
        noMatch.Children.Add(reset);
        main.Children.Add(noMatch);
        var grid = new WrapPanel { ItemWidth=330, Margin=new Thickness(-7,0,-7,0) };
        grid.SizeChanged += (sender,e)=>{
            if (e.WidthChanged && e.NewSize.Width>0)
                grid.ItemWidth=Math.Floor(e.NewSize.Width / SiteMap.CardColumns(e.NewSize.Width));
        };
        main.Children.Add(grid);
        var rows = new List<Action<SiteMap>>();
        int shown = 0;
        foreach (var s in sites) {
            var body = Stack();
            var card = Card(body);
            card.Padding = gap(15);
            card.Margin = new Thickness(7,0,7,14);
            card.VerticalAlignment = VerticalAlignment.Top;
            grid.Children.Add(card);
            var title = new DockPanel();
            var icon = new Border { Width=33, Height=33, CornerRadius=new CornerRadius(10), Background=soft,
                Margin=new Thickness(0,0,9,0), Child=Symbol(s.Draft?"transfer":"router",gray,19) };
            DockIn(title,icon,Dock.Left);
            var stamp = Caption("",12,gray);
            stamp.Margin = new Thickness(5,0,0,0);
            stamp.ToolTip = "Последняя попытка";
            DockIn(title,stamp,Dock.Right);
            title.Children.Add(Caption(s.Name,18,ink,true));
            body.Children.Add(title);
            if (!s.Draft) {
                var route = Caption((String.IsNullOrEmpty(s.Model)?"":s.Model+"  ·  ")+
                    s.ReadPath+(s.Upstream?"  ·  За шлюзом провайдера":""),13,gray);
                route.Margin = new Thickness(0,7,0,0);
                body.Children.Add(route);
            }
            var state = Caption("",14,teal,true);
            var statusLine = new DockPanel { Margin = new Thickness(0,7,0,2) };
            var indicator = new Border { Margin=new Thickness(0,0,7,0) };
            DockIn(statusLine,indicator,Dock.Left);
            statusLine.Children.Add(state);
            body.Children.Add(statusLine);
            var facts = Stack();
            body.Children.Add(facts);
            facts.Children.Add(Divider());
            var internet = MapRow(facts,"Интернет","globe");
            var external = MapRow(facts,"IPv4 WAN","network");
            var security = MapRow(facts,"Безопасность","shield");
            var more = Text("",13,gray);
            var details = new Expander { Header="Сведения аудита и IPv6",Content=more,Margin=new Thickness(0,4,0,4), FontSize=13 };
            AutomationProperties.SetName(details,"Сведения аудита и IPv6 · "+s.Name);
            facts.Children.Add(details);
            var links = MapRow(facts,"VPN","vpn");
            var clients = MapRow(facts,"Устройств в сети","clients");
            var connection = Caption("",13,gray);
            connection.Margin = new Thickness(0,7,0,0);
            body.Children.Add(connection);
            var news = Caption("",13,teal,true);
            AutomationProperties.SetLiveSetting(news, AutomationLiveSetting.Polite);
            var events = new Border { Background=selectedFill,Padding=gap(9),CornerRadius=new CornerRadius(8),
                                      Margin=new Thickness(0,8,0,0),Child=news };
            body.Children.Add(events);
            var diagnostic = Caption("",13,amber,true);
            diagnostic.Margin = new Thickness(0,7,0,0);
            body.Children.Add(diagnostic);
            var bar = new WrapPanel { Margin=new Thickness(-1,11,-1,0) };
            body.Children.Add(bar);
            void Link(string name, Action action, string accessibleName) {
                var b = Button(name,action);
                b.Padding = new Thickness(8,4,8,4);
                AutomationProperties.SetName(b,accessibleName+" · "+s.Name);
                bar.Children.Add(b);
                actions.Add(b);
            }
            string label = s.Draft ? "Продолжить настройку" : "Открыть";
            Link(label,()=>{
                index=sites.IndexOf(s);
                if (s.Draft) Editor(s);
                else ChangeView("overview");
            },label);
            if (!s.Draft) Link("История",()=>{
                index=sites.IndexOf(s);
                expandHistory=true;
                ChangeView("overview");
            },"История доступности");
            if (s.Enrolled) {
                var one = Button("Проверить",()=>StartReads(s));
                one.Padding = new Thickness(8,4,8,4);
                AutomationProperties.SetName(one,"Проверить · "+s.Name);
                bar.Children.Add(one);
                actions.Add(one);
            }

            rows.Add(totals=>{
                bool pending = poll != null && poll.Pending(s);
                var info = !pending && s.Enrolled && s.CheckedAt!=null ? s.Reading?.Overview : null;
                bool ok = info!=null;
                bool alert = totals.Add(s,pending);
                string latest = ok ? s.Reading.Pulse?.Latest : null;
                if (!String.IsNullOrEmpty(latest) && !alert) { alert=true; totals.Attention++; }
                string msg = String.IsNullOrEmpty(latest) ? "" : "Новые события · "+latest;
                events.Visibility = msg.Length==0 ? Visibility.Collapsed : Visibility.Visible;
                if (msg!=news.Text) Announce(news,msg);
                var color = alert ? amber : ok ? teal : gray;
                string statusIcon = alert ? "warning" : ok ? "check" : "clock";
                indicator.Child = Symbol(statusIcon,color,16);
                icon.Child = Symbol(s.Draft?"transfer":"router",color,19);
                icon.Background = ok && !alert ? selectedFill : soft;
                stamp.Text = pending ? "" : s.CheckedAt ?? "";
                bool failed = !pending && !ok && s.Enrolled && s.CheckedAt!=null;
                state.Text = ok ? (alert ? "На связи · Требует внимания" : "На связи") :
                    failed ? "Ошибка проверки" : s.State;
                state.Foreground = color;
                facts.Visibility = ok ? Visibility.Visible : Visibility.Collapsed;
                var detail = new List<string>();
                string problem = "";
                if (ok) {
                    internet.Text = SiteMap.Internet(info.Internet);
                    external.Text = s.Reading.WAN?.Summary ?? "Нет данных";
                    security.Text = s.Reading.Security?.Summary ?? "Нет данных";
                    AutomationProperties.SetName(security,"Безопасность · "+security.Text+" · "+s.Name);
                    security.Foreground = s.Reading.Security?.Findings>0 ? amber : ink;
                    links.Text = SiteMap.Ratio(info.VPNUp,info.VPNTotal);
                    clients.Text = SiteMap.Ratio(info.ClientsUp,info.ClientsTotal);
                    var audit=s.Audits?.FirstOrDefault();
                    if (audit!=null) detail.Add("Последний аудит · "+audit.Line()+"\n"+audit.Checks);
                    detail.Add("IPv6 · "+(s.Reading.IPv6?.MapTitle ?? s.Reading.IPv6?.Title ?? "Нет данных"));
                    detail.Add(info.VPN);
                    detail.Add(StartupStatus(s));
                    problem = info.Diagnosis ?? "";
                } else if (failed) problem = s.Reading == null ? s.State : "Обновите приложение.";
                string path = "";
                if (s.Draft) path="Опрос отключён до настройки подключения.";
                else if (!pending && s.Latest != null) {
                    var visit=s.Latest;
                    path = ok ? (visit.VPN ? "VPS и панель на связи" : "Панель на связи")+" · "+visit.Millis+" мс" : visit.Path ?? "";
                    if (ok && (visit.Restored || visit.Attempts>1)) path+="\n"+visit.Title;
                    if (!ok && visit.Attempts>1) path+="\nВыполнены обе попытки";
                    if (!String.IsNullOrEmpty(visit.Notice)) problem+=(problem.Length>0?"\n":"")+visit.Notice;
                    detail.Add(visit.Summary);
                }
                if (!ok && !pending && !s.Draft) {
                    if (!String.IsNullOrEmpty(s.Last)) path+=(path.Length>0?"\n":"")+"Последний снимок · "+s.Last.Split('\n')[0];
                    if (s.Enrolled) path+=(path.Length>0?"\n":"")+StartupStatus(s);
                }
                more.Text=String.Join("\n",detail.Where(x=>!String.IsNullOrEmpty(x)));
                connection.Text=path;
                connection.Visibility=String.IsNullOrEmpty(path)?Visibility.Collapsed:Visibility.Visible;
                diagnostic.Text=problem;
                diagnostic.Visibility=String.IsNullOrEmpty(problem)?Visibility.Collapsed:Visibility.Visible;
                bool show=SiteMap.Matches(s,alert,alertsOnly,mapQuery);
                if (show) shown++;
                card.Visibility=show?Visibility.Visible:Visibility.Collapsed;
            });
        }
        Action repaint = () => {
            mapQuery=search.Text;
            alertsOnly=filter.IsChecked==true;
            hint.Visibility=mapQuery.Length==0 && !search.IsKeyboardFocused ? Visibility.Visible : Visibility.Collapsed;
            shown=0;
            var totals=new SiteMap();
            foreach (var row in rows) row(totals);
            foreach (var update in sidebar) update();
            foreach (var button in actions) button.IsEnabled=!busy;
            int eligible=totals.Total-totals.Drafts-totals.Logins;
            online(SiteMap.Ratio(totals.Online,eligible),"Планы · "+totals.Drafts);
            string data="По данным "+SiteMap.Ratio(totals.Online,eligible);
            vpn(totals.Online==0?"—":SiteMap.Ratio(totals.VPNUp,totals.VPNTotal),data);
            devices(totals.Online==0?"—":SiteMap.Ratio(totals.DevicesUp,totals.DevicesTotal),data);
            attention(totals.Attention.ToString(),"Требуют проверки");
            string message=progress=="" && eligible>0 ? SiteMap.Progress(totals.Checked,eligible) : progress;
            if (busy && poll==null) message="Проверка файла…";
            if (status.Text!=message) Announce(status,message);
            meter.Visibility=poll==null ? Visibility.Collapsed : Visibility.Visible;
            if (poll!=null) meter.Value=(double)poll.Completed/poll.Total;
            string title=poll==null?"Обновить все":"Остановить опрос";
            if (AutomationProperties.GetName(refresh)!=title || refresh.Content is string)
                SetIconLabel(refresh,poll==null?"refresh":"stop",title);
            refresh.ToolTip=poll==null?"Обновить все · Ctrl+R":"Остановить опрос";
            refresh.IsEnabled=eligible>0 && (!busy || poll!=null);
            empty.Text=mapQuery.Trim().Length>0 ? "Совпадений нет. Измените поиск или фильтр." :
                poll!=null ? "Идёт проверка…" : totals.Checked<eligible ? "Не все объекты проверены." :
                "Нет предупреждений по результатам проверок.";
            noMatch.Visibility=shown==0?Visibility.Visible:Visibility.Collapsed;
        };
        search.GotKeyboardFocus+=(sender,e)=>hint.Visibility=Visibility.Collapsed;
        search.LostKeyboardFocus+=(sender,e)=>hint.Visibility=search.Text.Length==0?Visibility.Visible:Visibility.Collapsed;
        search.TextChanged+=(sender,e)=>repaint();
        filter.Click+=(sender,e)=>repaint();
        updateMap=repaint;
        repaint();
    }
    bool expandHistory;
    Expander HistoryPanel(Site s)
    {
        var panel = Stack();
        var rows = s.Checks ?? new List<Availability>();
        panel.Children.Add(Text(rows.Count == 0 ? "Проверок пока нет" :
            "Успешно " + rows.Count(x => x.OK) + " из " + rows.Count + "  ·  С повтором " +
                rows.Count(x => x.Attempts > 1), 15, ink, true));
        panel.Children.Add(Text("До 50 завершённых опросов на этом компьютере. Время между проверками не учитывается.",14,gray));
        if (rows.Count > 0)
            panel.Children.Add(Button("Очистить историю", () => {
                int ticket = epoch;
                if (!Confirm("Очистить историю этого объекта на компьютере? Снимок и параметры подключения сохранятся.") ||
                    ticket != epoch || busy) return;
                var journal=s.VPNJournal;var pulse=s.Pulse;
                try {
                    s.Checks = new List<Availability>();
                    s.VPNJournal=new List<string>();s.Pulse=null;
                    Storage.Put("profiles", sites);
                    Render();
                } catch {
                    s.Checks = rows;
                    s.VPNJournal=journal;s.Pulse=pulse;
                    Error("Не удалось очистить историю.");
                }
            }));
        foreach (var row in rows)
            panel.Children.Add(Text(row.Detail + "\n", 14, row.OK ? ink : warn));
        var section = new Expander { Header = "История доступности", IsExpanded = expandHistory,
                                     Content = Card(panel), Margin = gap(6) };
        AutomationProperties.SetName(section,"История доступности · " + s.Name);
        expandHistory = false;
        return section;
    }
    void Render()
    {
        if (sites == null)
            return;
        updateMap = null;
        frame.Children.Clear();
        mapSearch = null;
        bool onMap = view == "map";
        if (view != "security") review = null;
        var updates = new List<Action>();
        var sideActions = new List<Button>();
        Navigation(sideActions,updates);
        var main = Stack();
        main.Margin = new Thickness(22,18,22,18);
        activePage = Scroll(main);
        AutomationProperties.SetName(activePage,onMap ? "Карта объектов" : "Содержимое раздела");
        frame.Children.Add(activePage);
        if(view=="safety"){ SecuritySummary(main);return; }
        if(view=="transfer"){TransferView(main);return;}
        if (sites.Count == 0 && busy)
        {
            main.Children.Add(Text("Проверка файла…", 16, teal));
            return;
        }
        if (sites.Count == 0)
        {
            main.Children.Add(Text("Подключите первый роутер", 25, ink, true));
            main.Children.Add(Text(
                "Укажите имя сертификата, частный адрес и токен или учётную запись роутера. Для удалённой " +
                "работы выберите отдельный профиль VPN этого компьютера."));
            main.Children.Add(Button("Добавить объект", () => Wizard(), true));
            return;
        }
        if(view=="geo"){Geography(main);return;}
        if (onMap)
        {
            RenderMap(main, sideActions, updates);
            return;
        }
        var s = sites[index];
        if(view=="inventory"){Inventory(main,s);return;}
        var a1 = s.Reading;
        RouterHeading(main,s);
        if (s.Draft)
        {
            main.Children.Add(Text("План сохранён. Опрос начнётся после проверки входа."));
            main.Children.Add(Button("Продолжить настройку", () => Editor(s), true));
            return;
        }
        if (s.Enrolled) RouterSections(main,s);
        if (!busy && s.Enrolled && s.Latest != null) {
            var visit=s.Latest;
            main.Children.Add(Text(visit.Path+"  ·  "+visit.Millis+" мс"+
                (s.CheckedAt==null?"":"  ·  Попытка "+s.CheckedAt),13,gray));
            if (visit.Restored || visit.Attempts>1) main.Children.Add(Text(visit.Title,14,teal,true));
            if (!String.IsNullOrEmpty(visit.Notice)) main.Children.Add(Text(visit.Notice,14,amber,true));
        }
        var journal=Stack();
        bool showJournal=expandHistory;
        if (!busy) {
            if(s.Pulse!=null){
                var events=s.Pulse.Events??new string[0];
                journal.Children.Add(new Expander{Header="События · "+events.Length,Margin=gap(6),
                    Content=Text("До 50 изменений, замеченных во время опросов на этом устройстве.\n"+string.Join("\n",events))});
                journal.Children.Add(new Expander{Header="Трафик · "+DateTimeOffset.FromUnixTimeSeconds(s.Pulse.At).ToLocalTime().ToString("G"),Margin=gap(6),
                    Content=Text("RX · принято, TX · передано. Счётчики устройств и VPN могут пересекаться.\n"+s.Pulse.Usage)});
            }
            journal.Children.Add(HistoryPanel(s));
            if(view!="security" || review?.UPnP==null) journal.Children.Add(PortPanel(s));
        }
        if (!busy && !String.IsNullOrEmpty(s.Last))
        {
            var history = Stack();
            history.Children.Add(Text(s.Last, 14, gray));
            history.Children.Add(
                Button("Удалить снимок", () =>
                                         {
                                             int ticket = epoch;
                                             if (!Confirm("Удалить сохранённый снимок этого объекта?") ||
                                                 ticket != epoch)
                                                 return;
                                             var previous = s.Last;
                                             try
                                             {
                                                 s.Last = null;
                                                 Storage.Put("profiles", sites);
                                                 Render();
                                             }
                                             catch
                                             {
                                                 s.Last = previous;
                                                 Error("Удалить снимок не удалось.");
                                             }
                                         }));
            journal.Children.Add(new Expander { Header = "Последний снимок · только чтение",
                                             Content = Card(history), Margin = gap(6) });
        }
        if (!busy) main.Children.Add(new Expander {
            Header=LabeledSymbol("history","История, события и трафик",gray,14,true),
            Content=journal, IsExpanded=showJournal, Margin=new Thickness(0,4,0,8) });
        if (!s.Enrolled)
        {
            main.Children.Add(Button("Войти", () => Editor(s), true));
            return;
        }
        if (busy)
        {
            main.Children.Add(Text("Выполняется запрос…", 16, teal));
            return;
        }
        if (view == "security") {
            RenderReview(main,s);
            return;
        }
        if (a1 == null)
        {
            main.Children.Add(Text(s.State, 15, warn));
            return;
        }
        var list = a1.Links ?? new Tunnel[0];
        var clients = a1.Clients ?? new Client[0];
        if (view == "overview")
        {
            RouterMetrics(main,a1);
            var summary = Stack();
            summary.Children.Add(LabeledSymbol("globe","IPv4 WAN",ink,16,true));
            summary.Children.Add(Text(a1.WAN?.Detail ?? "Нет данных",14,ink));
            summary.Children.Add(Text(a1.Health,13,gray));
            summary.Children.Add(Divider());
            if (a1.Security != null)
            {
                var audit = a1.Security;
                var heading = "Аудит безопасности · " + audit.Summary;
                var body = Stack();
                body.Children.Add(Text(audit.Detail, 14, ink));
                body.Children.Add(Text("Уровень public у службы означает разрешение в настройках. Внешняя доступность не проверялась.", 14, gray));
                var section = new Expander {Header = Text(heading, 15, audit.Findings > 0 ? warn : ink, true), Content = body};
                AutomationProperties.SetName(section, heading);
                summary.Children.Add(section);
            }
            if(s.Audits?.Count>0){
                var trail=Stack();
                foreach(var e in s.Audits)trail.Children.Add(Text(e.Line()+"\n"+e.Checks+"\n"+e.Body+"\n",14,ink));
                summary.Children.Add(new Expander{Header="История расширенных проверок",Content=trail});
            }
            main.Children.Add(Card(summary));
        }
        if ((view == "overview" || view == "clients") && a1.IPv6 != null)
        {
            var v6 = a1.IPv6;
            var status6 = Stack();
            status6.Children.Add(Text("IPv6 · " + v6.Title, 17, v6.Risk ? warn : ink, true));
            status6.Children.Add(Text(v6.Detail, 15, gray));
            if (!String.IsNullOrEmpty(v6.Evidence))
            {
                status6.Children.Add(Text("Маршрут · " + v6.RouteText, 15, gray));
                status6.Children.Add(Text("Домашняя сеть · " + v6.LANText, 15, gray));
                status6.Children.Add(Text("NAT66 · " + v6.NAT66, 15, gray));
                status6.Children.Add(Text("VPN-политика · " + v6.VPNRisk, 15, ink));
                status6.Children.Add(Text("Блокировка · " + v6.BlockRisk, 15, ink));
                status6.Children.Add(Text(v6.Evidence, 15, v6.Risk ? warn : gray, true));
            }
            else if (v6.Risk)
                status6.Children.Add(Text(v6.Warning, 15, warn));
            if (view=="clients" && !v6.Risk)
                main.Children.Add(new Expander { Header="IPv6 · "+v6.Title,Content=Card(status6),Margin=gap(5) });
            else main.Children.Add(Card(status6));
        }
        bool write = a1.Writable && s.Managed && !String.IsNullOrEmpty(a1.Revision);
        if (view != "overview" && !write)
            main.Children.Add(
                Text(String.IsNullOrEmpty(a1.Message)
                         ? "Для изменений нужен отдельный VPN управления, ОС 5.x и права записи."
                         : a1.Message,
                     13, warn));
        if (view=="overview") main.Children.Add(SectionTitle("VPN-туннели","Подробнее",()=>Switch("vpn")));
        if (view=="vpn") main.Children.Add(SectionTitle("VPN-туннели",null,null));
        if (view!="clients" && list.Length==0) main.Children.Add(Text("В ответе нет VPN-туннелей.",14,gray));
        if (view=="vpn" && s.VPNJournal?.Count>0)
            main.Children.Add(new Expander{Header="История VPN · последние 30 опросов",
                Content=Text(String.Join("\n\n",s.VPNJournal),14,ink),Margin=gap(8)});
        if (view == "vpn" && write)
            main.Children.Add(
                Button("＋  Импорт Amnezia / WireGuard · .uu, .conf и другие", () => Import(s), true));
        if (view != "clients")
            foreach (var t in list)
            {
                var cell = Stack();
                cell.Children.Add(ItemTitle("vpn",t.Name,t.ID,t.Status ?? "Нет данных",
                    t.Active ? teal : t.Enabled && t.Status=="Нет обмена" ? amber : gray));
                var extra = Stack();
                string previous = null;
                if (!String.IsNullOrEmpty(t.CascadeKey) && s.Cascades != null &&
                    s.Cascades.TryGetValue(t.CascadeKey, out previous))
                    extra.Children.Add(Text("Каскад Amnezia · прежний адрес " + previous, 14, ink, true));
                extra.Children.Add(Text(t.IP+"  ·  "+t.Endpoint+"  ·  MTU "+t.MTU,13,gray));
                if (!String.IsNullOrEmpty(t.Detailed)) extra.Children.Add(Text(t.Detailed,13,gray));
                if (view=="overview") cell.Children.Add(new Expander { Header="Сведения о туннеле",Content=extra,Margin=gap(3) });
                else cell.Children.Add(extra);
                if (view == "vpn")
                    RegionButton(cell, t);
                if (view == "vpn" && t.Protected)
                    cell.Children.Add(Text("Защищено · только просмотр", 12, gray));
                if (view == "vpn" && write && !t.Protected)
                {
                    var actions = new WrapPanel();
                    string title = t.Enabled ? "Выключить" : "Включить";
                    if (!String.IsNullOrEmpty(t.StartBlock))
                        cell.Children.Add(Text(t.StartBlock, 15, ink));
                    if(!String.IsNullOrEmpty(t.Recovery))cell.Children.Add(Text(t.Recovery,15,gray));
                    if(t.CanRecover)actions.Children.Add(Button("Перезапустить VPN",()=>Change(s,"recoverVPN",
                        "Перезапустить "+t.Name+" ("+t.ID+")?\n"+t.Recovery,new Dictionary<string,object>{{"ID",t.ID}})));
                    var toggle = Button(title, () => Change(s, t.Enabled ? "stop" : "start",
                                                   title + " " + t.Name + "? Проверьте зависимые устройства.",
                                                   new Dictionary<string, object> { { "ID", t.ID } }));
                    toggle.IsEnabled = String.IsNullOrEmpty(t.StartBlock);
                    actions.Children.Add(toggle);
                    if (!t.Enabled)
                    {
                        actions.Children.Add(Button(
                            "Настроить",
                            () =>
                            {
                                var edit = Stack();
                                edit.Margin = gap(24);
                                edit.Children.Add(Text(t.Name + " · " + t.ID, 22, ink, true));
                                edit.Children.Add(Text("Сейчас · " + t.Endpoint, 15, gray));
                                var direct = Stack();
                                if (!String.IsNullOrEmpty(previous))
                                    edit.Children.Add(Button("Вернуть прежний адрес", () => Change(s, "edit",
                                        t.Name + "\n" + t.Endpoint + " → " + previous + "\nТуннель останется выключенным.",
                                        new Dictionary<string,object> {{"ID",t.ID},{"MTU",t.MTU},{"Endpoint",previous}})));
                                if (!String.IsNullOrEmpty(t.CascadeKey) && String.IsNullOrEmpty(previous) && !t.Active)
                                    CascadeOption(edit, direct, t.Endpoint, (raw,route) => Change(s, "edit",
                                        t.Name + " · " + t.ID + "\n" + route, new Dictionary<string,object> {
                                            {"ID",t.ID},{"MTU",t.MTU},{"Endpoint",t.Endpoint},{"Cascade",raw}}));
                                else edit.Children.Add(direct);
                                var server = Input(direct, "Сервер и порт", t.Endpoint);
                                var mtu = Input(direct, "MTU", t.MTU.ToString());
                                direct.Children.Add(Button(
                                    "Сохранить",
                                    () =>
                                    {
                                        int n;
                                        if (!String.IsNullOrWhiteSpace(server.Text) &&
                                            Int32.TryParse(mtu.Text, out n) && n >= 576 && n <= 1500)
                                            Change(s, "edit",
                                                   t.Name + "\\n" + t.Endpoint + " → " + server.Text +
                                                       "\\nMTU " + t.MTU + " → " + n,
                                                   new Dictionary<string, object> { { "ID", t.ID },
                                                                                    { "MTU", n },
                                                                                    { "Endpoint",
                                                                                      server.Text.Trim() } });
                                        else
                                            Error("Проверьте адрес сервера и MTU от 576 до 1500.");
                                    },
                                    true));
                                edit.Children.Add(Button("Отмена", Render));
                                frame.Children.Clear();
                                frame.Children.Add(Scroll(edit));
                            }));
                        if (!String.IsNullOrEmpty(t.DeleteBlock))
                            cell.Children.Add(Text(t.DeleteBlock, 15, gray));
                        else if (!String.IsNullOrEmpty(t.DeleteNotice))
                            cell.Children.Add(Text("При удалении\n" + t.DeleteNotice, 15, ink));
                        var remove = Button("Удалить", () => Change(s, "retire",
                            "Удалить " + t.Name + " (" + t.ID + ")?\n" +
                            (String.IsNullOrEmpty(t.DeleteNotice) ? "" : t.DeleteNotice + "\n") +
                            "Для восстановления потребуется исходный файл.",
                            new Dictionary<string, object> { { "ID", t.ID } }), false, true);
                        remove.IsEnabled = t.DeleteBlock == "" && t.DeleteNotice != null;
                        actions.Children.Add(remove);
                    }
                    foreach (Button b in actions.Children)
                        AutomationProperties.SetName(b, AutomationProperties.GetName(b) + " · " + t.Name + " (" + t.ID + ")");
                    cell.Children.Add(actions);
                }
                main.Children.Add(Card(cell));
            }
        if (view=="overview") OnlineClients(main,clients);
        if (view == "clients")
        {
            main.Children.Add(SectionTitle("Устройства",null,null));
            var diagnostics = Stack();
            if(s.Managed){
                var usage=Text("",15,ink);
                AutomationProperties.SetLiveSetting(usage,AutomationLiveSetting.Polite);
                diagnostics.Children.Add(Button("Сводка трафика роутера",async ()=>{
                    int ticket=epoch;
                    busy=true;
                    Announce(usage,"Чтение статистики…");
                    var reply=await Call(s,"trafficSummary",null);
                    if(ticket!=epoch)return;
                    busy=false;
                    Announce(usage,reply.Error==""?reply.Message:reply.Error);
                }));
                diagnostics.Children.Add(usage);
            }
            if (write && !String.IsNullOrEmpty(a1.Message))
                main.Children.Add(Text(a1.Message, 15, teal, true));
            PolicyGroup(diagnostics,s,a1,clients,write);
            main.Children.Add(new Expander{ Header="Трафик, внешний IP и групповые политики",
                Content=diagnostics, Margin=new Thickness(0,3,0,9) });
            var clientTools = new WrapPanel();
            var connected = Button("В сети · "+clients.Count(c=>c.Active),()=>{});
            var all = Button("Все · "+clients.Length,()=>{});
            var modes = Stack(true);
            modes.Children.Add(connected);
            modes.Children.Add(all);
            clientTools.Children.Add(new Border { Background=soft,CornerRadius=new CornerRadius(10),Child=modes,
                VerticalAlignment=VerticalAlignment.Center, Margin=new Thickness(0,4,12,4) });
            bool onlyOnline = true;
            var searchPanel = Stack();
            searchPanel.Width=272;
            var query = Input(searchPanel, "Поиск по имени, IP, MAC или политике");
            query.Padding = gap(6);
            mapSearch = query;
            AutomationProperties.SetAcceleratorKey(query,"Ctrl+F");
            clientTools.Children.Add(searchPanel);
            main.Children.Add(clientTools);
            var found = Caption("",13,gray);
            found.Margin = new Thickness(0,0,0,8);
            AutomationProperties.SetLiveSetting(found, AutomationLiveSetting.Polite);
            main.Children.Add(found);
            var cards = new Dictionary<Border, Client>();
            foreach (var c in clients.OrderByDescending(c => c.Active))
            {
                var cell = Stack();
                cell.Children.Add(ItemTitle("clients",c.Name,c.IP+"  ·  "+c.Mac+"  ·  "+c.Connection,
                    c.Active ? "В сети" : "Вне сети", c.Active ? teal : gray));
                string currentPolicy = a1.PolicyLabels != null && a1.PolicyLabels.ContainsKey(c.Policy)
                                           ? a1.PolicyLabels[c.Policy]
                                           : c.Policy;
                if (c.AccessOp != "restoreInternet")
                    cell.Children.Add(Text("Текущая политика · " + currentPolicy, 14, teal));
                var deviceActions = Stack();
                InternetControls(cell, deviceActions, s, c, write);
                if(write&&c.CanSchedule){
                    var schedule=Stack();
                    deviceActions.Children.Add(new Expander{Header="Расписание доступа · "+c.Name,Content=schedule,Margin=gap(5)});
                    bool remove=!String.IsNullOrEmpty(c.Window);
                    var time=remove?null:Input(schedule,"Ежедневный доступ по часам роутера · ЧЧ:ММ-ЧЧ:ММ","08:00-21:30");
                    schedule.Children.Add(Button(remove?"Снять расписание · "+c.Window:"Назначить расписание",()=>{
                        string interval=remove?c.Window:time.Text;
                        Change(s,remove?"clearSchedule":"schedule",c.Name+" · "+c.Mac+"\n"+(remove?"Снять расписание "+interval+"?":"Разрешить интернет только в интервале "+interval+" ежедневно по часам роутера?")+"\nСвязь может прерваться. Блокировку IPv6 нужно проверить отдельно.",
                            new Dictionary<string,object>{{"Name",interval},{"Mac",c.Mac},{"ExpectedIP",c.IP}});
                    }));
                }
                RouteCheck(deviceActions, s, c, list);
                if (write && !c.Protected && a1.Policies != null && a1.PolicyLabels != null)
                {
                    var eligible = list.Where(t => c.Active && t.CanCreatePolicy && !t.Protected).ToArray();
                    var labels =
                        a1.Policies.Select(p => a1.PolicyLabels[p])
                            .Concat(eligible.Select(t => "Новая политика · " + (t.ChoiceName ?? t.Name)))
                            .ToList();
                    var currentIndex = Array.IndexOf(a1.Policies, c.Policy);
                    var caption = Text((currentIndex < 0 ? "Выберите выход для " : "Политика для ") + c.Name, 13, gray);
                    deviceActions.Children.Add(caption);
                    var choices = new ComboBox { ItemsSource = labels,
                                                 SelectedIndex = currentIndex,
                                                 MinHeight = 38, Padding = gap(7), Margin = gap(3) };
                    AutomationProperties.SetLabeledBy(choices, caption);
                    var row = new DockPanel();
                    var apply = Button(
                        "Назначить",
                        () =>
                        {
                            int pos = choices.SelectedIndex;
                            if (pos < 0 || pos >= labels.Count)
                                return;
                            if (pos >= a1.Policies.Length)
                            {
                                var t = eligible[pos - a1.Policies.Length];
                                Change(s, "assignVPN",
                                       c.Name + " · " + c.Mac + "\n" + currentPolicy + " → " + labels[pos] +
                                           ("\nДля устройства останется только этот VPN. При его отказе " +
                                            "интернет ") +
                                           ("может пропасть. Туннель получит минимальный приоритет и может " +
                                            "стать резервом ") +
                                           ("общей сети. Проверьте, что это не управляющее устройство или " +
                                            "узел Mesh."),
                                       new Dictionary<string, object> { { "Mac", c.Mac },
                                                                        { "Policy", c.Policy },
                                                                        { "ID", t.ID } });
                                return;
                            }
                            string policy = a1.Policies[pos];
                            if (c.Policy == policy)
                                return;
                            Change(s, "assign",
                                   c.Name + " · " + c.Mac + "\n" + currentPolicy + " → " +
                                       a1.PolicyLabels[policy] +
                                       "\nПроверьте, что это не управляющее устройство или узел Mesh.",
                                   new Dictionary<string, object> { { "Mac", c.Mac }, { "Policy", policy } });
                        });
                    AutomationProperties.SetName(apply, "Назначить политику · " + c.Name);
                    DockIn(row,apply,Dock.Right);
                    row.Children.Add(choices);
                    deviceActions.Children.Add(row);
                }
                if (deviceActions.Children.Count>0) {
                    var manage=new Expander{Header="Доступ, маршрут и политики",Content=deviceActions,Margin=gap(3)};
                    AutomationProperties.SetName(manage,"Доступ, маршрут и политики · "+c.Name+" · "+c.Mac);
                    cell.Children.Add(manage);
                }
                var box = Card(cell);
                cards.Add(box, c);
                main.Children.Add(box);
            }
            Action filter = () =>
            {
                int count = 0;
                foreach (var pair in cards)
                {
                    var c = pair.Value;
                    string label = a1.PolicyLabels != null && a1.PolicyLabels.ContainsKey(c.Policy)
                                       ? a1.PolicyLabels[c.Policy]
                                       : "";
                    bool show = ClientTools.Matches(query.Text, onlyOnline, c.Active,
                                                    String.Join(" ", c.Name, c.IP, c.Mac, c.Policy, label));
                    pair.Key.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
                    if (show)
                        count++;
                }
                Announce(found, count == 0 ? "Нет подходящих устройств"
                                           : "Показано " + count + " из " + clients.Length);
            };
            query.TextChanged += (_, e) => filter();
            Action<bool> choose = live => {
                onlyOnline=live;
                Selected(connected,live);
                Selected(all,!live);
                filter();
            };
            connected.Click += (_,e)=>choose(true);
            all.Click += (_,e)=>choose(false);
            choose(true);
        }
    }
    static void Announce(TextBlock status, string message)
    {
        status.Text = message;
        if (AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged))
            UIElementAutomationPeer.FromElement(status)?.RaiseAutomationEvent(
                AutomationEvents.LiveRegionChanged);
    }
    TextBlock Status(StackPanel panel)
    {
        var status = Text("", 14, ink);
        AutomationProperties.SetLiveSetting(status, AutomationLiveSetting.Polite);
        panel.Children.Add(status);
        status.Visibility = Visibility.Collapsed;
        return status;
    }
    static string FetchRegion(string ip)
    {
        if (!ClientTools.PublicIP(ip))
            throw new InvalidDataException();
        var req = System.Net.WebRequest.CreateHttp("https://ipwho.is/" + ip +
                                                   "?lang=ru&fields=ip,success,country,region,city");
        req.AllowAutoRedirect = false;
        req.UseDefaultCredentials = false;
        req.Timeout = req.ReadWriteTimeout = 6000;
        req.CachePolicy =
            new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
        using (var response = (System.Net.HttpWebResponse)req.GetResponse()) using (
            var reader = new BinaryReader(response.GetResponseStream()))
        {
            if (response.StatusCode != System.Net.HttpStatusCode.OK || response.ContentLength > 16384)
                throw new InvalidDataException();
            var raw = reader.ReadBytes(16385);
            if (raw.Length > 16384)
                throw new InvalidDataException();
            var r = Storage.Json().Deserialize<LocationResult>(new UTF8Encoding(false, true).GetString(raw));
            return ClientTools.Region(ip, r.ip, r.success, r.city, r.region, r.country);
        }
    }
    void RegionButton(StackPanel panel, Tunnel t)
    {
        string ip = t.ServerIPv4;
        if (!ClientTools.PublicIP(ip) || !t.Enabled || !t.Active || t.Protected)
            return;
        panel.Children.Add(Text("IPv4 узла подключения · " + ip, 15, ink, true));
        panel.Children.Add(Text("При каскаде показан промежуточный узел. По нажатию ipwho.is получит адрес узла и увидит внешний IP этого ПК. " +
                                    "Регион определяется приблизительно.",
                                13, gray));
        var status = Status(panel);
        var action =
            Button("Проверить регион узла", async () =>
                                               {
                                                   if (busy)
                                                       return;
                                                   int ticket = epoch;
                                                   busy = true;
                                                   status.Visibility = Visibility.Visible;
                                                   Announce(status, "Запрашиваю регион…");
                                                   string value;
                                                   try
                                                   {
                                                       value = await Task.Run(() => FetchRegion(ip));
                                                   }
                                                   catch
                                                   {
                                                       value = "Регион недоступен. Повторите запрос позже.";
                                                   }
                                                   if (ticket != epoch)
                                                       return;
                                                   busy = false;
                                                   Announce(status, value);
                                               });
        AutomationProperties.SetName(action, "Проверить регион узла " + ip + " через ipwho.is");
        panel.Children.Insert(panel.Children.IndexOf(status), action);
    }
    void RouteCheck(StackPanel panel, Site site, Client c, Tunnel[] links)
    {
        if (!c.CanInspect || !site.Managed || !ClientTools.PrivateIP(c.IP))
            return;
        var status = Status(panel);
        var result = Stack();
        var action =
            Button("Проверить маршрут",
                   async () =>
                   {
                       if (busy || sites == null)
                           return;
                       int ticket = epoch;
                       busy = true;
                       result.Children.Clear();
                       status.Visibility = Visibility.Visible;
                       Announce(status, "Проверяю IPv4-соединения…");
                       var reply = await Call(site, "route",
                                              new Dictionary<string, object> { { "Mac", c.Mac },
                                                                               { "ExpectedIP", c.IP }, { "ID",c.ExpectedExit },
                                                                               { "Policy", c.Policy } });
                       if (ticket != epoch)
                           return;
                       busy = false;
                       var r = reply.Route;
                       if (!String.IsNullOrEmpty(reply.Error) || r == null)
                       {
                           Announce(status, !String.IsNullOrEmpty(reply.Error)
                                                ? reply.Error
                                                : "Нет данных. Обновите список устройств.");
                           return;
                       }
                       var lines = new List<string> { "Внешние IPv4-соединения · " + r.Total + "   ·   " +
                                                      DateTime.Now.ToString("HH:mm:ss") };
                       if(!String.IsNullOrEmpty(r.Notice))lines.Add(r.Notice);
                       if (r.Total == 0)
                           lines.Add("Откройте сайт на устройстве и повторите проверку.");
                       foreach (var p in r.Paths ?? new PathStat[0])
                       {
                           string label = String.IsNullOrEmpty(p.Name) ? p.ID : p.Name;
                           lines.Add(ClientTools.RouteLine(label == p.ID ? p.ID : label + " (" + p.ID + ")",
                                                           p.Count, p.Replies));
                           var match =
                               links.FirstOrDefault(t => t.ID == p.ID && t.Name == label && t.IP == p.Local);
                           if (match != null)
                               RegionButton(result, match);
                       }
                       if (r.Unknown > 0)
                           lines.Add("Выход не определён для " + r.Unknown + " соединений.");
                       lines.Add("Снимок NAT за один момент. IPv6 и внешний IP устройства не проверялись.");
                       Announce(status, String.Join("\n", lines));
                   });
        AutomationProperties.SetName(action, "Проверить маршрут · " + c.Name + " · " + c.Mac);
        panel.Children.Insert(panel.Children.IndexOf(status), action);
        panel.Children.Add(result);
    }
    static string Choose() => Choose(out _);
    static string Choose(out string label, bool management = false)
    {
        label = "";
        var pick =
            new OpenFileDialog { Filter = management ? "Профиль управления (*.conf)|*.conf" : "Конфигурации|*.uu;*.conf;*.vpn;*.bin;*.json;*.txt|Все файлы|*.*",
                                 Multiselect = false };
        if (pick.ShowDialog() != true)
            return null;
        label = ClientTools.FileLabel(pick.SafeFileName);
        using (var f = File.OpenRead(pick.FileName))
        {
            if (f.Length > 524288)
                throw new IOException();
            byte[] raw = new BinaryReader(f).ReadBytes((int)f.Length);
            try
            {
                return new UTF8Encoding(false, true).GetString(raw);
            }
            catch (DecoderFallbackException)
            {
                if (management) throw new InvalidDataException();
                return "vpn://" +
                       Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            }
            finally { Array.Clear(raw, 0, raw.Length); }
        }
    }
    void CascadeOption(StackPanel panel, StackPanel direct, string from, Action<string,string> apply)
    {
        var use = Toggle(panel, "Каскад Amnezia", false);
        var details = Stack();
        details.Visibility = Visibility.Collapsed;
        panel.Children.Add(details);
        panel.Children.Add(direct);
        const string hint = "В кабинете Amnezia Cloud Hosting дождитесь статуса «Активен». Вставьте строку UDP целиком или адрес VPN и порт слева от стрелки. Строка SSH не подходит.";
        details.Children.Add(Text(hint, 14, gray));
        var socket = Input(details, "Адрес VPN и UDP-порт Каскада · обязательно");
        AutomationProperties.SetHelpText(socket,hint);
        AutomationProperties.SetIsRequiredForForm(socket,true);
        var issue = Status(details);
        socket.TextChanged += (_,e) => {
            issue.Visibility = Visibility.Collapsed;
            issue.Text = "";
            AutomationProperties.SetHelpText(socket,hint);
        };
        use.Checked += (_,e) => {
            direct.Visibility = Visibility.Collapsed;
            details.Visibility = Visibility.Visible;
            socket.Focus();
        };
        use.Unchecked += (_,e) => {
            details.Visibility = Visibility.Collapsed;
            direct.Visibility = Visibility.Visible;
        };
        details.Children.Add(Button("Проверить каскад…", async () => {
            if (busy) return;
            var ticket = epoch;
            string raw = socket.Text;
            busy = true;
            var result = await Call(null, "previewCascade", new Dictionary<string,object> {
                {"Endpoint",from}, {"Cascade",raw}});
            if (ticket != epoch) return;
            busy = false;
            if (!socket.IsVisible || use.IsChecked != true || socket.Text != raw) return;
            if (!String.IsNullOrEmpty(result.Error) || String.IsNullOrEmpty(result.Message))
            {
                string reason = String.IsNullOrEmpty(result.Error) ? "Не удалось проверить строку UDP." : result.Error;
                AutomationProperties.SetHelpText(socket,reason);
                issue.Visibility = Visibility.Visible;
                Announce(issue,reason);
                socket.Focus();
                return;
            }
            apply(raw,result.Message);
        },true));
    }
    async void Import(Site s)
    {
        var ticket = epoch;
        string file;
        try
        {
            file = Choose();
        }
        catch
        {
            Error("Не удалось прочитать файл до 512 КБ.");
            return;
        }
        if (file == null || ticket != epoch)
            return;
        busy = true;
        Render();
        var reply = await Call(null, "preview", new Dictionary<string, object> { { "File", file } });
        if (ticket != epoch)
            return;
        busy = false;
        Render();
        if (!String.IsNullOrEmpty(reply.Error))
        {
            Error(reply.Error);
            return;
        }
        var p = Stack();
        p.Margin = gap(24);
        if (s == null)
        {
            p.Children.Add(Text("Локальная проверка файла", 22, ink, true));
            p.Children.Add(Text(reply.Message, 15));
            p.Children.Add(Text("Настройки не отправлялись на роутер.", 14, teal));
            p.Children.Add(Button("Готово", Render, true));
            frame.Children.Clear();
            frame.Children.Add(Scroll(p));
            return;
        }
        p.Children.Add(Text("Новый туннель · " + s.Name, 22, ink, true));
        p.Children.Add(Text(reply.Message, 15));
        var name = Input(p, "Имя без пробелов, до 31 знака");
        name.MaxLength = 31;
        var direct = Stack();
        if (!String.IsNullOrEmpty(reply.CascadeFrom))
            CascadeOption(p,direct,reply.CascadeFrom,(raw,route) => Change(s,"create",
                "Создать выключенным · "+name.Text+"?\n"+reply.Message+"\n"+route,
                new Dictionary<string,object> {{"File",file},{"Name",name.Text},
                    {"Endpoint",reply.CascadeFrom},{"Cascade",raw}}));
        else p.Children.Add(direct);
        direct.Children.Add(
            Button("Создать выключенным",
                   () => Change(s, "create", "Создать " + name.Text + "?\n" + reply.Message,
                                new Dictionary<string, object> { { "File", file }, { "Name", name.Text } }),
                   true));
        p.Children.Add(Button("Отмена", Render));
        activePage = null;
        mapSearch = null;
        frame.Children.Clear();
        frame.Children.Add(Scroll(p));
    }
    void InternetControls(StackPanel panel, StackPanel actions, Site s, Client c, bool write)
    {
        string warning = s.Reading?.IPv6?.Warning ?? "Блокировка IPv6 не проверена.";
        if (c.IPv6Global)
            panel.Children.Add(Text("Глобальный IPv6-адрес", 15, ink, true));
        if (c.AccessOp == "restoreInternet")
            panel.Children.Add(Text(warning, 15, gray));
        if (!String.IsNullOrEmpty(c.Internet))
            panel.Children.Add(Text(c.Internet, 14, c.AccessOp == "restoreInternet" ? warn : gray));
        bool block = c.AccessOp == "blockInternet";
        if (!write || (!block && c.AccessOp != "restoreInternet") ||
            String.IsNullOrEmpty(c.AccessReceipt) || String.IsNullOrEmpty(c.AccessPolicy))
            return;
        string title = block ? "Запретить интернет" : "Восстановить доступ";
        var button = Button(title, () =>
        {
            string note = block
                ? "Запретить интернет этому устройству и сохранить политику «" + c.AccessPolicy +
                  "» на этом ПК. Локальная сеть останется доступна. Убедитесь, что это не управляющее устройство или узел Mesh."
                : "Снять запрет и вернуть исходную политику «" + c.AccessPolicy +
                  "». Если выход недоступен, интернет может не заработать.";
            if (block)
                note += "\n\n" + warning + " Мобильная сеть работает вне роутера.";
            Change(s, c.AccessOp, c.Name + " · " + c.Mac + "\n" + note,
                   new Dictionary<string, object> {{"Mac", c.Mac}, {"ExpectedIP", c.IP}}, c.AccessReceipt);
        }, danger: block);
        AutomationProperties.SetName(button, title + " · " + c.Name + " · " + c.Mac);
        actions.Children.Add(button);
    }
    void PrepareInternet(Site s, string op, string mac, string receipt)
    {
        if (!s.Managed || String.IsNullOrEmpty(receipt) || s.AccessRecords == null)
            throw new InvalidOperationException();
        string prior;
        if (s.AccessRecords.TryGetValue(mac, out prior) && prior != receipt)
            throw new InvalidOperationException();
        if (op == "blockInternet")
        {
            s.AccessRecords[mac] = receipt;
            Storage.Put("profiles", sites);
        }
        // Verify the encrypted on-disk copy before the helper can start.
        var saved = Storage.Get<List<Site>>("profiles").Single(x => x.Host == s.Host && x.Pin == s.Pin);
        if (saved.AccessRecords[mac] != receipt || s.AccessRecords[mac] != receipt)
            throw new IOException();
    }
    async void Change(Site s, string op, string text, Dictionary<string, object> args, string receipt = null)
    {
        int before = epoch;
        if (busy || sites == null ||
            !Confirm(s.Name + "\n" + text +
                     (op=="recoverVPN"?"\nБез сохранения конфигурации.":"\nБудет сохранена текущая конфигурация роутера. Завершите другие изменения перед " +
                      "подтверждением.")) ||
            sites == null || epoch != before)
            return;
        var ticket = epoch;
        string mac = null;
        if (op == "blockInternet" || op == "restoreInternet")
        {
            try
            {
                mac = (string)args["Mac"];
                PrepareInternet(s, op, mac, receipt);
            }
            catch
            {
                Error("Не удалось подтвердить сохранение исходной политики. Команда не отправлена.");
                return;
            }
        }
        args["Revision"] = s.Reading.Revision;
        args["Confirm"] = true;
        busy = true;
        Render();
        var reply = await Call(s, op, args);
        if (ticket != epoch)
            return;
        busy = false;
        if (reply.Error == "" && !String.IsNullOrEmpty(reply.CascadeSavedKey) && args.ContainsKey("Cascade"))
        {
            if (s.Cascades == null) s.Cascades = new Dictionary<string,string>();
            s.Cascades[reply.CascadeSavedKey] = (string)args["Endpoint"];
        }
        if (op == "restoreInternet" && reply.Error == "" && !String.IsNullOrEmpty(reply.Revision))
            s.AccessRecords.Remove(mac);
        Result(s, reply);
        SaveSnapshots();
        Render();
        if (!String.IsNullOrEmpty(reply.Error))
            Error(reply.Error);
    }
    CheckBox Toggle(StackPanel p, string label, bool initial)
    {
        var b = new CheckBox { Content = label, IsChecked = initial, FontSize = 15, Margin = gap(5),
                               MinHeight = 30 };
        p.Children.Add(b);
        return b;
    }
    ComboBox PlanChoice(StackPanel p, string name, int initial, string[] labels, string[] guides)
    {
        var caption = Text(name, 13, gray);
        p.Children.Add(caption);
        var box =
            new ComboBox { ItemsSource = labels, SelectedIndex = initial, Padding = gap(7), Margin = gap(3) };
        AutomationProperties.SetLabeledBy(box, caption);
        p.Children.Add(box);
        var help = Status(p);
        help.Visibility = Visibility.Visible;
        help.Text = guides[initial];
        box.SelectionChanged += (sender, e) =>
        {
            if (box.SelectedIndex >= 0)
                Announce(help, guides[box.SelectedIndex]);
        };
        return box;
    }
    void Plan(StackPanel p, Site prev, TextBox title, TextBox host, TextBox ip, CheckBox behind, ManagementSetup setup, Site seed=null)
    {
        var plan = Stack();
        p.Children.Add(new Expander { Header = "Мастер подключения · план без входа", Content = plan,
                                      Margin = gap(6), IsExpanded = setup == null && (prev != null || seed!=null) });
        var first = PlanChoice(
            plan, "Первый доступ", setup != null ? 2 : prev?.First ?? 0,
            new[] { "Я на объекте", "Помощник на месте", "Удалённый доступ" },
            new[] {
                "В сети роутера проверьте его модель, имя HTTPS и локальный адрес.",
                "Попросите помощника проверить компоненты в локальной панели. Не пересылайте секреты.",
                "Используйте доверенный компьютер объекта или действующий VPN. Публичный вход не нужен."
            });
        var hub = PlanChoice(
            plan, "Постоянный канал", setup != null ? 0 : seed?.Hub ?? prev?.Hub ?? 0,
            new[] { "Свой VPS", "Keenetic с публичным IP", "ZeroTier", "Уже есть VPN" },
            new[] { "Добавьте роутер и ПК как отдельных клиентов. Разрешите ПК только HTTPS к панели.",
                    "Подготовьте центральный сервер WireGuard и отдельный профиль ПК.",
                    "Настройте ZeroTier отдельно. Доступ через частную сеть даёт только просмотр.",
                    "Укажите частный адрес роутера. Для записи выберите отдельный профиль управления." });
        var client = Input(plan, "Адрес ПК в VPN", setup?.Client ?? seed?.ClientIP ?? prev?.ClientIP ?? "");
        var endpoint = Input(plan, "Адрес сервера VPN", setup?.Server ?? seed?.HubHost ?? prev?.HubHost ?? "");
        var port = Input(plan, "Порт UDP", setup?.Port ?? seed?.HubPort ?? prev?.HubPort ?? "51820");
        if (setup != null)
        {
            client.IsReadOnly = endpoint.IsReadOnly = port.IsReadOnly = true;
            first.IsEnabled = hub.IsEnabled = false;
        }
        plan.Children.Add(Text("Достаточно названия. План сохраняет адреса и выбранный способ связи без " +
                               "паролей, ключей и сетевых запросов.",
                               13, gray));
        plan.Children.Add(Button("Сохранить план",
                                 () =>
                                 {
                                     var draft = new Site { Name = title.Text.Trim(),
                                                            Host = host.Text.Trim().ToLowerInvariant(),
                                                            Router = ip.Text.Trim(),
                                                            Upstream = behind.IsChecked == true,
                                                            Draft = true,
                                                            First = first.SelectedIndex,
                                                            Hub = hub.SelectedIndex,
                                                            ClientIP = client.Text.Trim(),
                                                            HubHost = endpoint.Text.Trim().ToLowerInvariant(),
                                                            HubPort = port.Text.Trim() };
                                     if (prev!=null){draft.Place=prev.Place;draft.Inventory=prev.Inventory;}
                                     if (draft.Name.Length == 0 ||
                                         !ClientTools.PlanValid(draft.Host, draft.Router, draft.ClientIP,
                                                                draft.HubHost, draft.HubPort))
                                     {
                                         Error("Проверьте название, адреса и порт плана.");
                                         return;
                                     }
                                     var next = new List<Site>(sites);
                                     if (prev == null)
                                         next.Add(draft);
                                     else
                                         next[next.IndexOf(prev)] = draft;
                                     try
                                     {
                                         Storage.Put("profiles", next);
                                     }
                                     catch
                                     {
                                         Error("Не удалось сохранить план.");
                                         return;
                                     }
                                     sites = next;
                                     index = sites.IndexOf(draft);
                                     view = "overview";
                                     Render();
                                 }));
    }
    void Editor(Site prev, ManagementSetup setup = null, string selectedConfig = null, string fileLabel = null, bool? remember = null, bool pickedAWG = false, int choice=-1, Site planSeed=null)
    {
        if (busy) return;
        var ticket = epoch;
        var p = Stack();
        p.MaxWidth = 580;
        p.Margin = gap(22);
        bool pending = prev == null || prev.Draft;
        bool picked = setup != null;
        bool known = picked && setup.Recognized;
        bool previousLAN = prev != null && !prev.Draft && !prev.UseAmnezia && String.IsNullOrEmpty(prev.Management);
        int start = choice>=0 ? (choice>=3 ? 1 : choice) : picked ? (pickedAWG ? 2 : 1) : previousLAN ? 0 : prev?.EditorRoute ?? 1;
        string config = picked && !pickedAWG ? selectedConfig : prev?.Management ?? "";
        string awg = pickedAWG ? selectedConfig : prev?.Amnezia ?? "";
        string mgmtAddress = picked && !pickedAWG ? setup.Router : planSeed?.Router ?? prev?.Router ?? "";
        string awgAddress = pickedAWG ? setup.Router : prev?.AmneziaRouter ?? "";
        if(choice>=0)p.Children.Add(Text("3 из 3  ·  "+SetupNames[choice],15,teal,true));
        var heading = Text(prev == null ? "Добавить объект" : "Профиль · " + prev.Name, 24, ink, true);
        p.Children.Add(heading);
        if(prev?.HubActive == true) p.Children.Add(Text("Сейчас используется DomSet Hub. Если сохранить форму, основным станет выбранный ниже способ. Профиль Hub останется на устройстве.",14,gray));
        var route = PlanChoice(p,"Способ подключения", start,
            new[]{"Локально","VPN управления","AmneziaWG"},
            new[]{"Частный IPv4 панели. Доступен только просмотр.",
                  "Отдельный VPN управления для этого ПК.",
                  "Отдельный профиль AmneziaWG для этого ПК с маршрутом к панели /32."});
        bool IsLocal() => route.SelectedIndex == 0;
        bool IsAwg() => route.SelectedIndex == 2;
        string Active() => IsLocal() ? "" : IsAwg() ? awg : config;
        var fileBox = Stack();
        p.Children.Add(Card(fileBox));
        var chooseSlot = Stack();
        fileBox.Children.Add(chooseSlot);
        string selectedLabel = picked ? "Выбран файл · " + fileLabel :
            config.Length == 0 ? "Служебный профиль не выбран" : "Сохранённый профиль VPN";
        var selectedFile = Text(selectedLabel, 14, teal, true);
        AutomationProperties.SetLiveSetting(selectedFile, AutomationLiveSetting.Polite);
        fileBox.Children.Add(selectedFile);
        var fields = Stack();
        var name = Input(fields, "Название", picked ? setup.DisplayName(prev) : prev?.Name ?? "");
        var host = Input(fields, "Имя HTTPS-сертификата без https://", picked ? setup.DisplayHost(prev) : prev?.Host ?? "");
        var addressFields=Stack();
        fields.Children.Add(addressFields);
        var ip = Input(addressFields, "IPv4 панели в VPN", IsAwg() ? awgAddress : mgmtAddress);
        host.IsReadOnly = !pending || known;
        ip.IsReadOnly = !String.IsNullOrEmpty(Active());
        var behind = Toggle(fields, "За роутером провайдера", prev?.Upstream ?? (known && setup.Upstream));
        if (pending) Plan(fields, prev, name, host, ip, behind, setup,planSeed);
        var details = new Expander { Header = "Параметры подключения", Content = fields,
            Margin = gap(5), IsExpanded = !known };
        var selectedHint=Stack();
        fileBox.Children.Add(selectedHint);
        if (known)
            selectedHint.Children.Add(Text(name.Text + "  ·  " + host.Text + "\nПанель " + setup.Router +
                "  ·  ПК " + setup.Client + "\nНажмите «Проверить HTTPS» для входа.", 15, ink, true));
        else if (picked)
            selectedHint.Children.Add(Text("Сетевые параметры прочитаны. Имя HTTPS не распознано. " +
                "Сверьте его с доверенным планом или START.txt и укажите название объекта.", 14, warn));
        else if (pending)
            selectedHint.Children.Add(Text("Выберите .conf для этого ПК. Сначала приложение проверит файл без подключения к сети.",14,gray));
        p.Children.Add(details);
        var lan=Stack();
        p.Children.Add(lan);
        var localIP=Input(lan,"Локальный IPv4 панели",
            previousLAN && String.IsNullOrEmpty(prev.LocalIP) ? prev.Router : prev?.LocalIP ?? "");
        var probeBox=Stack();
        p.Children.Add(probeBox);
        var loginBox=Stack();
        p.Children.Add(loginBox);
        var auto = Toggle(p, "Сохранить данные для автовхода", remember ?? (prev?.Manual != true));
        bool savedLogin = !String.IsNullOrEmpty(prev?.User);
        var account = new CheckBox { Content = "Войти по логину и паролю роутера", Margin = gap(5),
                                     FontSize = 15, MinHeight = 32, IsChecked = pending || savedLogin };
        loginBox.Children.Add(account);
        var byToken = Stack();
        var byLogin = Stack();
        loginBox.Children.Add(byToken);
        loginBox.Children.Add(byLogin);
        var tok = Secret(byToken,
                         String.IsNullOrEmpty(prev?.Token) ? "Токен доступа"
                                                           : "Новый токен · пустое поле сохраняет прежний",
                         4096);
        var legacy = Toggle(byLogin, "Использовать NDW2 для этого роутера", prev?.ExplicitNDW2 == true);
        const string loginHelp = "Без галочки протокол выбирается автоматически. NDW2 доступен, только если его предлагает роутер.";
        AutomationProperties.SetHelpText(legacy, loginHelp);
        byLogin.Children.Add(Text(loginHelp, 13, gray));
        var user = Input(byLogin, "Логин", prev?.User ?? "");
        AutomationProperties.SetIsRequiredForForm(user, true);
        user.MaxLength = 128;
        var password = Secret(
            byLogin,
            (!String.IsNullOrEmpty(prev?.Digest) || !String.IsNullOrEmpty(prev?.V4Key)) ? "Пароль · оставьте пустым для прежнего входа" : "Пароль",
            512);
        AutomationProperties.SetIsRequiredForForm(password, pending);
        Action mode = () =>
        {
            byToken.Visibility = account.IsChecked == true ? Visibility.Collapsed : Visibility.Visible;
            byLogin.Visibility = account.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            tok.Clear();
            password.Clear();
        };
        mode();
        account.Checked += (_, e) => mode();
        account.Unchecked += (_, e) => mode();
        legacy.Checked += (_,e)=>password.Clear();
        legacy.Unchecked += (_,e)=>password.Clear();
        var info = Status(p);
        info.Visibility=Visibility.Visible;
        var validFor=new Stopwatch();
        string verifiedPin=null;
        bool saved = prev?.Enrolled==true && !String.IsNullOrEmpty(prev.Pin) && !String.IsNullOrEmpty(prev.Model);
        Button save=null,probe=null;
        void ResetCheck() {
            tok.Clear();password.Clear();validFor.Reset();verifiedPin=null;
            info.Text="";
            loginBox.Visibility=Visibility.Collapsed;
            if (save!=null) {
                save.Visibility=saved ? Visibility.Visible : Visibility.Collapsed;
                save.Content=saved ? "Проверить и использовать сохранённый вход" : "Проверить и сохранить";
                AutomationProperties.SetName(save,save.Content.ToString());
            }
        }
        string PathIssue() {
            if (route.SelectedIndex<0) return "Выберите способ подключения.";
            if (IsAwg() && String.IsNullOrEmpty(awg)) return "Выберите отдельный файл AmneziaWG для этого ПК.";
            var message=ClientTools.ProfileIssue(IsLocal(),Active(),localIP.Text.Trim());
            if(message.Length!=0)return message;
            if (!IsLocal() && !ClientTools.PrivateIP(ip.Text.Trim())) return "Проверьте адрес панели в профиле.";
            if (picked && IsAwg()==pickedAWG && !IsLocal() && !setup.Matches(host.Text.Trim(),ip.Text.Trim()))
                return "Адрес панели изменился. Выберите профиль ещё раз.";
            return "";
        }
        probe=Button("Проверить HTTPS",async ()=>{
            if(ticket!=epoch||busy)return;
            ResetCheck();
            string issue=PathIssue();
            if(issue.Length!=0){Announce(info,issue);return;}
            if(string.IsNullOrWhiteSpace(host.Text)) {details.IsExpanded=true;host.Focus();Announce(info,"Укажите имя HTTPS-сертификата.");return;}
            var trial=new Site {Host=host.Text.Trim().ToLowerInvariant(), Pin=prev?.Pin,
                Router=ip.Text.Trim(),LocalMode=IsLocal(),LocalIP=localIP.Text.Trim(),Management=Active()};
            busy=true;p.IsEnabled=false;
            Announce(info,"Проверяю сертификат панели без данных входа…");
            var reply=await Call(trial,"probePanel",null);
            if(ticket!=epoch)return;
            busy=false;p.IsEnabled=true;
            if(!String.IsNullOrEmpty(reply.Error) || String.IsNullOrEmpty(reply.Pin) ||
                (!String.IsNullOrEmpty(prev?.Pin) && prev.Pin!=reply.Pin)) {
                Announce(info,!String.IsNullOrEmpty(reply.Error)?reply.Error:"Сертификат не подтверждён.");
                return;
            }
            verifiedPin=reply.Pin;validFor.Restart();
            loginBox.Visibility=Visibility.Visible;
            save.Visibility=Visibility.Visible;
            save.Content="Проверить и сохранить";
            AutomationProperties.SetName(save,"Проверить и сохранить");
            Announce(info,"Сертификат HTTPS проверен. Введите данные в течение пяти минут.");
            if(account.IsChecked!=true)tok.Focus();else if(user.Text.Length==0)user.Focus();else password.Focus();
        });
        probeBox.Children.Add(probe);
        host.TextChanged+=(_,e)=>ResetCheck();
        localIP.TextChanged+=(_,e)=>ResetCheck();
        ip.TextChanged+=(_,e)=>ResetCheck();
        var fileStatus = Status(fileBox);
        fileStatus.Visibility = Visibility.Visible;
        Button picker = null;
        picker = Button("Выбрать служебный .conf для этого ПК", async () =>
        {
            if (busy || ticket != epoch) return;
            string data, label;
            try { data = Choose(out label, true); }
            catch { Announce(fileStatus, "Ошибка чтения. Выберите файл .conf до 512 КБ в формате UTF-8."); return; }
            if (data == null || ticket != epoch) return;
            if (String.IsNullOrWhiteSpace(data)) { Announce(fileStatus, "Ошибка. Файл пуст. Выберите другой .conf."); return; }
            busy = true;
            p.IsEnabled = false;
            Announce(fileStatus, "Проверка служебного профиля…");
            var request = new Dictionary<string, object> { ["File"] = data };
            var result = await Call(null, "inspectManagement", request);
            request.Clear();
            if (ticket != epoch) return;
            busy = false;
            p.IsEnabled = true;
            Site target = prev;
            string issue = result.Error;
            if(String.IsNullOrEmpty(issue) && planSeed!=null && result.Setup!=null &&
               (result.Setup.Router!=planSeed.Router || result.Setup.Server!=planSeed.HubHost || result.Setup.Port!=planSeed.HubPort))
                issue="Узел или адрес панели отличается от проверенного плана.";
            if (String.IsNullOrEmpty(issue))
                issue = result.Setup == null ? "Нет данных профиля." : result.Setup.Bind(sites, prev, out target, IsAwg());
            if (!String.IsNullOrEmpty(issue))
            {
                Announce(fileStatus, "Ошибка. " + issue + " Выбор не изменён.");
                AutomationProperties.SetHelpText(picker, fileStatus.Text);
                picker.Focus();
                return;
            }
            // Recreate the form so no typed password, token or stale endpoint follows a new selection.
            tok.Clear();
            password.Clear();
            Editor(target, result.Setup, data, label, auto.IsChecked, IsAwg(),planSeed:planSeed);
        }, !picked);
        AutomationProperties.SetLabeledBy(fileStatus, picker);
        AutomationProperties.SetHelpText(picker, "Проверить профиль управления без подключения к сети.");
        chooseSlot.Children.Add(picker);
        void RouteChanged() {
            ResetCheck();
            fileStatus.Text="";
            addressFields.Visibility=IsLocal()?Visibility.Collapsed:Visibility.Visible;
            ip.Text=IsAwg() ? awgAddress : mgmtAddress;
            ip.IsReadOnly=!String.IsNullOrEmpty(Active()) || IsLocal();
            lan.Visibility=IsLocal()?Visibility.Visible:Visibility.Collapsed;
            fileBox.Visibility=IsLocal()?Visibility.Collapsed:Visibility.Visible;
            bool current=picked && IsAwg()==pickedAWG;
            selectedHint.Visibility=!picked||current ? Visibility.Visible:Visibility.Collapsed;
            picker.Content=IsAwg()?"Выбрать .conf AmneziaWG":"Выбрать служебный .conf для этого ПК";
            AutomationProperties.SetName(picker,picker.Content.ToString());
            Announce(selectedFile,current ? selectedLabel : Active().Length==0 ? "Профиль не выбран" :
                IsAwg() ? "Сохранённый профиль AmneziaWG" : "Сохранённый профиль VPN управления");
            if(!known || !current)details.IsExpanded=true;
        }
        route.SelectionChanged+=(_,e)=>RouteChanged();
        save = Button(
            "Проверить и сохранить",
            async () =>
            {
                if (busy || ticket != epoch)
                    return;
                var issue=PathIssue();
                if (issue.Length>0){Announce(info,issue);return;}
                bool useSaved=verifiedPin==null && saved;
                if(!useSaved && (verifiedPin==null || !validFor.IsRunning || validFor.Elapsed>=TimeSpan.FromMinutes(5))) {
                    ResetCheck();Announce(info,"Повторите проверку HTTPS.");return;
                }
                if(useSaved) {
                    account.IsChecked=savedLogin;
                    legacy.IsChecked=prev.ExplicitNDW2;
                    user.Text=prev.User??"";
                    tok.Clear();password.Clear();
                }
                bool login = account.IsChecked == true;
                bool onlyNDW2 = login && legacy.IsChecked == true;
                string username = login ? user.Text.Trim() : "";
                bool newPassword = login && password.SecurePassword.Length > 0;
                bool reuse = login && savedLogin && !newPassword && username == prev.User &&
                             onlyNDW2 == prev.ExplicitNDW2 && (!onlyNDW2 || String.IsNullOrEmpty(prev.V4Key)) &&
                             (!String.IsNullOrEmpty(prev.V4Key) || (!String.IsNullOrEmpty(prev.Digest) && !String.IsNullOrEmpty(prev.Realm)));
                var s = new Site { Name = name.Text.Trim(),
                                   Host = host.Text.Trim().ToLowerInvariant(),
                                   Router = IsLocal() || IsAwg() ? prev?.Router ?? "" : ip.Text.Trim(),
                                   AmneziaRouter = IsAwg() ? ip.Text.Trim() : prev?.AmneziaRouter,
                                   Amnezia = IsAwg() ? awg : prev?.Amnezia,
                                   UseAmnezia = IsAwg(),
                                   HubClient = prev?.HubClient, HubAddress = prev?.HubAddress,
                                   PreferHub = false,
                                   Manual = auto.IsChecked != true,
                                   Upstream = behind.IsChecked == true,
                                   LocalIP = IsLocal() ? localIP.Text.Trim() : prev?.LocalIP,
                                   LocalMode = IsLocal(),
                                   Token = login                ? ""
                                           : tok.Password == "" ? prev?.Token
                                                                : tok.Password.Trim(),
                                   User = username,
                                   ExplicitNDW2 = onlyNDW2,
                                   Realm = reuse ? prev.Realm : "",
                                   Digest = reuse ? prev.Digest : "",
                                   V4Key = reuse ? prev.V4Key : "",
                                   Management = IsLocal() || IsAwg() ? prev?.Management : config,
                                   ClientIP = !IsLocal() && !IsAwg() && !pickedAWG ? setup?.Client ?? prev?.ClientIP : prev?.ClientIP,
                                   HubHost = !IsLocal() && !IsAwg() && !pickedAWG ? setup?.Server ?? prev?.HubHost : prev?.HubHost,
                                   HubPort = !IsLocal() && !IsAwg() && !pickedAWG ? setup?.Port ?? prev?.HubPort : prev?.HubPort,
                                   First = picked && !IsLocal() && !IsAwg() && !pickedAWG ? 2 : prev?.First ?? 0,
                                   Hub = picked && !IsLocal() && !IsAwg() && !pickedAWG ? planSeed?.Hub ?? prev?.Hub ?? 0 : prev?.Hub ?? 0,
                                   Cascades = prev?.Cascades ?? new Dictionary<string, string>(),
                                   AccessRecords = prev?.AccessRecords ?? new Dictionary<string, string>(),
                                   Pin = verifiedPin ?? prev?.Pin,
                                   Model = prev?.Model };
                if(!String.IsNullOrEmpty(prev?.HubClient) && (s.Host!=prev.Host || s.Pin!=prev.Pin)){
                    Error("Сначала отключите и удалите локальный профиль DomSet Hub, чтобы изменить привязку панели.");return;
                }
                void invalid(Control input, string message)
                {
                    var explanation = "Ошибка. " + message;
                    Announce(info, explanation);
                    AutomationProperties.SetHelpText(input, explanation);
                    input.Focus();
                    input.BringIntoView();
                }
                if (s.Name.Length == 0 || String.IsNullOrEmpty(s.Host) ||
                    sites.Any(o => !o.Draft && o != prev && String.Equals(o.Host, s.Host, StringComparison.OrdinalIgnoreCase)))
                {
                    details.IsExpanded = true;
                    if (s.Name.Length == 0) invalid(name, "Введите название объекта.");
                    else invalid(host, "Укажите уникальное имя HTTPS-сертификата без https://.");
                    return;
                }
                if (login && (username.Length == 0 || username.Contains(":")))
                {
                    invalid(user, "Введите логин роутера без двоеточия.");
                    return;
                }
                if (login && !reuse && !newPassword)
                {
                    invalid(password, savedLogin && onlyNDW2 != prev.ExplicitNDW2
                        ? "Для смены протокола введите пароль роутера." : "Введите пароль роутера.");
                    return;
                }
                if (!login && String.IsNullOrEmpty(s.Token))
                {
                    invalid(tok, "Введите токен или выберите вход по логину и паролю.");
                    return;
                }
                if(prev!=null&&prev.Draft){s.Place=prev.Place;s.Inventory=prev.Inventory;}
                if (prev != null && prev.Host == s.Host) {
                    s.Checks = new List<Availability>(prev.Checks ?? new List<Availability>());
                    s.Pulse=prev.Pulse;
                    s.CounterState = prev.CounterState;
                    s.PortEvents = prev.PortEvents;
                    s.PortReadAt=prev.PortReadAt;
                    s.Inventory=prev.Inventory;
                    s.Place=prev.Place??new Place();
                    s.VPNJournal=prev.VPNJournal;
                    s.Audits=prev.Audits??new List<AuditEntry>();
                }
                if (s.LocalMode && String.IsNullOrEmpty(s.Router) && String.IsNullOrEmpty(s.Management))
                    s.Router = s.LocalIP;
                if (!ClientTools.PrivateIP(s.Destination))
                {
                    Error("Укажите частный IPv4 панели.");
                    return;
                }
                tok.Clear();
                busy = true;
                p.IsEnabled = false;
                Announce(info, "Проверка защищённого соединения…");
                Dictionary<string,object> enrollment = null;
                if (newPassword)
                {
                    try
                    {
                        var challenge = await Call(s, "probeAccount", null);
                        if (ticket != epoch)
                            return;
                        if (!String.IsNullOrEmpty(challenge.Error) || String.IsNullOrEmpty(challenge.Pin) || challenge.Pin != s.Pin ||
                            (onlyNDW2 && challenge.Scheme != "NDW2") ||
                            (challenge.Scheme != "NDW4" && String.IsNullOrEmpty(challenge.Realm)))
                        {
                            Announce(info, !String.IsNullOrEmpty(challenge.Error)
                                               ? challenge.Error
                                               : "Не удалось получить параметры входа.");
                            p.IsEnabled = true;
                            busy = false;
                            return;
                        }
                        if (validFor.Elapsed>=TimeSpan.FromMinutes(5)) {
                            ResetCheck();Announce(info,"Повторите проверку HTTPS.");p.IsEnabled=true;busy=false;return;
                        }
                        s.Pin = challenge.Pin;
                        if (challenge.Scheme == "NDW4")
                        {
                            Announce(info, "Защищённый вход · NDW4");
                            byte[] raw = Encoding.UTF8.GetBytes(password.Password);
                            try { enrollment = new Dictionary<string,object> { ["NewPassword"] = Convert.ToBase64String(raw) }; }
                            finally { Array.Clear(raw, 0, raw.Length); }
                        }
                        else
                        {
                            Announce(info, "Защищённый вход · NDW2");
                            s.Realm = challenge.Realm;
                            s.Digest = ClientTools.AccountDigest(username, s.Realm, password.Password);
                        }
                    }
                    catch
                    {
                        Announce(info, "Не удалось подготовить вход. Профиль не изменён.");
                        p.IsEnabled = true;
                        busy = false;
                        return;
                    }
                    finally
                    {
                        password.Clear();
                    }
                }
                var request = enrollment ?? new Dictionary<string,object>();
                request["FirstLogin"] = true;
                var r = await Call(s, "read", request);
                request.Clear();
                if (ticket != epoch)
                    return;
                busy = false;
                p.IsEnabled = true;
                if (!String.IsNullOrEmpty(r.Error))
                {
                    if (login && !onlyNDW2 && r.AuthIssue == "ndw4-no-challenge")
                    {
                        Announce(info, r.Error + " Если панель поддерживает NDW2, отметьте «Использовать NDW2 для этого роутера» и введите пароль заново.");
                        AutomationProperties.SetHelpText(legacy, info.Text);
                        legacy.Focus();
                        legacy.BringIntoView();
                    }
                    else Announce(info, r.Error);
                    return;
                }
                if (!s.Accepts(r.Pin,r.Model)) {
                    ResetCheck();Announce(info,"Панель или модель не совпала. Прежний вход сохранён.");return;
                }
                if (enrollment != null)
                {
                    if (String.IsNullOrEmpty(r.Enrollment) || r.Scheme != "NDW4") {
                        Announce(info, "Не удалось подтвердить NDW4. Прежний вход сохранён.");
                        return;
                    }
                    s.V4Key = r.Enrollment;
                    r.Enrollment = null;
                }
                s.Pin = r.Pin;
                s.Model = r.Model;
                Result(s, r);
                var next = new List<Site>(sites);
                if (prev == null)
                    next.Add(s);
                else
                    next[next.IndexOf(prev)] = s;
                try
                {
                    Storage.Put("profiles", next);
                }
                catch
                {
                    Error("Не удалось записать профиль.");
                    return;
                }
                sites = next;
                index = sites.IndexOf(s);
                view = "overview";
                Render();
            },
            true);
        p.Children.Add(save);
        RouteChanged();
        p.Children.Add(Button("Отмена", Render));
        if (prev != null)
            p.Children.Add(Button("Удалить с этого компьютера",
                                  () =>
                                  {
                                      if (!Confirm("Удалить локальный профиль " + prev.Name +
                                                   "? Записи восстановления политик будут удалены. Запреты и токен останутся на роутере.") ||
                                          ticket != epoch)
                                          return;
                                      var next = sites.Where(x => x != prev).ToList();
                                      try
                                      {
                                          Storage.Put("profiles", next);
                                      }
                                      catch
                                      {
                                          Error("Не удалось удалить профиль.");
                                          return;
                                      }
                                      sites = next;
                                      index = 0;
                                      view = "overview";
                                      Render();
                                  },
                                  false, true));
        activePage = null;
        mapSearch = null;
        frame.Children.Clear();
        frame.Children.Add(Scroll(p));
        if (picked)
        {
            AutomationProperties.SetHelpText(user, selectedLabel + ". " + name.Text + ". " + host.Text);
            p.Loaded += (_, e) =>
            {
                if (epoch != ticket || !p.IsVisible) return;
                if (!known) { if (name.Text.Length == 0) name.Focus(); else host.Focus(); }
                else probe.Focus();
            };
        }
    }
    [STAThread]
    public static void Main()
    {
        bool first;
        using (var mutex = new Mutex(true, @"Local\DomSetV6", out first))
        {
            if (!first)
                return;
            var app = new Application();
            app.Run(new MainWindow());
        }
    }
}
}
