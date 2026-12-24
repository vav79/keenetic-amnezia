using System;
using System.IO;
using System.Text;
using System.Net;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace DomSet
{
internal static class ClientTools
{
    public static string FileLabel(string value)
    {
        if (String.IsNullOrEmpty(value))
            return "Профиль VPN";
        var label = Regex.Replace(value.Substring(1 + Math.Max(value.LastIndexOf('/'), value.LastIndexOf('\\'))),
                                  @"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]", "").Trim();
        if (label.Length == 0)
            return "Профиль VPN";
        return label.Length <= 80 ? label : label.Substring(0, 60) + "…" + label.Substring(label.Length - 16);
    }
    public static string ProfileIssue(bool local, string config, string lan)
    {
        if (!local && String.IsNullOrWhiteSpace(config))
            return "Сначала выберите служебный файл .conf для VPN управления.";
        if (local && !PrivateIP(lan))
            return "Укажите локальный IPv4 панели для просмотра.";
        return "";
    }
    public static bool PlanValid(string host, string router, string client, string endpoint, string port)
    {
        const string pattern = @"\A[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,63}\z";
        return (host == "" || host.Length <= 253 && Regex.IsMatch(host, pattern)) &&
               (router == "" || PrivateIP(router)) &&
               (client == "" || PrivateIP(client) && client != router) &&
               (endpoint == "" || PublicIP(endpoint) ||
                endpoint.Length <= 253 && Regex.IsMatch(endpoint, pattern)) &&
               (port == "" || Regex.IsMatch(port, @"\A[1-9][0-9]{0,4}\z") && int.Parse(port) <= 65535);
    }
    public static bool Matches(string query, bool onlyOnline, bool active, string text)
    {
        return (!onlyOnline || active) && text.IndexOf(query.Trim(), StringComparison.OrdinalIgnoreCase) >= 0;
    }
    static byte[] Parse(string value)
    {
        IPAddress ip;
        if (!IPAddress.TryParse(value, out ip) || ip.ToString() != value ||
            ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return null;
        return ip.GetAddressBytes();
    }
    public static bool PrivateIP(string value)
    {
        var o = Parse(value);
        return o != null &&
               (o[0] == 10 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && o[1] >= 16 && o[1] <= 31));
    }
    public static bool PublicIP(string value)
    {
        var o = Parse(value);
        if (o == null || PrivateIP(value))
            return false;
        int a = o[0], b = o[1], c = o[2];
        if (a == 0 || a >= 224 || a == 127 || (a == 169 && b == 254))
            return false;
        if (a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
            return false;
        if (a == 100 && b >= 64 && b <= 127)
            return false;
        if (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
            return false;
        return !(a == 203 && b == 0 && c == 113);
    }
    // Router challenge protocol only. Protect the digest just like a password.
    public static string AccountDigest(string user, string realm, string password)
    {
        using (var md = MD5.Create())
        {
            var raw = Encoding.UTF8.GetBytes(user + ":" + realm + ":" + password);
            try
            {
                return BitConverter.ToString(md.ComputeHash(raw)).Replace("-", "").ToLowerInvariant();
            }
            finally
            {
                Array.Clear(raw, 0, raw.Length);
            }
        }
    }
    public static string Region(string ip, string reply, bool success, string city, string area,
                                string country)
    {
        if (!success || !PublicIP(ip) || ip != reply || String.IsNullOrWhiteSpace(country))
            throw new InvalidDataException();
        var names = new List<string>();
        foreach (var item in new[] { city, area, country })
        {
            if (String.IsNullOrWhiteSpace(item))
                continue;
            if (item.Length > 100 || Regex.IsMatch(item, @"[\p{Cc}\p{Cf}]"))
                throw new InvalidDataException();
            if (!names.Contains(item))
                names.Add(item);
        }
        return String.Join(", ", names);
    }
    public static string RouteLine(string title, int count, int replies)
    {
        return title + " · соединений " + count + ", с ответом " + replies;
    }
}
}
