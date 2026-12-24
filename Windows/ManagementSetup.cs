using System;
using System.Collections.Generic;
using System.Linq;

namespace DomSet
{
    // Only the non-secret result of the offline parser crosses this boundary.
    public sealed class ManagementSetup
    {
        public string Router, Client, Server, Port, Name, Host;
        public bool Upstream, Recognized, Amnezia;

        static bool Same(string a, string b) =>
            string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

        public string Bind(IList<Site> sites, Site original, out Site target, bool awg=false)
        {
            target = original;
            if (string.IsNullOrEmpty(Router) || string.IsNullOrEmpty(Client) ||
                string.IsNullOrEmpty(Server) || string.IsNullOrEmpty(Port) ||
                !ClientTools.PlanValid("", Router, Client, Server, Port) ||
                (Recognized && (string.IsNullOrWhiteSpace(Name) || string.IsNullOrWhiteSpace(Host) ||
                    !ClientTools.PlanValid(Host, Router, Client, Server, Port))))
                return "Проверьте адреса и порт в служебном профиле.";
            if (awg && !Amnezia) return "Для этого подключения нужен отдельный файл AmneziaWG.";
            var expected = awg ? original?.AmneziaRouter :
                original != null && (original.Draft || !String.IsNullOrEmpty(original.Management) || !original.LocalMode && !original.UseAmnezia) ? original.Router : null;
            if (!string.IsNullOrEmpty(expected) && expected != Router)
                return "Адрес панели отличается от указанного в объекте. Выберите его служебный файл.";
            if (!Recognized)
                return "";
            if (original != null && !string.IsNullOrEmpty(original.Host) && !Same(original.Host, Host))
                return "Файл относится к другому роутеру. Выберите профиль текущего объекта.";
            var matches = sites.Where(s => Same(s.Host, Host)).ToList();
            if (matches.Count > 1)
                return "Несколько объектов с этим именем HTTPS. Проверьте карточки объектов.";
            var match = matches.FirstOrDefault();
            if (match == null || match == original)
                return "";
            if (!match.Draft)
                return "Этот роутер уже подключён. Откройте его карточку и выберите «Профиль».";
            if (original != null || (!awg && !string.IsNullOrEmpty(match.Router) && match.Router != Router))
                return "Уже есть другой план для этого адреса. Откройте его на карте.";
            // Update the imported draft in place, retaining its local name, location and inventory.
            target = match;
            return "";
        }

        public bool Matches(string host, string ip) =>
            Router == ip && (!Recognized || Same(Host, host));

        public string DisplayName(Site original) =>
            !string.IsNullOrWhiteSpace(original?.Name) ? original.Name : Recognized ? Name : "";

        public string DisplayHost(Site original) =>
            Recognized ? Host : original?.Host ?? "";
    }
}
