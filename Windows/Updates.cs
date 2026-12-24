using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace DomSet
{
partial class MainWindow
{
    DateTime? certificateEnd;
    bool readCertificate;
    void ReleaseControl(StackPanel footer, System.Collections.Generic.List<Button> actions)
    {
        if (String.IsNullOrEmpty(Binary.Signer)) {
            footer.Children.Add(Text(Title,11,gray));
            return;
        }
        if (!readCertificate) {
            readCertificate = true;
            try {
                using (var raw = X509Certificate.CreateFromSignedFile(typeof(MainWindow).Assembly.Location))
                using (var cert = new X509Certificate2(raw)) {
                    if (PackageCheck.Pin(cert)==Binary.Signer && cert.NotBefore.ToUniversalTime()<=DateTime.UtcNow)
                        certificateEnd = cert.NotAfter.ToUniversalTime();
                }
            } catch (Exception) { certificateEnd=null; }
        }
        var end=certificateEnd;
        var state=!end.HasValue ? "Сертификат не прочитан" :
            end.Value<=DateTime.UtcNow ? "Срок сертификата истёк" :
            "Сертификат до "+end.Value.ToLocalTime().ToString("dd.MM.yyyy");
        var update=Button("Проверить MSIX",CheckUpdate);
        update.ToolTip=Title+"\n"+PackageCheck.Publisher+"\n"+state+"\nSHA-256 · "+Binary.Signer;
        update.Content=LabeledSymbol("shield","Проверить MSIX",update.Foreground,13,false);
        actions.Add(update);
        footer.Children.Add(update);
        bool due=!end.HasValue || end.Value<=DateTime.UtcNow.AddDays(30);
        footer.Children.Add(Text(due ? state : Title,11,due ? warn : gray,due));
    }

    void CheckUpdate()
    {
        var dialog=new OpenFileDialog { Filter="Пакет «ДомСеть» (*.msix)|*.msix",
            Title="Проверить обновление «ДомСети»", CheckFileExists=true, Multiselect=false };
        if (dialog.ShowDialog(this)!=true || sites==null) return;
        try {
            var next=PackageCheck.Verify(dialog.FileName,typeof(MainWindow).Assembly.GetName().Version,Binary.Signer);
            MessageBox.Show(this,"Подпись и содержимое проверены. Версия "+next+" для Windows x64.\n\n"+
                "Закройте «ДомСеть» и откройте проверенный MSIX в Проводнике. Убедитесь, что издатель — DomSet Windows Release.",
                "Обновление проверено",MessageBoxButton.OK,MessageBoxImage.Information);
        } catch (InvalidDataException e) {
            Error("Проверка обновления не пройдена. "+e.Message+"\nУстановка не запущена.");
        } catch (Exception) {
            Error("Не удалось проверить пакет. Оставьте текущую версию и проверьте источник файла.");
        }
    }
}
}
