"""Offline release checks. No device, router, login or real export required."""
import base64
import plistlib
import hashlib
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import tempfile
import zipfile

root = Path(__file__).resolve().parents[1]
dist = Path(os.environ.get('DOMSET_RELEASE_DIR', root / 'dist'))
build = plistlib.loads((root / 'Info.plist').read_bytes())['CFBundleVersion']
win_build = re.search(r'AssemblyFileVersion\("1\.0\.0\.(\d+)"\)', (root/'Windows/DomSet.cs').read_text()).group(1)
android_build = re.search(r'android:versionName="1\.0\.0 \((\d+)\)"', (root/'Android/AndroidManifest.xml').read_text()).group(1)
mac = dist / '1.0.0' / 'ДомСеть.app' / 'Contents' / 'MacOS'
helper = mac / 'DomSetTunnel'

def archive(name):
    z = zipfile.ZipFile(dist / name)
    assert z.testzip() is None
    for member in z.namelist():
        assert not member.startswith('/') and '..' not in Path(member).parts
        assert not member.lower().endswith(('.conf', '.p12', '.key', '.password', '.json', '.vpn'))
    return z

with archive('ДомСеть-Windows-x64-1.0.0.zip') as win:
    assert set(win.namelist()) == {'DomSet.exe', 'DomSetEngine.exe', 'DomSet.exe.config', 'NOTICE.txt'}
    gui, core = win.read('DomSet.exe'), win.read('DomSetEngine.exe')
    assert hashlib.sha256(core).hexdigest().upper().encode('utf-16le') in gui
    for f in [gui, core]:
        pos, = struct.unpack_from('<I', f, 0x3c)
        assert f[pos:pos+6] == b'PE\0\0\x64\x86'
    print('OK · x64 PE executables and embedded engine hash')

with archive('ДомСеть-Android-arm64-1.0.0.apk') as apk:
    arm = apk.read('lib/arm64-v8a/libdomset.so')
    assert arm.startswith(b'\x7fELF\x02\x01') and struct.unpack_from('<H', arm, 18)[0] == 183
    offset, = struct.unpack_from('<Q', arm, 32)
    size, count = struct.unpack_from('<HH', arm, 54)
    loads = 0
    for n in range(count):
        fields = struct.unpack_from('<IIQQQQQQ',arm,offset+size*n)
        if fields[0] == 1:
            assert fields[-1] >= 16384
            loads += 1
    assert loads > 1
    assert b'Llocal/domset/monitor/Home;' in apk.read('classes.dex')
    dex = apk.read('classes.dex')
    print('OK · ARM64 PIE, 16 KiB load segments, Android entry point')

# Static checks on the actual DEX/PE files. They complement, and cannot replace,
# screen reader and keyboard testing on an Android device and Windows desktop.
for value in ['История UPnP','Очистить историю UPnP','Проверить безопасность','Применить действия','Выберите действия','securityAudit','applySecurity','История доступности', 'Связь восстановлена', 'Очистить историю', 'Весь опрос · ', 'Аудит безопасности', 'IPv4 WAN', 'Безопасность · ','VPN-политика · ', 'Блокировка · ', 'NAT66 · ', 'Маршрут · ', 'Глобальный IPv6-адрес','Блокировка IPv6 не проверена.', 'Запретить интернет', 'Восстановить доступ', 'blockInternet', 'restoreInternet', 'Ход опроса', 'Выбран файл · ', 'Не все объекты проверены.', 'Карта объектов', 'Остановить опрос', 'Проверено ', 'Только требующие внимания',
              'Требуют внимания ', 'сборка '+build, 'Обновить все', 'Проверить · ',
              'Перенос объектов','Создать зашифрованный файл','Сводка трафика роутера','Перезапустить VPN','Назначить расписание','exportPlans','importPlans','clearSchedule','trafficSummary','recoverVPN','assignGroup','externalIPv4','География и сеть','probeAccount','create','start','stop','edit','retire','assign','assignVPN','route',
              'ExpectedIP','https://ipwho.is/', 'Проверить маршрут', 'Проверить регион узла',
              'Сохранить план', 'Поиск по имени, IP, MAC или политике', 'Закрыть сеанс']:
    assert value.replace('сборка '+build,'сборка '+android_build).encode() in dex, ('APK',value)
    win_label=value.replace('сборка '+build,'сборка '+win_build)
    assert win_label.encode('utf-16le') in gui, ('Windows',win_label)
for label in ['Использовать NDW2 для этого роутера','ExplicitNDW2','FirstLogin','ndw4-no-challenge','inspectManagement','Выбрать служебный .conf для этого ПК','Параметры подключения','Нажмите «Проверить HTTPS» для входа.']:
    assert label.encode('utf-16le') in gui, label
for field in ['Способ подключения','Локально','VPN управления','AmneziaWG','Проверить HTTPS',
              'Проверить и использовать сохранённый вход','Использовать NDW2 для этого роутера',
              'probePanel','ExplicitNDW2','FirstLogin','ndw4-no-challenge','inspectManagement']:
    assert field.encode() in dex, ('APK',field)
    assert field.encode('utf-16le') in gui, ('Windows',field)
for binary in (arm,core):
    assert b'probePanel' in binary and b'main.inspectManagement' in binary
assert b'main.inspectManagement' in core and b'main.offersNDW2' in core
assert b'--make-windows-hints' not in core
for name in ['ReadQueue', 'SiteMap', 'ClientTools', 'CanInspect', 'CanCreatePolicy', 'ServerIPv4', 'Snapshot','DeleteBlock','DeleteNotice','StartBlock','ChoiceName']:
    assert name.encode() in dex and name.encode() in gui, name
# The WPF request uses a dictionary key in the .NET UTF-16 user string heap.
for field in ["CollectUPnP","PreviousUPnP","PortEvents","V4Key","NewPassword","Enrollment","Scheme","NDW4"]:
    assert field.encode() in dex and field.encode("utf-16le") in gui or field.encode() in dex and field.encode() in gui,field
for binary in [arm,core,helper.read_bytes()]:
    for field in [b"main.changeWindow",b"main.transfer",b"main.observe37",b"main.recoverVPN",b"main.assignGroup",b"show log 100 once",b"show log 3000 once",b"main.buildPortHistory",b"/ci/startup-config.txt",b"/rci/show/upnp/redirect",b"no service telnet",b"no service upnp",b"/rci/show/authentication/token",b"main.runSecurity",b"X-NDM-Data",b"NDW4 Interactive Client Key",b"signature-proof",b"x-ndw4-interactive"]:
        assert field in binary,field
assert b'homeSwitch' not in dex and "homeSwitch".encode("utf-16le") not in gui
assert b"homeSwitch" not in (mac/"DomSet").read_bytes()
assert 'PrivateRead'.encode('utf-16le') in gui
assert all(b'PrivateRead' in binary for binary in [dex, arm, core])
assert "PreviousCounters".encode("utf-16le") in gui
assert all(b"PreviousCounters" in binary for binary in [dex,arm,core])
for field in ['Mapping','Labels','Effects','Storage','Checks','CounterState','Attempts','Millis','Notice','Security','Findings','Summary','WAN','MapTitle','LANText','RouteText','VPNRisk','BlockRisk','NAT66','Evidence','IPv6Global','IPv6','Warning','Risk','Detail','AccessOp', 'AccessReceipt', 'AccessPolicy', 'AccessRecords', 'Diagnosis', 'Overview', 'VPNUp', 'VPNTotal', 'ClientsUp', 'ClientsTotal', 'Attention', 'Internet', 'Devices']:
    assert all(field.encode() in binary for binary in [dex, gui, arm, core]), field
for label in ['До VPS · VPN на связи','тайм-аут TCP до начала TLS','Возможный сброс счётчиков VPN','/rci/ip/http','/rci/cloud/control2','Диапазон CGNAT','Встроенная проверка не подтвердила доступ','/rci/show/ipv6/route','/rci/show/ipv6/subnets','Косвенные признаки','/rci/show/ipv6/prefixes','Возможен обход блокировки по IPv6.', 'VPN на связи · ', 'Без обмена ', 'Выключено ', 'Устройств в сети · ']:
    assert all(label.encode() in binary for binary in [arm, core]), label
for name in [b'setLabelFor',b'setContentDescription',b'setAccessibilityHeading',b'setStateDescription',
             b'setAccessibilityLiveRegion',b'CheckBox;',b'Button;',b'Spinner;']:
    assert name in dex, name
for name in [b'SetLabeledBy', b'SetName',b'SetLiveSetting', b'RaiseAutomationEvent', b'ComboBox',b'Expander']:
    assert name in gui, name
for binary in [arm, core]:
    # Go may inline short command names as machine instructions. Inspect
    # compiled operation symbols as well as command strings on the UI side.
    for name in [b'main.changeInternet',b'prepareAccess',b'HeaderProtectionKey', b'/rci/show/ip/nat', b'main.assignVPN',b'accountRealm',
                 b'main.observeRoute', b'main.routeAllowed', b'main.snapshotText', b'main.createNative', b'main.retire', b'planRemoval', b'buildPolicyChoices', b'disposablePolicy']:
        assert name in binary, name
for binary in [dex, gui, arm, core]:
    assert not re.search(rb'[a-z0-9]{12,}\.(netcraze.io|keenetic.link|keenetic.pro)|-----BEGIN [A-Z ]*PRIVATE KEY',binary.replace(b'\0',b''))
print(f'OK · Android {android_build} / Windows {win_build} map, commands, UI labels, native accessibility APIs and engine features')

def lum(color):
    def channel(x):
        x = int(x,16)/255
        return x/12.92 if x<=0.04045 else ((x+0.055)/1.055)**2.4
    return sum(k*channel(color[i*2:i*2+2]) for i,k in enumerate((.2126,.7152,.0722)))+.05

android_src = (root/'Android/src/Home.java').read_text()
mac_src = (root/'Sources/VPNPanel.swift').read_text()
for value in ['Каскад Amnezia','Проверить каскад…','Вернуть прежний адрес','Адрес VPN и UDP-порт Каскада · обязательно','previewCascade','CascadeFrom','CascadeSavedKey']:
    assert value.encode() in dex, ('APK',value)
    encoding='utf-8' if value in ['CascadeFrom','CascadeSavedKey'] else 'utf-16le'
    assert value.encode(encoding) in gui, ('Windows',value)
    assert value.encode() in (mac/'DomSet').read_bytes(), ('macOS',value)
for binary in [helper.read_bytes(),core,arm]:
    assert b'main.cascadeEndpoint' in binary and b'main.previewCascade' in binary
assert 'socket.setError(' in android_src and 'socket.requestFocus()' in android_src and 'caption.setLabelFor' in android_src
assert 'setHintText("IPv4:порт. " + hint)' in android_src
assert 'AccessibilityNotification.Announcement(reason)' in mac_src and '.focused($focused)' in mac_src
win_src = (root/'Windows/DomSet.cs').read_text()
assert 'AutomationProperties.SetHelpText(socket,reason)' in win_src and 'socket.Focus()' in win_src
assert 'issue.Visibility = Visibility.Visible;' in win_src
assert 'AutomationProperties.SetIsRequiredForForm(socket,true)' in win_src and 'Announce(issue,reason)' in win_src
print('OK · cascade labels, error focus and accessibility hooks in three clients')
android = dict(re.findall(r'(\w+) = 0xff([0-9a-f]{6})',android_src))
windows = dict(re.findall(r'(\w+) = ColorOf\("#([0-9A-F]{6})"\)',win_src))
assert android_src.count('setMinHeight(dp(48))')>=3 and 'state_focused' in android_src
for source, start, end, live, name in [
    (android_src,'    void overview()', '    void details()', 'ACCESSIBILITY_LIVE_REGION_POLITE', 'setContentDescription'),
    (win_src, '    void RenderMap(', '    void Render()', 'AutomationLiveSetting.Polite', 'AutomationProperties.SetName')
]:
    body = source[source.index(start):source.index(end, source.index(start))]
    assert live in body and body.count(name) >= 2
    assert 'Проверить · ' in body and 'Требует внимания' in body
print('OK · site cards expose site-specific controls, text warnings and progress announcements')
for palette,colors,bg in [(android,['INK','MUTED','TEAL','RED'],'BG'),(windows,['ink','gray','teal','warn'],'bg')]:
    for name in colors:
        for background in ['ffffff',palette[bg]]:
            assert lum(background)/lum(palette[name])>=4.5, (name,background)
for bg in ('e1f1ef','c7e7e4'):
    assert bg in android_src and lum(bg)/lum(android['TEAL'])>=4.5
# Check the Windows map, keyboard affordances and both actual desktop palettes.
appearance=(root/'Windows/Appearance.cs').read_text()
navigation=(root/'Windows/Navigation.cs').read_text()
for label in ['Центр управления','На связи','Внимание','Сводка безопасности','Сведения аудита и IPv6',
              'Объекты · ','Сбросить фильтры','История, события и трафик','Доступ, маршрут и политики',
              'Устройства в сети','В сети · ','Все · ','Ctrl+F','Проверить файл VPN','Сменить PIN']:
    assert label.encode('utf-16le') in gui, ('Windows map',label)
for api in ['SetItemStatus','SetAcceleratorKey','get_HighContrast','IsKeyboardFocusedProperty',
            'RouterHeading','OnlineClients','RouterSections','Shortcuts','CardColumns','MetricColumns']:
    assert api.encode() in gui,api
assert 'SystemParameters.HighContrast' in appearance and 'AppsUseLightTheme' in appearance
assert 'Key.F' in navigation and 'Key.R' in navigation and 'Key.L' in win_src
assert 'Keyboard.Modifiers != ModifierKeys.Control' in navigation and '!activePage.IsVisible' in navigation
assert 'AutomationProperties.SetName(manage,' in win_src
assert 'AutomationProperties.SetName(search,' in win_src and 'AutomationProperties.SetName(security,' in win_src
assert 'AutomationProperties.SetName(section,' in win_src
assert 'AutomationProperties.SetName(b,name)' in appearance
light,dark=appearance.split('} else if (dark) {',1)
def brushes(src):
    return dict(re.findall(r'(\w+) = ColorOf\("#([0-9A-F]{6})"\)',src))
def contrast(a,b):
    return max(lum(a),lum(b))/min(lum(a),lum(b))
day={**windows,**brushes(light)}
night={**day,**brushes(dark)}
assert night['bg'] != day['bg']
for theme in [day,night]:
    for surface in ('paper','bg','selectedFill','rail','soft'):
        for role in ('ink','gray','teal','warn','amber','focus','fieldEdge'):
            ratio=contrast(theme[role],theme[surface])
            assert ratio>=(3 if role in ('focus','fieldEdge') else 4.5), (surface,role,ratio)
    assert contrast(theme['onStrong'],theme['strongFill'])>=4.5
ico=(root/'Windows/DomSet.ico').read_bytes()
assert ico[:4]==bytes([0,0,1,0]) and struct.unpack_from('<H',ico,4)[0]==9
for n in range(9):
    size,offset=struct.unpack_from('<II',ico,6+16*n+8)
    data=ico[offset:offset+size]
    assert len(data)==size and data.startswith(b'\x89PNG') and data in gui
print('OK · Windows light and dark colors, keyboard controls, status labels and 9 icon sizes in final PE')
phone=(root/'Android/src/PhoneUI.java').read_text()
assert 'h.nav' in phone and 'dp(58)' in phone and 'state_focused' in phone
assert 'WindowInsets.Type.ime()' in android_src and 'WindowInsets.Type.displayCutout()' in android_src
assert 'panel.addView(content,' in android_src
for t in ('Карта объектов','Объекты','Защита','Места','Ещё','Сводка','VPN','Устройства',
          'История, события и трафик','Доступ, маршрут и политики','Сводка безопасности','Сведения аудита и IPv6',
          'Проверить безопасность · ','Войти по биометрии','Центр управления','Сбросить фильтры'):
    assert t.encode() in dex,('Android',t)
for api in [b'setScreenReaderFocusable',b'setSelected',b'setTooltipText',b'setOnApplyWindowInsetsListener']:
    assert api in dex,api
night={**android,**dict(re.findall(r'(\w+)\s*=\s*0xff([0-9a-f]{6})',android_src.split('if (night) {',1)[1].split('}',1)[0]))}
assert night['BG']!=android['BG']
for scheme in (android,night):
    for surface in ('BG','PAPER','SOFT','DOWN'):
        for role in ('INK','MUTED','TEAL','RED','WARM'):
            assert contrast(scheme[role],scheme[surface])>=4.5,(surface,role)
    assert contrast(scheme['STRONG'],scheme['WHITE'])>=4.5
    assert contrast(scheme['EDGE'],scheme['PAPER'])>=3
print(f'OK · Android {android_build} light and dark colors, navigation, touch, accessible labels and insets')
print('OK · native UI palette contrast >= 4.5:1 and Android focus / target size contracts')

mac_meta = plistlib.loads((mac.parent / 'Info.plist').read_bytes())
assert mac_meta['CFBundleVersion'] == build
for label in ['Способ подключения','Проверить и использовать сохранённый вход','Локально','VPN управления','AmneziaWG','--probe-vpn-panel']:
    assert label.encode() in (mac/'DomSet').read_bytes(), label
assert b'--probe-vpn-panel' in helper.read_bytes()
assert mac_meta['CFBundleIconFile'] == 'DomSet.icns'
icon_data = (mac.parent/'Resources'/mac_meta['CFBundleIconFile']).read_bytes()
assert icon_data[:4] == b'icns' and int.from_bytes(icon_data[4:8], 'big') == len(icon_data)
# iconutil can use different OSType codes for the same pixel sizes on different macOS versions.
with tempfile.TemporaryDirectory() as temp:
    iconset = Path(temp)/'DomSet.iconset'
    subprocess.run(['iconutil', '-c', 'iconset', '-o', str(iconset),
                    str(mac.parent/'Resources'/mac_meta['CFBundleIconFile'])],check=True)
    for pt in (16,32,128,256,512):
        for suffix, scale in (('',1),('@2x',2)):
            image = (iconset/f'icon_{pt}x{pt}{suffix}.png').read_bytes()
            assert image.startswith(b'\x89PNG\r\n\x1a\n')
            assert struct.unpack_from('>II', image, 16) == (pt*scale,pt*scale)
for label in ['Перенос объектов','Создать зашифрованный файл','Сводка трафика роутера','Перезапустить VPN','Назначить расписание','История UPnP','Очистить историю UPnP','Проверить безопасность','Применить действия','Выберите действия','Сводка безопасности','История доступности','Связь восстановлена','Возможный сброс счётчиков VPN','В этом снимке нет данных аудита','до начала TLS','Аудит безопасности','Проверить пароль','IPv4 WAN','Косвенные признаки','Возможен обход блокировки по IPv6.', 'Глобальный IPv6-адрес','Запретить интернет', 'Восстановить доступ', 'Карта объектов', 'Остановить опрос', 'Проверено ', 'Только требующие внимания', 'сборка '+build]:
    assert label.encode() in (mac/'DomSet').read_bytes(), label
with archive('ДомСеть-macOS-arm64-1.0.0.zip') as app:
    member = next(p for p in app.namelist() if p.endswith('/Resources/DomSet.icns'))
    assert app.read(member) == icon_data
    print('OK · Finder icon in app and installer archive, 16–1024 px')
    for binary in ['DomSetTunnel', 'DomSet']:
        member = next(p for p in app.namelist() if p.endswith('/MacOS/'+binary))
        assert app.read(member) == (mac / binary).read_bytes()
    assert hashlib.sha256(helper.read_bytes()).hexdigest().encode() in (mac/'DomSet').read_bytes()
    print('OK · macOS archive and embedded engine hash')

def preview(text,engine=helper):
    p = subprocess.run([engine, '--control'], input=json.dumps({'Op':'preview','File':text}).encode(),
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    assert not p.stderr
    for secret in keys:
        assert secret.encode() not in p.stdout
    return json.loads(p.stdout)

keys = [base64.b64encode(bytes([n])*32).decode() for n in (71,72,73)]
text = f"""[Interface]
Address=10.60.1.4/32
PrivateKey={keys[0]}
Jc=4
Jmin=30
Jmax=80
S1=24
S2=33
H1=132
H2=135
H3=138
H4=141
[Peer]
PublicKey={keys[1]}
PresharedKey={keys[2]}
AllowedIPs=0.0.0.0/0
Endpoint=vpn.example.org:51234
"""
result = preview(text)
assert result['CascadeFrom'] == 'vpn.example.org:51234'
for raw,good in [('8.8.4.4:35495 → vpn.example.org:51234',True), ('8.8.4.4:35495 → vpn.example.org:22',False), ('127.0.0.1:22',False)]:
    q={'Op':'previewCascade','Endpoint':result['CascadeFrom'],'Cascade':raw}
    reply=json.loads(subprocess.check_output([helper,'--control'],input=json.dumps(q).encode(),timeout=5))
    assert bool(reply['Error']) != good and not reply['Writable']
    if good:
        assert '8.8.4.4:35495 (UDP) → vpn.example.org:51234' in reply['Message']
print('OK · bundled offline Cascade mapping and mismatched VPS rejection')
assert not result['Error'] and 'AmneziaWG' in result['Message']
assert preview(text+'PostUp = forbidden\n')['Error']
print('OK · bundled macOS helper, offline preview and rejection without keys in output')

keys.append(base64.b64encode(bytes([74])*32).decode())
extended = text.replace('[Peer]',f"""S3=11
S4=12
DNS=10.60.1.1, 10.60.1.2
HeaderProtectionKey={keys[-1]}
RekeyAfterTime=115-118
RekeyTimeout=3-5
RejectAfterTime=170-180
KeepaliveTimeout=8-10
MaxHandshakeAttempts=15-20
RandomTrailers=on
DisableCookies=off
[Peer]""").replace('AllowedIPs=0.0.0.0/0','AllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=21-27')
for engine in [helper]+([os.environ['CLIENT_ENGINE']] if os.environ.get('CLIENT_ENGINE') else []):
    result = preview(extended,engine)
    assert not result['Error'] and result['Dual']
    assert all(field in result['Message'] for field in ('AmneziaWG 3.1','::/0','10.60.1.1','10.60.1.2','21–27'))
    assert preview(extended+'PostUp = forbidden\n',engine)['Error']
    print('OK · AmneziaWG 3.1 dual-stack and both DNS in preview, no keys ·',Path(engine).name)


# Exercise the packaged dispatcher over stdin, with synthetic sites only.
def offline(op, **payload):
    body = json.dumps(dict(Op=op, **payload), ensure_ascii=False).encode()
    p = subprocess.run([helper, '--control'], input=body, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    assert not p.stderr and test_password.encode() not in p.stdout
    return json.loads(p.stdout)

test_password = 'Пробный файл ' + os.urandom(18).hex()
placeholder = 'DO_NOT_EXPORT_THIS_FIELD'
sample = dict(Name='Мастерская', Host='lab.example.org', Router='10.1.0.4',
              HubHost='hub.example.org', HubPort='51820', Upstream=True,
              Place=dict(Label='Центр', Lat='55.7', Lon='37.6'),
              Inventory={'02:00:00:00:00:44': dict(Alias='Датчик', Room='Холл')},
              Token=placeholder, Management=placeholder, Amnezia=placeholder, Digest=placeholder, V4Key=placeholder, Password=placeholder)
data = dict(Password=test_password, Plans=[sample])
archive37 = offline('exportPlans', Catalogue=data)['Archive']
assert archive37.startswith('DOMSET1.') and sample['Host'] not in archive37
assert archive37 != offline('exportPlans', Catalogue=data)['Archive']
def imported(password=test_password, package=archive37, **kwargs):
    return offline('importPlans', Catalogue=dict(Password=password, Archive=package, **kwargs))
restored = imported()
assert not restored['Error'] and len(restored['Plans']) == 1
assert placeholder not in json.dumps(restored)
assert restored['Plans'][0]['Inventory']['02:00:00:00:00:44']['Room']=='Холл'
present = [dict(Name=sample['Name'], Host=sample['Host'], Place=dict(Label='Локально'))]
assert not imported(Existing=present).get('Plans')
merge = imported(Existing=present, FillMissing=True)['Plans'][0]
assert merge['Match']==1 and not merge['Place']['Label'] and merge['Place']['Lat']=='55.7'
damaged = archive37[:50] + ('B' if archive37[50]=='A' else 'A') + archive37[51:]
for failure in [imported(test_password+'!'), imported(package=damaged), imported(package=archive37[:25])]:
    assert failure['Error'] and not failure.get('Plans')
for old_action in ['homeRead', 'homeSwitch']:
    assert 'отложен' in offline(old_action)['Error']
print('OK · sealed transfer, wrong password, damaged file, no secrets, duplicate, merge and deferred Home Assistant')
