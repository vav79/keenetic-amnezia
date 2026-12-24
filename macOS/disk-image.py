"""Build the drag-to-install DMG from an already signed macOS release."""
import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path

import dmgbuild

def make_image(bundle, output):
    if output.exists():
        raise FileExistsError(output)
    if bundle.name != 'ДомСеть.app' or bundle.is_symlink():
        raise ValueError('Ожидается пакет ДомСеть.app')
    meta = plistlib.loads((bundle/'Contents/Info.plist').read_bytes())
    version, build = meta['CFBundleShortVersionString'], meta['CFBundleVersion']
    icon = bundle/'Contents/Resources/DomSet.icns'
    if (meta['CFBundleIdentifier'] != 'local.domset.monitor' or
        meta.get('CFBundleIconFile') != icon.name or not icon.is_file()):
        raise ValueError('Проверьте приложение и значок ДомСети')
    subprocess.run(['codesign','--verify','--strict','--deep',str(bundle)],check=True)
    identity = subprocess.check_output(['codesign','-dvv',str(bundle)],stderr=subprocess.STDOUT)
    if b'Authority=' not in identity:
        raise ValueError('Для установочного образа нужна подписанная сборка')
    binary = bundle/'Contents/MacOS'/meta['CFBundleExecutable']
    arch = subprocess.check_output(['lipo','-archs',str(binary)],text=True).strip()
    platform = {'arm64':'Apple Silicon', 'x86_64':'Intel'}.get(arch,'Universal')
    with tempfile.TemporaryDirectory(prefix='domset-layout-') as tmp:
        layout = Path(__file__).with_name('InstallerLayout.swift')
        subprocess.run(['swift',str(layout),tmp,version,build,platform],check=True)
        dmgbuild.build_dmg(str(output),f'ДомСеть {version} ({build})',settings={
            'format':'UDZO','filesystem':'HFS+','compression_level':9,
            'files':[str(bundle)],'symlinks':{'Программы':'/Applications'},
            'background':str(Path(tmp)/'install.png'),'icon':str(icon),
            'window_rect':((170,140),(640,380)),
            'icon_locations':{bundle.name:(167,199),'Программы':(473,199)},
            'show_icon_preview':False,'default_view':'icon-view',
            'icon_size':118,'text_size':14,'label_pos':'bottom',
            'show_status_bar':False,'show_tab_view':False,'show_toolbar':False,'show_sidebar':False
        })
    subprocess.run(['hdiutil','verify',str(output)],check=True)

if __name__ == '__main__':
    make_image(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute())
