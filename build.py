import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import time

IS_LINUX = sys.platform.startswith('linux')
IS_WINDOWS = sys.platform == 'win32'

version_file = '''
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={1},
    prodvers={1},
    mask=0x3f,
    flags=0x0,
    OS=0x4,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
    ),
  kids=[
    StringFileInfo(
      [
      StringTable(
        u'040904B0',
        [StringStruct(u'CompanyName', u'elmoiv Apps'),
        StringStruct(u'FileDescription', u'{2}'),
        StringStruct(u'FileVersion', u'{0}'),
        StringStruct(u'InternalName', u'{2}'),
        StringStruct(u'LegalCopyright', u'Khaled El-Morshedy (elmoiv) 2015-2026'),
        StringStruct(u'OriginalFilename', u'{2}.exe'),
        StringStruct(u'ProductName', u'{2}'),
        StringStruct(u'ProductVersion', u'{0}')])
      ]),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])
  ]
)
'''

sepc_file = '''# -*- mode: python ; coding: utf-8 -*-

block_cipher = None


a = Analysis(['{0}src\\\\elmocut.py'],
             pathex=['{0}src'],
             binaries=[],
             datas=[],
             hiddenimports=[],
             hookspath=[],
             runtime_hooks=[],
             excludes={3},
             win_no_prefer_redirects=False,
             win_private_assemblies=False,
             cipher=block_cipher,
             noarchive=False)

excluded_binaries = {1}

a.binaries = TOC([x for x in a.binaries if x[0] not in excluded_binaries])

pyz = PYZ(a.pure, a.zipped_data,
             cipher=block_cipher)
exe = EXE(pyz,
          a.scripts,
          [],
          exclude_binaries=True,
          name='{5}',
          debug=False,
          bootloader_ignore_signals=False,
          strip=False,
          upx=False,
          contents_directory='.',
          uac_admin=True,
          console={4} , version='tmp.txt', icon='{0}exe\\\\icon.ico')

coll = COLLECT(exe,
               a.binaries,
               a.zipfiles,
               a.datas,
               strip=False,
               upx=False,
               upx_exclude={2},
               name='{5}')'''

iss_file = '''#define MyAppName "{3}"
#define MyAppVersion "{1}"
#define MyAppPublisher "elmoiv"
#define MyAppURL "https://elmoiv.github.io/"
#define MyAppExeName "{3}.exe"

[Setup]
AppId={{{{{4}}}
AppName={{#MyAppName}}
AppVersion={1}
VersionInfoVersion={2}
AppPublisher={{#MyAppPublisher}}
AppPublisherURL={{#MyAppURL}}
AppSupportURL={{#MyAppURL}}
AppUpdatesURL={{#MyAppURL}}
DefaultDirName={{autopf}}\\{{#MyAppName}}
DisableDirPage=yes
DisableProgramGroupPage=yes
UsedUserAreasWarning=no
PrivilegesRequiredOverridesAllowed=dialog
OutputBaseFilename={3} {1} x64
UninstallDisplayIcon={{app}}\\{3}.exe
WizardSmallImageFile={0}exe\\setup_img.bmp
SolidCompression=yes
Compression=lzma2/ultra64
LZMAUseSeparateProcess=yes
LZMADictionarySize=1048576
LZMANumFastBytes=273
WizardStyle=modern

[InstallDelete]
Type: filesandordirs; Name: "{{app}}\\*"

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{{cm:CreateDesktopIcon}}"; GroupDescription: "{{cm:AdditionalIcons}}"
Name: "quicklaunchicon"; Description: "{{cm:CreateQuickLaunchIcon}}"; GroupDescription: "{{cm:AdditionalIcons}}"; Flags: unchecked; OnlyBelowVersion: 6.1; Check: not IsAdminInstallMode

[Files]
{5}

[Icons]
Name: "{{autoprograms}}\\{{#MyAppName}}"; Filename: "{{app}}\\{{#MyAppExeName}}"
Name: "{{autodesktop}}\\{{#MyAppName}}"; Filename: "{{app}}\\{{#MyAppExeName}}"; Tasks: desktopicon
Name: "{{userappdata}}\\Microsoft\\Internet Explorer\\Quick Launch\\{{#MyAppName}}"; Filename: "{{app}}\\{{#MyAppExeName}}"; Tasks: quicklaunchicon

[Run]
Filename: "{{app}}\\{{#MyAppExeName}}"; Description: "{{cm:LaunchProgram,{{#StringChange(MyAppName, '&', '&&')}}}}"; Flags: nowait postinstall skipifsilent shellexec'''

excluded_binaries = [
    'api-ms-win-core-console-l1-1-0.dll', 'api-ms-win-core-datetime-l1-1-0.dll',
    'api-ms-win-core-debug-l1-1-0.dll', 'api-ms-win-core-errorhandling-l1-1-0.dll',
    'api-ms-win-core-file-l1-1-0.dll', 'api-ms-win-core-file-l1-2-0.dll',
    'api-ms-win-core-file-l2-1-0.dll', 'api-ms-win-core-handle-l1-1-0.dll',
    'api-ms-win-core-heap-l1-1-0.dll', 'api-ms-win-core-interlocked-l1-1-0.dll',
    'api-ms-win-core-libraryloader-l1-1-0.dll', 'api-ms-win-core-localization-l1-2-0.dll',
    'api-ms-win-core-memory-l1-1-0.dll', 'api-ms-win-core-namedpipe-l1-1-0.dll',
    'api-ms-win-core-processenvironment-l1-1-0.dll', 'api-ms-win-core-processthreads-l1-1-0.dll',
    'api-ms-win-core-processthreads-l1-1-1.dll', 'api-ms-win-core-profile-l1-1-0.dll',
    'api-ms-win-core-rtlsupport-l1-1-0.dll', 'api-ms-win-core-string-l1-1-0.dll',
    'api-ms-win-core-synch-l1-1-0.dll', 'api-ms-win-core-synch-l1-2-0.dll',
    'api-ms-win-core-sysinfo-l1-1-0.dll', 'api-ms-win-core-timezone-l1-1-0.dll',
    'api-ms-win-core-util-l1-1-0.dll', 'api-ms-win-crt-conio-l1-1-0.dll',
    'api-ms-win-crt-convert-l1-1-0.dll', 'api-ms-win-crt-environment-l1-1-0.dll',
    'api-ms-win-crt-filesystem-l1-1-0.dll', 'api-ms-win-crt-heap-l1-1-0.dll',
    'api-ms-win-crt-locale-l1-1-0.dll', 'api-ms-win-crt-math-l1-1-0.dll',
    'api-ms-win-crt-multibyte-l1-1-0.dll', 'api-ms-win-crt-process-l1-1-0.dll',
    'api-ms-win-crt-runtime-l1-1-0.dll', 'api-ms-win-crt-stdio-l1-1-0.dll',
    'api-ms-win-crt-string-l1-1-0.dll', 'api-ms-win-crt-time-l1-1-0.dll',
    'api-ms-win-crt-utility-l1-1-0.dll', 'd3dcompiler_47.dll', 'libEGL.dll',
    'libGLESv2.dll', 'opengl32sw.dll', 'Qt6DBus.dll', 'Qt6Network.dll',
    'Qt6Qml.dll', 'Qt6Quick.dll', 'Qt6Svg.dll', 'Qt6WebSockets.dll',
    'ucrtbase.dll', 'VCRUNTIME140_1.dll', 'Qt6QmlModels.dll', 'MSVCP140_1.dll',
    'Qt6OpenGL.dll', 'Qt6OpenGLWidgets.dll', 'Qt6Pdf.dll', 'QtOpenGL.pyd',
    'QtOpenGLWidgets.pyd',
]

excluded_upx = ['qwindows.dll', 'qsvgicon.dll', 'qxdgdesktopportal.dll', 'qwindowsvistastyle.dll']

excluded_modules = [
    'tk', 'tcl', '_tkinter', 'tkinter', 'Tkinter', 'FixTk', 'PIL',
    'matplotlib', 'IPython', 'scipy', 'eel', 'jedi', 'win32com', 'numpy',
    'wcwidth', 'win32wnet', '_asyncio', '_bz2', '_decimal', '_hashlib',
    '_lzma', '_multiprocessing', '_win32sysloader', '_cffi_backend',
    '_openssl', 'cryptography', 'docutils', 'PyQt5', 'QtOpenGL', 'QtOpenGLWidgets',
]


def version_format(s):
    """Convert 'x.y.z' -> (x, y, z, 0)."""
    e = [0, 0, 0, 0]
    for n, i in enumerate(s.split('.')):
        e[n] = int(i)
    return tuple(e)


def _read_current_version(constants_path):
    with open(constants_path, 'r', encoding='utf-8') as f:
        text = f.read()
    m = re.search(r"VERSION = '(\d+\.\d+\.\d+)'", text)
    return m.group(1) if m else '1.1.1'


def _update_constants_version(constants_path, version):
    with open(constants_path, 'r', encoding='utf-8') as f:
        src_main = f.read()
    with open(constants_path + '_backup', 'w', encoding='utf-8') as f:
        f.write(src_main)
    new_main = re.sub(
        r"VERSION = '(\d+\.\d+\.\d+)'",
        f"VERSION = '{version}'",
        src_main,
    )
    with open(constants_path, 'w', encoding='utf-8') as f:
        f.write(new_main)


def _linux_deb_arch():
    machine = platform.machine().lower()
    if machine in ('x86_64', 'amd64'):
        return 'amd64'
    if machine in ('aarch64', 'arm64'):
        return 'arm64'
    return machine


def stage_deb_package(bundle_dir, output_dir, version, arch=None):
    """
    Stage a Debian package tree from a PyInstaller --onedir bundle and build .deb.
    Returns path to the created .deb file.
    """
    arch = arch or _linux_deb_arch()
    pkg_name = 'elmocut'
    stage_dir = os.path.join(output_dir, f'{pkg_name}_{version}_{arch}')
    if os.path.exists(stage_dir):
        shutil.rmtree(stage_dir)

    debian_dir = os.path.join(stage_dir, 'DEBIAN')
    opt_dir = os.path.join(stage_dir, 'opt', pkg_name)
    bin_dir = os.path.join(stage_dir, 'usr', 'bin')
    apps_dir = os.path.join(stage_dir, 'usr', 'share', 'applications')
    icons_dir = os.path.join(stage_dir, 'usr', 'share', 'icons', 'hicolor', '128x128', 'apps')
    polkit_dir = os.path.join(stage_dir, 'usr', 'share', 'polkit-1', 'actions')

    for d in (debian_dir, bin_dir, apps_dir, icons_dir, polkit_dir):
        os.makedirs(d, exist_ok=True)

    shutil.copytree(bundle_dir, opt_dir)

    control_content = (
        f"Package: {pkg_name}\n"
        f"Version: {version}\n"
        f"Section: net\n"
        f"Priority: optional\n"
        f"Architecture: {arch}\n"
        f"Maintainer: elmoiv <https://github.com/elmoiv/elmocut>\n"
        f"Depends: iproute2, iputils-ping, libpcap0.8t64 | libpcap0.8, libxcb-cursor0, libxkbcommon-x11-0, policykit-1 | pkexec\n"
        f"Description: Dual-stack (IPv4 & IPv6) ARP/NDP spoofer and URL watcher\n"
        f" elmoCut is an easy-to-use PyQt6 + Scapy network device manager,\n"
        f" ARP/NDP spoofer, and DNS/HTTPS/DoT/HTTP traffic watcher.\n"
    )
    with open(os.path.join(debian_dir, 'control'), 'w', encoding='utf-8') as f:
        f.write(control_content)

    launcher_script = '''#!/usr/bin/env bash
set -euo pipefail

BIN="/opt/elmocut/elmocut"

if [[ "$EUID" -ne 0 ]]; then
    ENV_VARS=()
    for var in DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS QT_QPA_PLATFORM XDG_CONFIG_HOME ELMOCUT_CONFIG_DIR; do
        if [[ -n "${!var:-}" ]]; then
            ENV_VARS+=("${var}=${!var}")
        fi
    done
    if command -v pkexec >/dev/null 2>&1; then
        exec pkexec env "${ENV_VARS[@]}" "$BIN" "$@"
    elif command -v sudo >/dev/null 2>&1; then
        exec sudo -E env "${ENV_VARS[@]}" "$BIN" "$@"
    fi
fi

exec "$BIN" "$@"
'''
    launcher_path = os.path.join(bin_dir, pkg_name)
    with open(launcher_path, 'w', encoding='utf-8') as f:
        f.write(launcher_script)
    os.chmod(launcher_path, 0o755)

    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=elmoCut\n"
        "Comment=Dual-stack ARP/NDP Spoofer and URL Watcher\n"
        "Exec=/usr/bin/elmocut\n"
        "Icon=elmocut\n"
        "Terminal=false\n"
        "Categories=Network;System;\n"
    )
    with open(os.path.join(apps_dir, f'{pkg_name}.desktop'), 'w', encoding='utf-8') as f:
        f.write(desktop_content)

    icon_src = os.path.join('data', 'icon.png')
    if os.path.isfile(icon_src):
        shutil.copy2(icon_src, os.path.join(icons_dir, f'{pkg_name}.png'))

    polkit_content = '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="com.github.elmocut.run">
    <description>Run elmoCut with network privileges</description>
    <message>Authentication is required to run elmoCut for ARP/NDP scanning and traffic inspection</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/opt/elmocut/elmocut</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
'''
    with open(os.path.join(polkit_dir, 'com.github.elmocut.policy'), 'w', encoding='utf-8') as f:
        f.write(polkit_content)

    deb_path = os.path.join(output_dir, f'{pkg_name}_{version}_{arch}.deb')
    if os.path.exists(deb_path):
        os.remove(deb_path)

    dpkg_cmd = ['dpkg-deb', '--build', stage_dir, deb_path]
    if shutil.which('fakeroot'):
        dpkg_cmd = ['fakeroot'] + dpkg_cmd
    subprocess.run(dpkg_cmd, check=True)
    return deb_path


def build_linux(version, is_gui=True, no_pause=False):
    start = time.time()
    constants_path = os.path.join('src', 'constants.py')
    _update_constants_version(constants_path, version)

    print('>>> [PyInstaller] Building Linux bundle...')
    cmd = [
        sys.executable, '-m', 'PyInstaller',
        '--noconfirm',
        '--onedir',
        '--name', 'elmocut',
        '--paths', 'src',
        '--add-data', f'exe{os.sep}manuf{os.pathsep}manuf',
    ]
    if not is_gui:
        cmd.append('--console')
    else:
        cmd.append('--windowed')
    if os.path.isfile(os.path.join('data', 'icon.png')):
        cmd.extend(['--icon', os.path.join('data', 'icon.png')])
    for mod in excluded_modules:
        cmd.extend(['--exclude-module', mod])
    cmd.append(os.path.join('src', 'elmocut.py'))

    subprocess.run(cmd, check=True)

    os.makedirs('output', exist_ok=True)
    dist_bundle = os.path.join('dist', 'elmocut')
    app_out = os.path.join('output', 'elmoCut')
    if os.path.exists(app_out):
        shutil.rmtree(app_out)
    shutil.move(dist_bundle, app_out)

    print('>>> [dpkg-deb] Packaging .deb installer...')
    deb_path = stage_deb_package(app_out, 'output', version)

    for tmp_dir in ('dist', 'build'):
        if os.path.exists(tmp_dir):
            shutil.rmtree(tmp_dir)
    if os.path.exists('elmocut.spec'):
        os.remove('elmocut.spec')

    end = time.time()
    print(f'>>> Finished in {int(end - start)} seconds')
    print(f'>>> Bundle: {app_out}')
    print(f'>>> Debian package: {deb_path}')
    if not no_pause:
        input('\nSee your files at "output/"')


def build_windows(version, is_gui=True, no_pause=False):
    app_name = 'elmoCut'
    app_guid = '31430AA0-C0A7-4598-991B-E3B2CD961817'
    constants_path = 'src\\constants.py'

    _update_constants_version(constants_path, version)

    cur_dir = os.path.dirname(os.path.abspath(__file__))
    if cur_dir and not cur_dir.endswith('\\'):
        cur_dir += '\\'

    ver_txt = version_file.format(version, version_format(version), app_name)
    spec_txt = sepc_file.format(
        cur_dir.replace('\\', '\\\\'),
        excluded_binaries,
        excluded_upx,
        excluded_modules,
        not is_gui,
        app_name,
    )

    with open('tmp.txt', 'w', encoding='utf-8') as f:
        f.write(ver_txt)
    with open('tmp.spec', 'w', encoding='utf-8') as f:
        f.write(spec_txt)

    start = time.time()

    print('>>> [PyInstaller] Converting project to exe')
    os.system(f'"{sys.executable}" -m PyInstaller tmp.spec --noconfirm')

    app_path = f'output\\{app_name}\\'
    platforms_dlls = app_path + 'PyQt6\\Qt6\\plugins\\platforms\\'
    bin_dlls = app_path + 'PyQt6\\Qt6\\bin\\'
    pyd_dlls = app_path + 'PyQt6\\'

    os.system('taskkill /f /im elmoCut.exe')

    if os.path.exists(app_path):
        shutil.rmtree(app_path)

    os.makedirs('output', exist_ok=True)
    os.rename('dist\\' + app_name, app_path)

    os.makedirs(app_path + 'manuf', exist_ok=True)
    shutil.copy('exe\\manuf', app_path + 'manuf\\manuf')

    print('>>> Removing unnecessary files')
    if os.path.isdir(platforms_dlls):
        for dll in os.listdir(platforms_dlls):
            if 'qwindows.dll' not in dll:
                os.remove(platforms_dlls + dll)

    if os.path.isdir(bin_dlls):
        for dll in os.listdir(bin_dlls):
            if dll in excluded_binaries:
                os.remove(bin_dlls + dll)

    if os.path.isdir(pyd_dlls):
        for dll in os.listdir(pyd_dlls):
            if dll in excluded_binaries:
                os.remove(pyd_dlls + dll)

    for rm in [
        'dist',
        'build',
        app_path + 'PyQt6\\Qt6\\translations',
        app_path + 'PyQt6\\Qt6\\plugins\\imageformats',
        app_path + 'PyQt6\\Qt6\\plugins\\iconengines',
        app_path + 'PyQt6\\Qt6\\plugins\\generic',
    ]:
        if os.path.exists(rm):
            shutil.rmtree(rm)

    for _dir in os.listdir(app_path):
        if _dir.endswith('.dist-info'):
            try:
                shutil.rmtree(os.path.join(app_path, _dir))
            except Exception:
                pass

    files_list = []
    iss_cmd = 'Source: "{}"; DestDir: "{{app}}{}"; Flags: ignoreversion '
    for item in os.listdir(app_path):
        if os.path.isdir(app_path + item):
            if any(os.path.isdir(f'{app_path}{item}\\{inner}') for inner in os.listdir(app_path + item)):
                files_list.append(iss_cmd.format(app_path + item + '\\*', f'\\{item}') + 'recursesubdirs createallsubdirs')
            else:
                files_list.append(iss_cmd.format(app_path + item + '\\*', f'\\{item}'))
        else:
            files_list.append(iss_cmd.format(app_path + item, ''))

    iss_txt = iss_file.format(
        cur_dir,
        version,
        '.'.join(map(str, version_format(version))),
        app_name,
        app_guid,
        '\n'.join(files_list),
    )

    with open('tmp.iss', 'w', encoding='utf-8') as f:
        f.write(iss_txt)

    print('>>> [Inno Setup] Packaging exe inside Setup file')
    iscc_cmd = shutil.which('iscc') or shutil.which('ISCC')
    if not iscc_cmd:
        candidates = [
            os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Programs', 'Inno Setup 6', 'ISCC.exe'),
            r'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
            r'C:\Program Files\Inno Setup 6\ISCC.exe',
        ]
        iscc_cmd = next((p for p in candidates if p and os.path.isfile(p)), None)

    if iscc_cmd:
        print(f'>>> Using Inno Setup: {iscc_cmd}')
        subprocess.run([iscc_cmd, 'tmp.iss'], check=True)
    else:
        print('>>> [Warning] Inno Setup (ISCC.exe) not found — skipping Setup installer.')

    for tmp_f in ('tmp.txt', 'tmp.spec', 'tmp.iss'):
        if os.path.exists(tmp_f):
            os.remove(tmp_f)

    end = time.time()
    print('>>> Finished in', int(end - start), 'seconds')
    if not no_pause:
        input('\nSee your files at "output\\"')


def main(argv=None):
    cur_dir = os.path.dirname(os.path.abspath(__file__))
    if cur_dir:
        os.chdir(cur_dir)

    default_ver = _read_current_version(os.path.join('src', 'constants.py'))

    parser = argparse.ArgumentParser(description='Build elmoCut for Windows or Linux (.deb).')
    parser.add_argument('--version', default=None, help=f'Version x.y.z (default: {default_ver})')
    parser.add_argument('--console', action='store_true', help='Build with console window enabled')
    parser.add_argument('--gui', action='store_true', help='Build GUI-only (default)')
    parser.add_argument('--no-pause', action='store_true', help='Do not wait for Enter at the end')
    args = parser.parse_args(argv)

    if args.console:
        is_gui = False
    elif args.gui:
        is_gui = True
    elif sys.stdin.isatty():
        is_gui = not bool(input('Press Enter for GUI, or anything for Console: '))
    else:
        is_gui = True

    if args.version is not None:
        version = args.version
    elif sys.stdin.isatty():
        entered = input(f'Enter version [{default_ver}]: ').strip()
        version = entered or default_ver
    else:
        version = default_ver

    try:
        parts = [int(x) for x in version.split('.')]
        if len(parts) != 3:
            raise ValueError('expected x.y.z')
    except Exception:
        print('Wrong version format! Expected x.y.z')
        sys.exit(1)

    if IS_WINDOWS:
        build_windows(version, is_gui=is_gui, no_pause=args.no_pause)
    else:
        build_linux(version, is_gui=is_gui, no_pause=args.no_pause)


if __name__ == '__main__':
    main()
