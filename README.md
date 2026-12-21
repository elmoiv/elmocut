<h1 align="center">
  <br>
  <a href="https://github.com/elmoiv/elmocut"><img src="https://github.com/elmoiv/elmocut/blob/main/data/icon.png?raw=true" alt="elmoCut icon"></a>
  <br>
  elmoCut
  <br>
</h1>
<h4 align="center">Eye candy dual-stack (IPv4 &amp; IPv6) ARP/NDP spoofer &amp; URL watcher for Windows &amp; Linux</h4>

<p align=center>
  <a target="_blank" href="https://github.com/elmoiv/elmocut/releases/latest" title="Latest release">
    <img src="https://img.shields.io/github/v/release/elmoiv/elmocut">
  </a>
  <a target="_blank" href="https://sourceforge.net/projects/elmocut/files/stats/timeline" title="SourceForge Downloads">
    <img src="https://img.shields.io/sourceforge/dt/elmocut?label=SourceForge">
  </a>
  <a target="_blank" href="https://github.com/elmoiv/elmocut/releases/latest" title="GitHub Downloads">
    <img src="https://img.shields.io/github/downloads/elmoiv/elmocut/total.svg?label=GitHub">
  </a>
  <a target="_blank" href="LICENSE" title="License: MIT">
    <img src="https://img.shields.io/github/license/elmoiv/elmocut">
  </a>
</p>
<p align=center>
  
  <a href="https://sourceforge.net/projects/elmocut/" target="_blank">
    <img src="https://sourceforge.net/cdn/syndication/badge_img/3324963/oss-open-source-excellence-black?achievement=oss-open-source-excellence&r=https://sourceforge.net/p/elmocut/admin/files/badges/" alt="elmoCut - Eye candy ARP spoofer for Windows | SourceForge" style="width: 120px; height: 120px;" width="120" height="120" />
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://sourceforge.net/projects/elmocut/" target="_blank">
    <img src="https://sourceforge.net/cdn/syndication/badge_img/3324963/oss-community-leader-black?achievement=oss-community-choice&r=https://sourceforge.net/p/elmocut/admin/files/badges/" alt="elmoCut - Eye candy ARP spoofer for Windows | SourceForge" style="width: 120px; height: 120px;" width="120" height="120" />
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://sourceforge.net/projects/elmocut/" target="_blank">
    <img src="https://sourceforge.net/cdn/syndication/badge_img/3324963/oss-community-choice-black?achievement=oss-community-choice&r=https://sourceforge.net/p/elmocut/admin/files/badges/" alt="elmoCut - Eye candy ARP spoofer for Windows | SourceForge" style="width: 120px; height: 120px;" width="120" height="120" />
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://sourceforge.net/projects/elmocut/" target="_blank">
    <img src="https://sourceforge.net/cdn/syndication/badge_img/3324963/oss-sf-favorite-black?achievement=oss-sf-favorite&r=https://sourceforge.net/p/elmocut/admin/files/badges/" alt="elmoCut - Eye candy ARP spoofer for Windows | SourceForge" style="width: 120px; height: 120px;" width="120" height="120" />
  </a>
</p>


<hr>
<p align="center">
  <a href="#disclaimer">Disclaimer</a> &bull;
  <a href="#screenshots">Screenshots</a> &bull;
  <a href="#description">Description</a> &bull;
  <a href="#features">Features</a> &bull;
  <a href="#limitations">Limitations</a> &bull;
  <a href="#download">Download</a> &bull;
  <a href="#requirements">Requirements</a> &bull;
  <a href="#manual">Manual</a> &bull;
  <a href="#run-from-source">Run From Source</a> &bull;
  <a href="#build-from-source">Build From Source</a> &bull;
  <a href="#todo">TODO</a> &bull;
  <a href="#contribution">Contribution</a> &bull;
  <a href="#license">License</a>
</p>
<hr>

## Disclaimer
**The use of this software is done at your own discretion and risk and with agreement that you will be solely responsible for any damage to your/others computer system or loss of data that may/will result from such activities**

## Screenshots

<table>
  <tr>
    <th colspan="3">
      <samp><h3>Main window</h3></samp>
    </th>
  </tr>
  <tr>
    <th colspan="3">
      <img src="https://github.com/elmoiv/elmocut/blob/main/data/preview.png?raw=true" alt="Settings window">
    </th>
  </tr>
  <tr>
    <th>
      <samp><h3>Settings window</h3></samp>
    </th>
    <th>
      <samp><h3>Tray Icon</h3></samp>
    </th>
    <th>
      <samp><h3>Tray menu</h3></samp>
    </th>
  </tr>
  <tr>
    <th>
      <img src="https://github.com/elmoiv/elmocut/blob/main/data/preview-settings.png?raw=true" alt="Settings window">
    </th>
    <th>
      <img src="https://github.com/elmoiv/elmocut/blob/main/data/preview-tray.png?raw=true" alt="Tray icon">
    </th>
    <th>
      <img src="https://github.com/elmoiv/elmocut/blob/main/data/preview-tray-menu.png?raw=true" alt="Tray icon menu">
    </th>
  </tr>
</table>

## Description
elmoCut aims to make arp spoofing easy for all users with all the hard work done under the hood.

One of it's main features is to use as low CPU and RAM usage as possible while offering nearly the same results as other closed source spoofers.


## Features
- Clean PyQt6 UI with Dark/Light themes, live device search (`Ctrl+F`), and keyboard shortcuts (`F5`, `Delete`, `Ctrl+Shift+K`, `Ctrl+Shift+U`).
- Full **cross-platform support** for **Linux** and **Windows** (locale-independent — works on English, German, French, Spanish, etc.).
- Full **dual-stack IPv4 & IPv6** support:
  - Discovers IPv4, dual-stack, and IPv6-only devices in any IPv4 subnet (`10.x`, `172.16–31.x`, `192.168.x`, `/30`–`/20`, and `/24`-windowed `/16`/`/8`).
  - Displays device hostnames in a unified **`Hostname / Nickname`** column (resolved via reverse DNS, local hostname, DHCP sniffer, `avahi-resolve`, and NetBIOS NBSTAT) with automatic local DNS suffix hiding (e.g. `IPhone.fritz.box` → `IPhone`, while keeping `fritz.box` intact); setting a custom nickname overrides the hostname and persists across sessions.
  - Dual-stack ARP (IPv4) + NDP (`ICMPv6ND_NA`) spoofing and restoration on exit/stop.
  - Automatic dual-stack forwarding (including temporary `iptables`/`ip6tables` `FORWARD` rules on Linux so UFW does not drop sniffed traffic, and `accept_ra=2` for IPv6).
- **Per-device Bandwidth Throttling**: Set Download & Upload limits (KB/s) directly inside the Device window (Linux kernel `tc` HTB + Windows userspace token-bucket forwarder). Throttled devices are highlighted in **orange** in the main list.
- **Multi-selection & Persistent Whitelist**: Select multiple devices (`Ctrl+Click`, `Shift+Click`, click-drag, or `Select All` / `Ctrl+A` for visible filtered rows) to kill/unkill together. Whitelist trusted devices via right-click menu or `DeviceWindow` to protect them from `Kill` / `Kill All` (**blue** row highlight).
- **Opt-in Auto-Kill for New Hosts & Online/Offline Timer**: Automatically block newly discovered non-whitelisted devices (**Settings → Auto-kill newly discovered devices**), and schedule per-device countdown timers (**Block for / Allow for**) inside `DeviceWindow`.
- Live background device discovery (passively adds newly appearing devices via ARP, NDP, and DHCP without waiting for a manual scan).
- Enhanced **URL / Traffic Watcher**:
  - MAC-based capture capturing both IPv4 and rotating IPv6 privacy addresses.
  - Explicit **IPv4 / IPv6 labels** and DNS query types (`DNS (IPv4 · A)`, `DNS (IPv6 · AAAA)`, `HTTPS (IPv4)`, `HTTPS (IPv6)`, `QUIC (IPv4)`, `QUIC (IPv6)`, `HTTP (IPv4)`, `DoT (IPv6)`, etc.).
  - Passive **QUIC / HTTP/3 Initial SNI extraction** (UDP 443, RFC 9001 v1 & RFC 9369 v2) without MITM or certificates.
  - Multi-segment TLS ClientHello reassembly (supports post-quantum ML-KEM/Kyber ClientHellos on modern iOS/macOS).
  - Live filter bar, IPv4/IPv6/DNS/HTTPS/QUIC counters, **real-time Download/Upload speed graph**, Clear button, and CSV export.
  - Every field in both tables and the device window is copyable (single-click, `Ctrl+C`, right-click Copy Cell / Copy Row).
- Switch between available network interfaces.
- Re-kill devices that changed their IP during block.
- Remember killed devices before exit.
- Start with OS (Windows registry or Linux XDG autostart `.desktop`) and run minimized in tray.

## Limitations
- Requires administrator/root privileges (or `CAP_NET_RAW` + `CAP_NET_ADMIN` on Linux) for packet capture/injection and forwarding.
- Encrypted transports (DoH, iCloud Private Relay, ECH / Encrypted Client Hello) hide inner hostnames.
- Active ARP and Ping scans are manual (passive background discovery automatically picks up newly active devices via ARP/NDP/DHCP).

## Download
- GitHub:

<a href="https://github.com/elmoiv/elmocut/releases/latest"><img src="https://github.com/elmoiv/elmocut/blob/main/data/download.png?raw=true" alt="download elmoCut" width=50></a>

- SourceForge:

[![Download elmocut](https://a.fsdn.com/con/app/sf-download-button)](https://sourceforge.net/projects/elmocut/files/latest/download)


## Requirements
  - x64 Microsoft Windows >= 7
  - .NET Framework 3+
  - Visual C++ Redistributable Runtimes: [Download](https://www.techpowerup.com/download/visual-c-redistributable-runtime-package-all-in-one/)
  - Npcap: [Download](https://nmap.org/npcap/dist/npcap-1.10.exe)

## Manual
<table>
  <tr>
    <th><samp>Button</samp></th>
    <th><samp>Description</samp></th>
    <th><samp>Notes</samp></th>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/scan_easy.png?raw=true" alt="ARP Scan" width="80px"></td>
    <td><samp>Perform ARP Scan</samp></td>
    <td><samp>Fast but not all devices are detected</samp></td>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/scan_hard.png?raw=true" alt="Ping Scan" width="80px"></td>
    <td><samp>Perform Ping Scan</samp></td>
    <td><samp>Slower than ARP but all devices are detected (HIGH CPU USAGE)</samp></td>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/kill.png?raw=true" alt="ARP Scan" width="80px"></td>
    <td><samp>Block the selected device from accessing internet</samp></td>
    <td><samp>-</samp></td>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/unkill.png?raw=true" alt="ARP Scan" width="80px"></td>
    <td><samp>Allow the Blocked device to access internet</samp></td>
    <td><samp>-</samp></td>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/killall.png?raw=true" alt="ARP Scan" width="80px"></td>
    <td><samp>Block all connected devices</samp></td>
    <td><samp>-</samp></td>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/unkillall.png?raw=true" alt="ARP Scan" width="80px"></td>
    <td><samp>Allow all blocked devices</samp></td>
    <td><samp>-</samp></td>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/settings.png?raw=true" alt="ARP Scan" width="80px"></td>
    <td><samp>View elmoCut settings window</samp></td>
    <td><samp>-</samp></td>
  </tr>
  <tr>
    <td><img src="https://github.com/elmoiv/elmocut/blob/main/assets/about.png?raw=true" alt="ARP Scan" width="80px"></td>
    <td><samp>view elmoCut about window</samp></td>
    <td><samp>-</samp></td>
  </tr>
</table>

### Device Row Colors

| Row Color | Meaning |
| :--- | :--- |
| 🟢 **Green** | **Your own device (`Me`)** (protected admin device) |
| 🟡 **Yellow** | **Watched** (URL / traffic watcher is actively capturing this device) |
| 🟠 **Orange** | **Bandwidth-limited** (Download and/or Upload speed is actively throttled) |
| 🔴 **Red** | **Killed** (blocked from internet access via ARP/NDP spoofing) |
| 🔵 **Blue** | **Whitelisted** (protected from `Kill` and `Kill All`) |
| 🟣 **Purple** | **Router / Gateway** (protected admin device) |
| ⚪ **Default (no highlight)** | **Normal active device** (connected, not blocked, watched, or throttled) |
 
## Run From Source

### Linux
- **Requirements**:
  - Python >= 3.10 (with `venv`)
  - `iproute2` (`ip`), `iputils-ping` (`ping`), `libpcap`
  - Qt6 runtime libraries (on Debian/Ubuntu/Parrot: `libxcb-cursor0`, `libxkbcommon-x11-0`, `libegl1`, `libgl1`)
  - Root privileges (via `sudo` / `pkexec`) or `CAP_NET_RAW` + `CAP_NET_ADMIN` capabilities
- **Setup**:
  ```bash
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
  ```
- **Run**:
  ```bash
  ./run_linux.sh
  ```
  - Pass `--no-elevate --no-priv-check` to inspect the UI without root privileges (network actions require root/capabilities).
  - Alternatively, grant capabilities once to avoid `sudo` on every launch:
    ```bash
    sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
    ```
- **Build `.deb` installer**:
  ```bash
  .venv/bin/pip install pyinstaller
  ./build_linux.sh --no-pause
  ```
  Creates `output/elmocut_<version>_<arch>.deb` (includes `.desktop` entry and `pkexec` Polkit policy).
- **Config location**: `~/.config/elmocut/elmocut.json` (override with `ELMOCUT_CONFIG_DIR`).
- **Autostart**: `~/.config/autostart/elmocut.desktop`.
- **Tests**:
  ```bash
  .venv/bin/pip install pytest
  QT_QPA_PLATFORM=offscreen .venv/bin/pytest -v
  ```

### Windows
 - Install requirements via pip: `pip install -r requirements.txt`
 - Ensure that `pyuic6` is in PATH
 - Click on `run_windows.bat`

## Build From Source
- **Linux (`.deb` + bundle)**:
  - Install `pyinstaller` (`pip install pyinstaller`) and ensure `dpkg-deb` is available
  - Run `./build_linux.sh` (calls `build.py`)
- **Windows (`.exe` + Inno Setup installer)**:
  - **Required**:
    - PyInstaller: `pip install pyinstaller`
    - MinGW-w64 gcc compiler: [Download](https://netix.dl.sourceforge.net/project/mingw-w64/Toolchains%20targetting%20Win32/Personal%20Builds/mingw-builds/installer/mingw-w64-install.exe)
  - **Optionals**:
    - UPX: [Download](https://github.com/upx/upx/releases/download/v3.96/upx-3.96-win64.zip)
    - Inno Setup: [Download](https://files.jrsoftware.org/is/6/innosetup-6.0.3.exe)

***Make sure that all of the above are in PATH in order to build elmoCut without issues***

Now run: `build_windows.bat`


## TODO
* [x] ***Work properly on any Windows language.***
* [x] ***Control download and upload limit of connected devices.***
* [ ] Protect elmoCut user from other spoofers.
* [x] ***Select between available interfaces.***
* [x] ***Dump traffic from any device.***
* [ ] Background live connection checker.
* [x] ***Background live devices discovery.***
* [x] ***Extend scan for all subnet masks.***

## Donation
If you find this project helpful, you can give me a cup of coffee :) 

<a href="https://www.buymeacoffee.com/elmoiv" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/default-orange.png" alt="Buy Me A Coffee" height="41" width="174"></a>&nbsp;&nbsp;<a href="https://www.paypal.me/elmoiv" target="_blank"><img src="https://www.paypalobjects.com/en_US/i/btn/btn_donateCC_LG.gif" alt="Donate via PayPal" height="41" width="174"></a>

## Contribution
Please contribute! If you want to fix a bug, suggest improvements, or add new features to the project, just [open an issue](https://github.com/elmoiv/elmocut/issues) or send me a pull request.

## Stargazers over time
[![Stargazers over time](https://starchart.cc/elmoiv/elmocut.svg)](https://starchart.cc/elmoiv/elmocut)


## License
[![GNU GPLv3 Image](https://www.gnu.org/graphics/gplv3-127x51.png)](https://www.gnu.org/licenses/gpl-3.0.en.html)  
elmoCut is Free Software: You can use, study share and improve it at your will. Specifically you can redistribute and/or modify it under the terms of the [GNU General Public License](https://www.gnu.org/licenses/gpl.html) as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
