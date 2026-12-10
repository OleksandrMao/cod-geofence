# COD Geofence（COD 机房围栏）

[中文](#中文) | [English](#english)

> **非官方工具，与 Activision / Call of Duty 无任何关联。使用风险自负。**
> **Unofficial tool, not affiliated with Activision or Call of Duty. Use at your own risk.**

---

## 中文

一个 Windows 小工具：让《使命召唤》（现代战争 / 战区，Xbox PC 版和 Steam 版）**只匹配你勾选的地区机房**，比如在马来西亚只打新加坡服，不再被丢到欧洲、美国的高延迟服务器。

效果类似 Netduma 路由器的 Geo-Filter，或国内加速器的"锁区"，但不需要额外硬件，也不走代理。

### 原理（全部来自实测抓包）

1. **游戏在启动、连上线时，会一次性对全球约 64 个机房做 UDP 测速**，之后的匹配都按这次的结果来；大约每 20–30 分钟（一般在两局之间）会再测一次。
2. **测速用的 IP 每次都会换**（同一个机房每次换一台云服务器），所以按 IP 屏蔽是没用的。
3. 但这些机房全部在 **Google 云 / 微软 Azure / Vultr** 三家的固定城市里。工具用三家官方公布的"按地区划分的 IP 段"，把你**没勾选的地区整段屏蔽**（只针对游戏程序 `cod.exe`，不影响其他软件）。
4. 游戏测不通被屏蔽的机房，就只会在你勾选的机房里匹配。

### 功能

- 按大区 / 小区 / 单个机房勾选：亚洲（新加坡、香港、台湾、日本、韩国…）、欧洲（欧西 / 欧中 / 欧北 / 欧东）、北美（美西 / 美中 / 美东）、大洋洲、中东、南美、非洲
- **游戏测速**：游戏启动时自己测的延迟（pktmon 抓包计算往返时间），每次启动自动核对"这次哪些机房测得通"
- **工具测速**：不用开游戏，ping 每个机房同一厂商、同一城市的官方测速点（和游戏测的通常只差 1–2ms）
- 对局中显示当前服务器在哪、多少延迟
- **组队模式**：测速完成后自动放开，能进队友所在的任何服务器
- 工具内直接启动 Xbox 版 / Steam 版
- **打开工具才生效，关闭（或崩溃）自动恢复**；规则写入后会读回核对
- 日志按天保存在 `%APPDATA%\CODGeofence\logs`

### 它会对你的电脑做什么

- 添加名为 `CODGEOFENCE` 的 Windows 防火墙规则（只针对 `cod.exe` 的 UDP），关闭工具时删除
- 运行 Windows 自带的 `pktmon` 读取 UDP 包头，用来识别游戏测速和当前服务器
- 数据保存在 `%APPDATA%\CODGeofence`
- **不注入游戏、不读写游戏内存、不修改游戏文件、不安装第三方驱动**

### 使用方法

1. 从 Releases 下载 `CODGeofence.exe`（或用源码运行，见下文），双击运行，同意管理员权限
2. 勾选要保留的机房，点【应用围栏】
3. 点【▶ 启动 Xbox 版 / Steam 版】启动游戏（或自己启动）
4. 进大厅后看右侧"上次启动核对"：应显示"✔ 全部在围栏内"
5. 改了围栏：重启游戏立刻生效，或等游戏下次自己重新测速

### 系统要求

- Windows 10 2004 及以上 / Windows 11（需要自带的 `pktmon`）
- 管理员权限
- 源码运行：Python 3.10+（自带 tkinter），无第三方依赖

```powershell
python cod_geofence.py
```

### 自己编译 exe

```powershell
pip install pyinstaller
./build.ps1
```

生成的文件在 `dist/CODGeofence.exe`。推送 `v*` 标签时，GitHub Actions 会自动编译并发布到 Releases。

### 已知限制

- 延迟很高的地区（比如从东南亚锁欧服、美服，150ms 以上）可能要排 5–10 分钟以上：游戏匹配是从低延迟开始、随等待时间逐步放宽的
- 机房勾得太少也很难匹配；游戏也不是每次都测全部机房
- 组队模式放开后，如果游戏重新测速，这次会测到所有机房，之后的匹配就不再受围栏限制（游戏退出后自动恢复）
- 中东地区的"工具测速"会比游戏实测偏高约 50ms
- 游戏更新可能改变测速方式或机房列表，届时需要更新本工具
- 未签名的 exe 可能被杀毒软件误报；介意的话请用源码运行

### 用到的公开数据

- [Google Cloud IP 段](https://www.gstatic.com/ipranges/cloud.json)、[Azure Service Tags](https://www.microsoft.com/en-us/download/details.aspx?id=56519)、[Vultr Geofeed](https://geofeed.constant.com/?json)、[AWS IP 段](https://ip-ranges.amazonaws.com/ip-ranges.json)
- 新机房 / 服务器的位置查询使用 [ip-api.com](https://ip-api.com)（免费版仅限非商业用途，有频率限制）

### tools/

`cod_capture.py` 和 `cod_analyze.py` 是研究用的抓包和分析脚本（本工具的原理就是用它们分析出来的），普通用户不需要。

---

## English

A small Windows tool that makes Call of Duty (Modern Warfare / Warzone, Xbox PC and Steam versions) **match only in the datacenter regions you choose** — e.g. Singapore only when playing from Malaysia — instead of sending you to high-ping servers in Europe or the US.

Similar to a Netduma router's Geo-Filter, without extra hardware and without a proxy.

### How it works (all from packet captures)

1. **When the game starts and goes online, it runs a one-off UDP latency test against ~64 datacenters worldwide**; matchmaking uses those results. It re-tests roughly every 20–30 minutes (usually between matches).
2. **The test IPs change every launch** (a different cloud VM per datacenter each time), so blocking individual IPs does not work.
3. All of these datacenters live in fixed regions of **Google Cloud / Microsoft Azure / Vultr**. The tool uses the providers' official per-region IP lists and **blocks every region you did not select** — only for the game executable `cod.exe` (UDP), nothing else is affected.
4. Blocked datacenters fail the game's latency test, so the game only matches you in the ones you kept.

### Features

- Select by continent / sub-region / single datacenter (Asia, Europe West/Central/North/East, US West/Central/East, Oceania, Middle East, South America, Africa)
- **Game latency**: the RTT measured by the game itself at launch (via pktmon), with an automatic per-launch check of which datacenters responded
- **Quick latency test** without launching the game: pings official test endpoints of the same provider in the same city (usually within 1–2 ms of the game's numbers)
- Shows the current match server and its location
- **Party mode**: lifts the block after the launch test so you can join friends anywhere
- Launch the Xbox or Steam version from the tool
- **Active only while the tool is open** — closing (or a crash) removes everything; rules are read back and verified after writing
- Daily logs in `%APPDATA%\CODGeofence\logs`

### What it does to your PC

- Adds Windows Firewall rules named `CODGEOFENCE` (UDP, `cod.exe` only), removed when the tool closes
- Runs the built-in `pktmon` to read UDP packet headers (to detect the game's latency test and the current server)
- Stores data in `%APPDATA%\CODGeofence`
- **No injection, no game memory access, no game file changes, no third-party drivers**

### Usage

1. Download `CODGeofence.exe` from Releases (or run from source), accept the admin prompt
2. Tick the datacenters to keep, click 应用围栏 (Apply fence)
3. Launch the game from the tool (or as usual)
4. In the lobby, the "last launch check" should say all responding datacenters are inside the fence
5. After changing the fence: restart the game, or wait for the game's next re-test

The UI is currently Chinese only.

### Requirements

- Windows 10 2004+ / Windows 11 (built-in `pktmon`), administrator rights
- From source: Python 3.10+ with tkinter, no third-party packages — `python cod_geofence.py`

### Build

```powershell
pip install pyinstaller
./build.ps1
```

Output: `dist/CODGeofence.exe`. Pushing a `v*` tag builds and publishes a release via GitHub Actions.

### Known limitations

- High-ping regions (150 ms+) can take 5–10+ minutes to find a match: the game starts with a low ping limit and relaxes it over time
- Selecting very few datacenters makes matching hard; the game does not always test every datacenter
- In party mode, a re-test after the block is lifted includes all datacenters, so matchmaking is no longer restricted until the game exits
- The quick test reads ~50 ms high for the Middle East
- Game updates may change the test protocol or the datacenter list
- The unsigned exe may trigger antivirus false positives; run from source if you prefer

### Data sources

Google Cloud, Azure Service Tags, Vultr geofeed and AWS IP ranges (public); location lookups of new servers via [ip-api.com](https://ip-api.com) (free tier, non-commercial, rate-limited).

## License

[MIT](LICENSE)
