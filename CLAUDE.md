# CLAUDE.md

给在这个仓库里工作的每一个 Claude 会话看的说明（本地会话、云端会话都一样）。

## 多会话协作：先读、后写共享笔记

这个项目同时有好几个对话在做，它们**互相看不到对方的聊天记录**。唯一共享的是这个仓库。所以：

1. **开始工作前**：先 `git pull`，再读 [`docs/NOTES.md`](docs/NOTES.md)，了解其他会话做过什么、定过什么。
2. **做完一件值得记的事后**（定了方案、改了代码、查到结论、用户拒绝了某个提议），在 `docs/NOTES.md` 的「会话日志」**最上面**追加一条，格式见该文件。用户做出的决定写进「已定的决定」。
3. **提交并推送**笔记，别的会话才能看到。云端会话推到自己的 `claude/...` 分支后要合并进 `main`；本地会话按用户习惯提交到 `main` 或分支。
4. 笔记只写结论和原因，不要贴整段对话；**不要写入密钥、令牌、个人信息**（仓库会公开）。

## 项目概况

- **是什么**：Windows 小工具，让《使命召唤》（MW / 战区，Xbox PC 版和 Steam 版）只匹配用户勾选地区的机房。按 Google 云 / Azure / Vultr 官方按地区划分的 IP 段，用 Windows 防火墙屏蔽没勾选的地区，只针对 `cod.exe` 的 UDP。
- **主程序**：`cod_geofence.py`（单文件，tkinter 界面，约 2100 行，只用标准库），版本号在 `APP_VERSION`。
- **数据**：`geofence_seed.json`（机房库种子）、`geofence_ranges.json`（打包进 exe 的 IP 段）。运行时数据在 `%APPDATA%\CODGeofence`。
- **研究脚本**：`tools/cod_capture.py`、`tools/cod_analyze.py`（抓包分析，普通用户不需要）。
- **编译**：`pip install pyinstaller` 然后 `./build.ps1`，产物 `dist/CODGeofence.exe`；推送 `v*` 标签时 `.github/workflows/release.yml` 自动编译发布。
- **运行环境**：只能在 Windows 上真正运行（用到 `winreg`、`ctypes.windll`、`netsh`、`pktmon`，需要管理员权限）。云端 Linux 容器里只能读代码、做静态检查，不能实际运行。
- **原则**：不注入游戏、不读写游戏内存、不改游戏文件、不装第三方驱动。改动不要破坏这一点。
- **界面和文档**：界面只有中文；README 中英双语，改 README 两部分都要同步。
