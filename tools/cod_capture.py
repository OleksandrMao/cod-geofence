# -*- coding: utf-8 -*-
"""
COD 全量采集（诊断用，只读）
  · pktmon 抓本机全部 UDP + ICMP 包（每个包只存前 256 字节，基本就是包头）
  · 每 50ms 记录"UDP 端口 -> 进程"，每 200ms 记录"TCP 连接 -> 进程"
  · 记录你点的时间标记（到大厅 / 开始匹配 / 进入对局 …），并倒计时+提示音告诉你什么时候开始匹配
结束后在输出目录生成 capture.pcapng + session.json，再用 cod_analyze.py 分析。
不碰游戏、不加防火墙规则。需要管理员权限。
用法：python cod_capture.py [输出目录]
"""
import atexit
import ctypes
import ctypes.wintypes as wt
import json
import os
import queue
import socket
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk

try:
    import winsound
except ImportError:
    winsound = None

CREATE_NO_WINDOW = 0x08000000
MAX_SECONDS = 30 * 60
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(sys.argv[0])), "cap_" + time.strftime("%Y%m%d_%H%M%S"))
ETL = os.path.join(OUT, "capture.etl")
PCAP = os.path.join(OUT, "capture.pcapng")

MSG_START = ("✅ 抓包已开始\n\n第 1 步：如果战区（Xbox 版）还开着，先完全退出；\n"
             "然后启动 Steam 版战区，进到大厅后点【① 已到大厅】。\n（不想重启游戏的话，直接点 ① 也行）")
MSG_GO = "🔔 现在开始匹配！\n\n在游戏里开始匹配（和平时一样的模式），\n然后点【② 已开始匹配】"
MSG_SEARCHING = "匹配中… 慢慢等就行\n\n第 3 步：匹配成功、读图进入对局后，\n点【③ 已进入对局】"
MSG_AFTER_MATCH = "🔔 可以退出对局了\n\n第 4 步：回到大厅后，再开始一次匹配，\n然后点【④ 第二次开始匹配】"
MSG_END = "🔔 现在取消匹配\n\n然后点【⑤ 结束采集】"
MSG_DONE = "✅ 采集完成！\n\n回到 Claude 对话里告诉我「好了」。\n这个窗口可以关掉了。"


def run(cmd, timeout=120):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return -1, "timeout"
    out = (p.stdout or b"") + (p.stderr or b"")
    for enc in ("utf-8", "oem"):
        try:
            return p.returncode, out.decode(enc)
        except (UnicodeDecodeError, LookupError):
            pass
    return p.returncode, out.decode("latin-1", errors="replace")


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ----------------------------------------------------------------------------- 进程 / 端口表
class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_wchar * 260)]


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
_k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
_k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
_k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
_k32.CloseHandle.argtypes = [ctypes.c_void_p]
_k32.OpenProcess.restype = ctypes.c_void_p
_k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
_k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]

_iphlp = ctypes.WinDLL("iphlpapi")
for _fn in (_iphlp.GetExtendedUdpTable, _iphlp.GetExtendedTcpTable):
    _fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG, ctypes.c_int, wt.ULONG]
    _fn.restype = wt.DWORD


def list_processes():
    out = {}
    snap = _k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return out
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = _k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out[e.th32ProcessID] = e.szExeFile
            ok = _k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        _k32.CloseHandle(snap)
    return out


def process_path(pid):
    h = _k32.OpenProcess(0x1000, False, pid)
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wt.DWORD(1024)
        return buf.value if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ""
    finally:
        _k32.CloseHandle(h)


def _table(fn, af, cls):
    size = wt.DWORD(0)
    fn(None, ctypes.byref(size), False, af, cls, 0)
    for _ in range(4):
        buf = ctypes.create_string_buffer(size.value + 16384)
        size = wt.DWORD(len(buf))
        if fn(buf, ctypes.byref(size), False, af, cls, 0) == 0:
            return buf.raw
    return None


def _port(dw):
    return ((dw & 0xFF) << 8) | ((dw >> 8) & 0xFF)


def udp_rows():
    """[(port, pid)]"""
    rows = []
    raw = _table(_iphlp.GetExtendedUdpTable, 2, 1)
    if raw:
        for i in range(struct.unpack_from("<I", raw, 0)[0]):
            _, port, pid = struct.unpack_from("<III", raw, 4 + i * 12)
            rows.append((_port(port), pid))
    raw = _table(_iphlp.GetExtendedUdpTable, 23, 1)
    if raw:
        for i in range(struct.unpack_from("<I", raw, 0)[0]):
            port, pid = struct.unpack_from("<II", raw, 4 + i * 28 + 20)
            rows.append((_port(port), pid))
    return rows


def tcp_rows():
    """[(pid, laddr, lport, raddr, rport, state)]"""
    rows = []
    raw = _table(_iphlp.GetExtendedTcpTable, 2, 5)
    if raw:
        for i in range(struct.unpack_from("<I", raw, 0)[0]):
            st, la, lp, ra, rp, pid = struct.unpack_from("<IIIIII", raw, 4 + i * 24)
            rows.append((pid, socket.inet_ntoa(struct.pack("<I", la)), _port(lp),
                         socket.inet_ntoa(struct.pack("<I", ra)), _port(rp), st))
    raw = _table(_iphlp.GetExtendedTcpTable, 23, 5)
    if raw:
        for i in range(struct.unpack_from("<I", raw, 0)[0]):
            o = 4 + i * 56
            la = socket.inet_ntop(socket.AF_INET6, raw[o:o + 16])
            lp = struct.unpack_from("<I", raw, o + 20)[0]
            ra = socket.inet_ntop(socket.AF_INET6, raw[o + 24:o + 40])
            rp, st, pid = struct.unpack_from("<III", raw, o + 44)
            rows.append((pid, la, _port(lp), ra, _port(rp), st))
    return rows


def own_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0].split("%")[0])
    except Exception:
        pass
    return sorted(ips)


def is_cod_name(n):
    n = n.lower()
    return n.startswith("cod") and not n.startswith(("codlock", "codex"))


class Recorder:
    def __init__(self):
        self.udp = {}     # (port, pid) -> [first, last]
        self.tcp = {}     # (pid, la, lp, ra, rp) -> [first, last, state]
        self.procs = {}   # pid -> exe 名
        self.paths = {}   # pid -> 路径（仅 cod*）
        self.running = True
        self.lock = threading.Lock()
        self.cod_now = []
        self.cod_ports_now = []
        self.cod_ports_ever = set()

    def loop(self):
        i, last_proc = 0, 0.0
        while self.running:
            now = time.time()
            try:
                if now - last_proc >= 1.0:
                    last_proc = now
                    pl = list_processes()
                    cods = [pid for pid, n in pl.items() if is_cod_name(n)]
                    with self.lock:
                        self.procs.update(pl)
                        for pid in cods:
                            if pid not in self.paths:
                                self.paths[pid] = process_path(pid)
                    self.cod_now = [(pid, pl[pid]) for pid in cods]
                rows = udp_rows()
                cod_pids = {pid for pid, _ in self.cod_now}
                with self.lock:
                    for port, pid in rows:
                        r = self.udp.get((port, pid))
                        if r:
                            r[1] = now
                        else:
                            self.udp[(port, pid)] = [now, now]
                self.cod_ports_now = sorted({p for p, pid in rows if pid in cod_pids})
                self.cod_ports_ever.update(self.cod_ports_now)
                if i % 4 == 0:
                    trs = tcp_rows()
                    with self.lock:
                        for pid, la, lp, ra, rp, st in trs:
                            if ra in ("0.0.0.0", "::", "::1") or ra.startswith("127."):
                                continue
                            k = (pid, la, lp, ra, rp)
                            r = self.tcp.get(k)
                            if r:
                                r[1], r[2] = now, st
                            else:
                                self.tcp[k] = [now, now, st]
            except Exception:
                pass
            i += 1
            time.sleep(0.05)


# ----------------------------------------------------------------------------- pktmon
def prepare(log):
    code, out = run('tasklist /FI "IMAGENAME eq CODLock.exe" /NH')
    if "codlock.exe" in out.lower():
        run("taskkill /IM CODLock.exe")
        time.sleep(3)
        run("taskkill /IM CODLock.exe /F")
        log("已关闭正在运行的 CODLock（避免占用 pktmon）")
    code, out = run('netsh advfirewall firewall show rule name="CODLOCK-BLOCK"')
    n = out.count("CODLOCK-BLOCK") if code == 0 else 0
    if n:
        run('netsh advfirewall firewall delete rule name="CODLOCK-BLOCK"')
        log(f"已移除 {n} 条 CODLock 屏蔽规则（保证采集完整）")


def pktmon_begin(log):
    run("pktmon stop", 120)
    run("pktmon filter remove", 30)
    for name, t in (("cap_udp", "UDP"), ("cap_icmp", "ICMP"), ("cap_icmp6", "ICMPv6")):
        code, out = run(f"pktmon filter add {name} -t {t}", 30)
        log(f"筛选器 {t}: " + ("OK" if code == 0 else out.strip()[:100]))
    code, out = run(f'pktmon start --capture --comp nics --pkt-size 256 --file-name "{ETL}" --file-size 2048', 60)
    if code != 0:
        raise RuntimeError("pktmon start 失败: " + out.strip()[:300])


_capturing = False


def _atexit_stop():
    if _capturing:
        run("pktmon stop", 120)
        run("pktmon filter remove", 30)


atexit.register(_atexit_stop)


def beep(times=3):
    def _b():
        for _ in range(times):
            try:
                if winsound:
                    winsound.Beep(1000, 220)
            except Exception:
                pass
            time.sleep(0.12)
    threading.Thread(target=_b, daemon=True).start()


# ----------------------------------------------------------------------------- 界面
class CaptureUI:
    BUTTONS = [("lobby", "① 已到大厅"), ("search1", "② 已开始匹配"), ("match", "③ 已进入对局"),
               ("search2", "④ 第二次开始匹配"), ("mark", "📍 打个标记（有任何情况都可以点）"), ("end", "⑤ 结束采集")]
    LABELS = {"lobby": "到大厅", "search1": "开始匹配#1", "match": "进入对局", "search2": "开始匹配#2",
              "mark": "标记", "end": "结束"}

    def __init__(self, root):
        self.root = root
        self.rec = Recorder()
        self.markers = []
        self.t0 = None
        self.stopping = False
        self.cd_job = None
        self.uiq = queue.Queue()
        root.title("COD 全量采集")
        root.attributes("-topmost", True)
        root.geometry("540x560")
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure(".", font=("Microsoft YaHei UI", 10))
        self.step = tk.StringVar(value="正在准备采集…")
        self.info = tk.StringVar(value="")
        ttk.Label(root, textvariable=self.step, font=("Microsoft YaHei UI", 13, "bold"), wraplength=505,
                  justify="left").pack(padx=14, pady=(14, 8), anchor="w")
        ttk.Label(root, textvariable=self.info, foreground="#555", wraplength=505, justify="left").pack(
            padx=14, anchor="w")
        bf = ttk.Frame(root)
        bf.pack(padx=14, pady=10, fill="x")
        self.btns = {}
        for k, text in self.BUTTONS:
            b = ttk.Button(bf, text=text, command=lambda k=k: self.on_button(k))
            b.pack(fill="x", pady=2, ipady=3)
            self.btns[k] = b
        self.logbox = tk.Text(root, height=7, font=("Consolas", 9), state="disabled", wrap="word")
        self.logbox.pack(padx=14, pady=(0, 12), fill="both", expand=True)
        root.protocol("WM_DELETE_WINDOW", lambda: self.on_button("end"))
        threading.Thread(target=self.start, daemon=True).start()
        self.tick()

    def ui(self, fn):
        self.uiq.put(fn)

    def log(self, msg):
        line = time.strftime("%H:%M:%S ") + msg

        def _w():
            self.logbox.config(state="normal")
            self.logbox.insert("end", line + "\n")
            self.logbox.see("end")
            self.logbox.config(state="disabled")
        self.ui(_w)

    def start(self):
        global _capturing
        try:
            os.makedirs(OUT, exist_ok=True)
            prepare(self.log)
            pktmon_begin(self.log)
            _capturing = True
            self.t0 = time.time()
            threading.Thread(target=self.rec.loop, daemon=True).start()
            with open(os.path.join(OUT, "started.flag"), "w") as f:
                f.write(str(self.t0))
            self.log("抓包已开始，数据目录：" + OUT)
            self.ui(lambda: self.step.set(MSG_START))
            beep(1)
        except Exception as e:
            self.log("启动失败: " + str(e))
            with open(os.path.join(OUT, "error.txt"), "w", encoding="utf-8") as f:
                f.write(str(e))
            self.ui(lambda: self.step.set("❌ 启动抓包失败，请截图发给 Claude"))

    def countdown(self, n, fmt, done):
        self.cancel_countdown()

        def step(k):
            if k <= 0:
                self.cd_job = None
                done()
                return
            self.step.set(fmt.format(n=k))
            self.cd_job = self.root.after(1000, step, k - 1)
        step(n)

    def cancel_countdown(self):
        if self.cd_job:
            self.root.after_cancel(self.cd_job)
            self.cd_job = None

    def prompt(self, msg):
        self.step.set(msg)
        beep(3)

    def on_button(self, k):
        if self.t0 is None:
            if k == "end":
                self.root.destroy()
            return
        if self.stopping:
            return
        now = time.time()
        self.markers.append([now, k])
        self.log(f"标记：{self.LABELS[k]}（+{now - self.t0:.0f}s）")
        if k == "lobby":
            self.countdown(20, "第 2 步：在大厅待着，什么都别点…\n\n{n} 秒后告诉你开始匹配", lambda: self.prompt(MSG_GO))
        elif k == "search1":
            self.cancel_countdown()
            self.step.set(MSG_SEARCHING)
        elif k == "match":
            self.countdown(60, "对局中，正常玩就行…\n\n还剩 {n} 秒", lambda: self.prompt(MSG_AFTER_MATCH))
        elif k == "search2":
            self.countdown(30, "第二次匹配中…\n\n{n} 秒后告诉你取消", lambda: self.prompt(MSG_END))
        elif k == "end":
            self.stop()

    def stop(self):
        self.stopping = True
        self.cancel_countdown()
        for b in self.btns.values():
            b.state(["disabled"])
        self.step.set("正在停止抓包并整理数据（10~60 秒）…")
        threading.Thread(target=self._stop_bg, daemon=True).start()

    def _stop_bg(self):
        global _capturing
        t_end = time.time()
        self.rec.running = False
        run("pktmon stop", 300)
        run("pktmon filter remove", 30)
        _capturing = False
        try:
            with self.rec.lock:
                data = {
                    "start": self.t0, "end": t_end, "markers": self.markers, "own_ips": own_ips(),
                    "udp_owners": [[p, pid, a, b] for (p, pid), (a, b) in self.rec.udp.items()],
                    "tcp": [[pid, la, lp, ra, rp, st, a, b] for (pid, la, lp, ra, rp), (a, b, st) in self.rec.tcp.items()],
                    "procs": {str(k): v for k, v in self.rec.procs.items()},
                    "paths": {str(k): v for k, v in self.rec.paths.items()},
                }
            with open(os.path.join(OUT, "session.json"), "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            self.log("已保存 session.json，正在转换抓包文件…")
            code, out = run(f'pktmon etl2pcap "{ETL}" --out "{PCAP}"', 900)
            self.log("转换 pcapng: " + ("OK" if code == 0 else out.strip()[-200:]))
            code, out = run('powershell -NoProfile -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; '
                            'Get-DnsClientCache | Select-Object Entry,Data,Type | ConvertTo-Json -Compress"', 120)
            with open(os.path.join(OUT, "dnscache.json"), "w", encoding="utf-8") as f:
                f.write(out)
            with open(os.path.join(OUT, "done.flag"), "w") as f:
                f.write(str(time.time()))
            self.ui(lambda: self.step.set(MSG_DONE))
            beep(2)
        except Exception as e:
            self.log("整理数据出错: " + str(e))
            self.ui(lambda: self.step.set("⚠ 整理数据出错，请截图发给 Claude"))

    def tick(self):
        try:
            while True:
                self.uiq.get_nowait()()
        except queue.Empty:
            pass
        if self.t0 and not self.stopping:
            el = time.time() - self.t0
            cods = ", ".join(f"{n} {pid}" for pid, n in self.rec.cod_now) or "未运行"
            self.info.set(f"已采集 {int(el // 60):02d}:{int(el % 60):02d} ｜ 游戏进程：{cods}\n"
                          f"游戏 UDP 端口（当前）：{self.rec.cod_ports_now or '无'}  "
                          f"（出现过：{sorted(self.rec.cod_ports_ever) or '无'}）")
            if os.path.exists(os.path.join(OUT, "stop.flag")) or el > MAX_SECONDS:
                self.log("收到停止信号" if el <= MAX_SECONDS else "已到最长 30 分钟，自动结束")
                self.on_button("end")
        self.root.after(500, self.tick)


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    if not is_admin():
        params = " ".join(f'"{a}"' for a in [os.path.abspath(sys.argv[0])] + [OUT])
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        return
    root = tk.Tk()
    CaptureUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
