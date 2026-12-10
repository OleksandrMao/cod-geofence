# -*- coding: utf-8 -*-
"""
COD 机房围栏（Geofence） v2

实测得出的原理：
  · COD 在游戏启动、连上线时，一次性对全球约 64 个机房做 UDP 测速，之后匹配都用这次的结果。
  · 每次启动，测速用的 IP 都会换（同一个机房每次换一台云服务器），所以不能按 IP 屏蔽。
  · 这些机房全部在 Google 云 / 微软 Azure / Vultr 三家的固定地区里（实测 173 个测速 IP 全部对得上）。

所以本工具按"云厂商 + 地区"的官方 IP 段来屏蔽没勾选的机房，只针对游戏程序 cod.exe（不影响其他软件）：
  · 打开工具 → 自动应用上次的围栏；关闭工具 → 自动解除（软件关了就恢复原样）
  · 改了围栏：重启游戏立刻生效；不重启则等游戏下次自己重新测速（实测约每 20–30 分钟一次，一般在两局之间）
  · 组队模式：游戏测速完成后自动放开，这局能连任何服务器（匹配仍按围栏内的测速结果）
  · 不注入游戏、不改游戏文件、不装第三方驱动；只用 Windows 自带的 pktmon 和防火墙

需要管理员权限。
"""
import bisect
import ctypes
import ctypes.wintypes as wt
import ipaddress
import json
import os
import queue
import re
import socket
import statistics
import string
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import winreg
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

APP_NAME = "COD 机房围栏"
APP_VERSION = "2.6"
RULE_NAME = "CODGEOFENCE"
OLD_RULE_NAMES = ["CODLOCK-BLOCK"]
CREATE_NO_WINDOW = 0x08000000
DATA_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "CODGeofence")
CFG_FILE = os.path.join(DATA_DIR, "config.json")
DB_FILE = os.path.join(DATA_DIR, "datacenters.json")
RANGES_FILE = os.path.join(DATA_DIR, "ranges.json")
LOG_DIR = os.path.join(DATA_DIR, "logs")
LOG_KEEP_DAYS = 30
GAME_RE = re.compile(r"^cod\d*([-_].*)?\.exe$", re.I)      # cod.exe（不匹配 codex/codlock/codCrashHandler）
PROTECT_NETS = [ipaddress.ip_network("185.34.104.0/22")]   # 动视 Demonware 在线服务：永远不当作机房
RANGES_MAX_AGE = 7 * 86400


def base_dir():
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


SEED_FILE = os.path.join(base_dir(), "geofence_seed.json")
RANGES_BUNDLED = os.path.join(base_dir(), "geofence_ranges.json")

# ============================================================================ 地区划分
CC_ZH = {
    "SG": "新加坡", "MY": "马来西亚", "HK": "香港", "TW": "台湾", "JP": "日本", "KR": "韩国", "IN": "印度",
    "ID": "印尼", "TH": "泰国", "PH": "菲律宾", "VN": "越南", "CN": "中国大陆", "MO": "澳门", "AU": "澳大利亚",
    "NZ": "新西兰", "AE": "阿联酋", "SA": "沙特", "QA": "卡塔尔", "BH": "巴林", "IL": "以色列", "KW": "科威特",
    "OM": "阿曼", "TR": "土耳其", "ZA": "南非", "EG": "埃及", "NG": "尼日利亚", "KE": "肯尼亚", "MA": "摩洛哥",
    "BR": "巴西", "CL": "智利", "AR": "阿根廷", "CO": "哥伦比亚", "PE": "秘鲁", "MX": "墨西哥", "CA": "加拿大",
    "US": "美国", "GB": "英国", "IE": "爱尔兰", "FR": "法国", "BE": "比利时", "NL": "荷兰", "LU": "卢森堡",
    "ES": "西班牙", "PT": "葡萄牙", "DE": "德国", "CH": "瑞士", "AT": "奥地利", "IT": "意大利", "CZ": "捷克",
    "SK": "斯洛伐克", "SI": "斯洛文尼亚", "SE": "瑞典", "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IS": "冰岛",
    "EE": "爱沙尼亚", "LV": "拉脱维亚", "LT": "立陶宛", "PL": "波兰", "HU": "匈牙利", "RO": "罗马尼亚",
    "BG": "保加利亚", "UA": "乌克兰", "RS": "塞尔维亚", "HR": "克罗地亚", "GR": "希腊", "RU": "俄罗斯", "CY": "塞浦路斯",
}
ASIA = {"SG", "MY", "HK", "TW", "JP", "KR", "IN", "ID", "TH", "PH", "VN", "CN", "MO", "BD", "PK", "LK", "KH", "MM",
        "MN", "NP", "KZ", "UZ"}
OCEANIA = {"AU", "NZ"}
MIDEAST = {"AE", "SA", "QA", "BH", "IL", "KW", "OM", "JO", "IQ", "IR", "LB"}
AFRICA = {"ZA", "EG", "NG", "KE", "MA", "GH", "TN", "DZ", "ET", "TZ", "SN", "CI"}
SOUTHAM = {"BR", "CL", "AR", "CO", "PE", "UY", "VE", "EC", "BO", "PY"}
NORTHAM = {"US", "CA", "MX", "PR", "PA", "CR", "GT", "DO"}
EU_WEST = {"GB", "IE", "FR", "BE", "NL", "LU", "ES", "PT", "MC", "AD", "GG", "JE", "IM"}
EU_CENTRAL = {"DE", "CH", "AT", "IT", "CZ", "SK", "SI", "LI", "SM", "VA", "MT"}
EU_NORTH = {"SE", "FI", "NO", "DK", "IS", "EE", "LV", "LT", "FO"}
EU_EAST = {"PL", "HU", "RO", "BG", "UA", "RS", "HR", "BA", "ME", "MK", "AL", "GR", "MD", "BY", "RU", "TR", "CY", "XK"}
REGION_ORDER = ["亚洲", "大洋洲", "中东", "欧洲", "北美", "南美", "非洲", "未知"]
SUB_FIXED = {"欧洲": ["欧西", "欧中", "欧北", "欧东"], "北美": ["美西", "美中", "美东"]}
SUB_HINT = {"欧西": "英法比荷西葡爱", "欧中": "德瑞奥意捷", "欧北": "瑞典芬兰挪威丹麦波罗的海",
            "欧东": "波兰匈罗保乌希腊土耳其等", "美西": "太平洋/山地时区", "美中": "中部时区",
            "美东": "东部时区（含加拿大东部）"}
CITY_ZH = {
    "Singapore": "新加坡", "Hong Kong": "香港", "Kwai Chung": "香港", "Taipei": "台北", "Changhua": "彰化",
    "Tokyo": "东京", "Minamishinagawa": "东京", "Toyosu": "东京", "Chiyoda City": "东京", "Osaka": "大阪",
    "Seoul": "首尔", "Seongnam-si": "首尔", "Sydney": "悉尼", "Melbourne": "墨尔本", "Mumbai": "孟买",
    "Chennai": "金奈", "Delhi": "德里", "Jakarta": "雅加达", "Bangkok": "曼谷", "Doha": "多哈", "Dammam": "达曼",
    "Dubai": "迪拜", "Fujairah": "富查伊拉", "Tel Aviv": "特拉维夫", "Milan": "米兰", "Paris": "巴黎",
    "Aubervilliers": "巴黎", "Madrid": "马德里", "London": "伦敦", "City of London": "伦敦", "Canary Wharf": "伦敦",
    "Frankfurt": "法兰克福", "Frankfurt am Main": "法兰克福", "Zurich": "苏黎世", "Brussels": "布鲁塞尔",
    "Amsterdam": "阿姆斯特丹", "Warsaw": "华沙", "Lappeenranta": "芬兰", "Gävle": "瑞典", "Stockholm": "斯德哥尔摩",
    "Vienna": "维也纳", "Langenzersdorf": "维也纳", "Johannesburg": "约翰内斯堡", "Sao Paulo": "圣保罗",
    "São Paulo": "圣保罗", "Osasco": "圣保罗", "Barueri": "圣保罗", "Santiago": "圣地亚哥", "Los Angeles": "洛杉矶",
    "San Francisco": "旧金山", "Santa Clara": "硅谷", "San Jose": "硅谷", "Seattle": "西雅图", "Kent": "西雅图",
    "Quincy": "华盛顿州", "The Dalles": "俄勒冈", "Phoenix": "凤凰城", "Salt Lake City": "盐湖城", "Cheyenne": "怀俄明",
    "Dallas": "达拉斯", "Chicago": "芝加哥", "Elk Grove Village": "芝加哥", "Council Bluffs": "爱荷华",
    "Maryland Heights": "圣路易斯", "Atlanta": "亚特兰大", "Miami": "迈阿密", "Columbus": "俄亥俄",
    "Washington": "弗吉尼亚", "Ashburn": "弗吉尼亚", "Boydton": "弗吉尼亚", "Piscataway": "新泽西",
    "New York": "纽约", "Toronto": "多伦多", "Montreal": "蒙特利尔", "Bellevue": "西雅图",
}


def classify(cc, lon):
    """(大区, 小区)"""
    cc = (cc or "").upper()
    name = CC_ZH.get(cc, cc or "未知")
    if cc in ASIA:
        return "亚洲", name
    if cc in OCEANIA:
        return "大洋洲", name
    if cc in MIDEAST:
        return "中东", name
    if cc in EU_WEST:
        return "欧洲", "欧西"
    if cc in EU_CENTRAL:
        return "欧洲", "欧中"
    if cc in EU_NORTH:
        return "欧洲", "欧北"
    if cc in EU_EAST:
        return "欧洲", "欧东"
    if cc in NORTHAM:
        if lon is None:
            return "北美", "美中"
        return "北美", ("美西" if lon < -104 else "美中" if lon < -87 else "美东")
    if cc in SOUTHAM:
        return "南美", name
    if cc in AFRICA:
        return "非洲", name
    return "未知", name


def provider_of(org, asn):
    s = f"{org} {asn}".lower()
    for key, label in (("microsoft", "Azure"), ("azure", "Azure"), ("google", "Google"), ("vultr", "Vultr"),
                       ("constant company", "Vultr"), ("as20473", "Vultr"), ("amazon", "AWS"), ("aws", "AWS"),
                       ("oracle", "Oracle"), ("i3d", "i3D"), ("g-core", "Gcore"), ("gcore", "Gcore"),
                       ("akamai", "Akamai"), ("linode", "Akamai"), ("ovh", "OVH"), ("valve", "Valve")):
        if key in s:
            return label
    return (org or asn or "?")[:18]


def make_dc(key, geo):
    prov, scope = key.split(":", 1)
    cc, lon = geo.get("countryCode", "") or geo.get("cc", ""), geo.get("lon")
    region, sub = classify(cc, lon)
    city = geo.get("city", "") or ""
    return {"key": key, "provider": prov if prov != "IP" else provider_of(geo.get("org", ""), geo.get("as", "")),
            "scope": scope, "cc": cc, "city": city, "city_zh": CITY_ZH.get(city, city), "lat": geo.get("lat"),
            "lon": lon, "region": region, "sub": sub, "rtt": None, "rtt_time": None, "ips": [],
            "first_seen": None, "last_seen": None, "seen": 0, "last_status": "", "last_check": None}


def loc_text(d):
    """'西班牙 马德里（欧西）' / '新加坡' / '日本 东京'，去掉重复的部分"""
    parts = []
    for p in (CC_ZH.get(d.get("cc", ""), d.get("cc", "")), d.get("city_zh") or d.get("city", "")):
        if p and p not in parts:
            parts.append(p)
    s = " ".join(parts) or "未知位置"
    sub = d.get("sub", "")
    return s + (f"（{sub}）" if sub and sub not in parts else "")


def dc_name(d):
    return f"{d.get('provider', '?')} {d.get('city_zh') or d.get('city') or d.get('scope', '')}"


# ============================================================================ 基础工具
def run(cmd, timeout=60):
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


def relaunch_as_admin():
    if getattr(sys, "frozen", False):
        exe, args = sys.executable, sys.argv[1:]
    else:
        exe = sys.executable
        if exe.lower().endswith("python.exe") and os.path.exists(exe[:-10] + "pythonw.exe"):
            exe = exe[:-10] + "pythonw.exe"
        args = [os.path.abspath(sys.argv[0])] + sys.argv[1:]
    params = " ".join(f'"{a}"' for a in args)
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def is_protected(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a.version == n.version and a in n for n in PROTECT_NETS)


def fmt_time(ts):
    return time.strftime("%m-%d %H:%M", time.localtime(ts)) if ts else "—"


def http_get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0) COD-Geofence/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ============================================================================ 进程 / UDP 端口表 / 游戏程序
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
_iphlp.GetExtendedUdpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG,
                                       ctypes.c_int, wt.ULONG]
_iphlp.GetExtendedUdpTable.restype = wt.DWORD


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


def udp_port_owners():
    res = {}
    for af, rowsize, port_off in ((2, 12, 4), (23, 28, 20)):
        size = wt.DWORD(0)
        _iphlp.GetExtendedUdpTable(None, ctypes.byref(size), False, af, 1, 0)
        for _ in range(3):
            buf = ctypes.create_string_buffer(size.value + 8192)
            size = wt.DWORD(len(buf))
            if _iphlp.GetExtendedUdpTable(buf, ctypes.byref(size), False, af, 1, 0) == 0:
                raw = buf.raw
                for i in range(struct.unpack_from("<I", raw, 0)[0]):
                    port_dw, pid = struct.unpack_from("<II", raw, 4 + i * rowsize + port_off)
                    res[((port_dw & 0xFF) << 8) | ((port_dw >> 8) & 0xFF)] = pid
                break
    return res


def steam_libraries():
    libs = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as k:
            steam = winreg.QueryValueEx(k, "SteamPath")[0]
        libs.append(steam)
        with open(os.path.join(steam, "steamapps", "libraryfolders.vdf"), encoding="utf-8", errors="ignore") as f:
            for m in re.finditer(r'"path"\s+"([^"]+)"', f.read()):
                libs.append(m.group(1).replace("\\\\", "\\"))
    except OSError:
        pass
    return list(dict.fromkeys(os.path.normpath(x) for x in libs))


GAME_SUBPATHS = [r"XboxGames\Call of Duty\Content\cod.exe", r"Xbox\Call of Duty\Content\cod.exe",
                 r"Program Files (x86)\Call of Duty\cod.exe", r"Program Files (x86)\Call of Duty\_retail_\cod.exe",
                 r"Program Files\Call of Duty\cod.exe", r"Games\Call of Duty\cod.exe"]


STEAM_COD_APPID = "1938090"     # Steam 上的 Call of Duty（HQ：MW/BO/战区）


def detect_launchers():
    """找出能启动的游戏版本：Xbox 版用开始菜单的应用 ID，Steam 版用 steam://rungameid/。
    返回 [{"label", "target"}]，target 交给资源管理器打开（游戏以普通权限运行）"""
    out = []
    code, txt = run(["powershell", "-NoProfile", "-Command",
                     "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-StartApps | "
                     "Where-Object { $_.AppID -like '38985CA0.*!*' } | ForEach-Object { $_.Name + '|' + $_.AppID }"], 60)
    for line in txt.splitlines():
        if "|" in line and "!" in line:
            name, aumid = line.strip().split("|", 1)
            out.append({"label": "Xbox 版", "target": "shell:AppsFolder\\" + aumid.strip(), "name": name.strip()})
            break
    for lib in steam_libraries():
        mf = os.path.join(lib, "steamapps", f"appmanifest_{STEAM_COD_APPID}.acf")
        if os.path.isfile(mf):
            out.append({"label": "Steam 版", "target": f"steam://rungameid/{STEAM_COD_APPID}", "name": "Call of Duty HQ"})
            break
    return out


def program_label(p):
    low = p.lower()
    if "steamapps" in low:
        return "Steam 版"
    if "xbox" in low or "windowsapps" in low:
        return "Xbox 版"
    if "_retail_" in low or "battle.net" in low:
        return "战网版"
    return p


def detect_programs(extra=()):
    found = []

    def add(p):
        try:
            if p and os.path.isfile(p):
                p = os.path.normpath(p)
                if p.lower() not in (x.lower() for x in found):
                    found.append(p)
        except OSError:
            pass
    for p in extra:
        add(p)
    for pid, name in list_processes().items():
        if GAME_RE.match(name):
            add(process_path(pid))
    for d in string.ascii_uppercase[2:]:
        root = f"{d}:\\"
        if os.path.isdir(root):
            for sub in GAME_SUBPATHS:
                add(os.path.join(root, sub))
    for lib in steam_libraries():
        for sub in (r"steamapps\common\Call of Duty HQ\cod.exe", r"steamapps\common\Call of Duty\cod.exe"):
            add(os.path.join(lib, sub))
    return found


# ============================================================================ 云厂商官方 IP 段
GCP_URL = "https://www.gstatic.com/ipranges/cloud.json"
VULTR_URL = "https://geofeed.constant.com/?json"
AZURE_PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
AZURE_BASE = ("https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/"
              "ServiceTags_Public_{}.json")
AWS_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"


def fetch_ranges(old=None, log=print):
    providers = dict((old or {}).get("providers", {}))
    try:
        d = json.loads(http_get(GCP_URL))
        g = defaultdict(list)
        for p in d["prefixes"]:
            if "ipv4Prefix" in p:
                g[p["scope"]].append(p["ipv4Prefix"])
        providers["Google"] = {"updated": d.get("creationTime", "")[:10], "scopes": dict(g)}
    except Exception as e:
        log(f"Google 云 IP 段更新失败（继续用旧数据）: {e}")
    try:
        d = json.loads(http_get(VULTR_URL))
        v = defaultdict(list)
        for s in d["subnets"]:
            if ":" not in s["ip_prefix"]:
                v[f"{s['alpha2code']}-{s['city']}"].append(s["ip_prefix"])
        providers["Vultr"] = {"updated": d.get("updated", "")[:10], "scopes": dict(v)}
    except Exception as e:
        log(f"Vultr IP 段更新失败（继续用旧数据）: {e}")
    try:
        urls = []
        try:
            page = http_get(AZURE_PAGE).decode("utf-8", "ignore")
            urls += re.findall(r"https://download\.microsoft\.com/download/[^\"'\s]*ServiceTags_Public_\d+\.json",
                               page)[:1]
        except Exception:
            pass
        today = date.today()
        urls += [AZURE_BASE.format((today - timedelta(days=today.weekday() + 7 * k)).strftime("%Y%m%d"))
                 for k in range(8)]
        d, upd = None, ""
        for u in urls:
            try:
                d = json.loads(http_get(u, 90).decode("utf-8-sig"))
                m = re.search(r"_(\d{4})(\d{2})(\d{2})\.json", u)
                upd = f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else ""
                break
            except Exception:
                continue
        if d is None:
            raise RuntimeError("找不到当前的 Azure IP 列表")
        a = {}
        for val in d["values"]:
            reg = val["properties"].get("region")
            if val["name"].startswith("AzureCloud.") and reg:
                a[reg] = [x for x in val["properties"]["addressPrefixes"] if ":" not in x]
        providers["Azure"] = {"updated": upd, "scopes": a}
    except Exception as e:
        log(f"Azure IP 段更新失败（继续用旧数据）: {e}")
    try:   # 目前 COD 没用 AWS，先备着：以后机房放到 AWS 也能按地区整段处理
        d = json.loads(http_get(AWS_URL, 60))
        aw = defaultdict(list)
        for p in d["prefixes"]:
            if p.get("service") == "EC2":
                aw[p["region"]].append(p["ip_prefix"])
        providers["AWS"] = {"updated": d.get("createDate", "")[:10], "scopes": dict(aw)}
    except Exception as e:
        log(f"AWS IP 段更新失败（继续用旧数据）: {e}")
    return {"time": time.time(), "providers": providers}


class RangeIndex:
    def __init__(self, data):
        iv = []
        for prov, pdata in data.get("providers", {}).items():
            for scope, prefixes in pdata.get("scopes", {}).items():
                for pr in prefixes:
                    try:
                        n = ipaddress.ip_network(pr, strict=False)
                    except ValueError:
                        continue
                    if n.version == 4:
                        iv.append((int(n.network_address), int(n.broadcast_address), f"{prov}:{scope}"))
        iv.sort()
        self.iv = iv
        self.starts = [x[0] for x in iv]
        self.count = defaultdict(int)
        for _, _, k in iv:
            self.count[k] += 1

    def lookup(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if a.version != 4:
            return None
        a = int(a)
        i = bisect.bisect_right(self.starts, a) - 1
        best = None
        for j in range(i, max(-1, i - 64), -1):
            s, e, k = self.iv[j]
            if s <= a <= e and (best is None or e - s < best[0]):
                best = (e - s, k)
        return best[1] if best else None


def block_ranges(keys, rdata):
    """把要屏蔽的地区展开成合并后的 IP 区间字符串列表"""
    nets = []
    for key in keys:
        prov, scope = key.split(":", 1)
        if prov == "IP":
            try:
                nets.append(ipaddress.ip_network(scope, strict=False))
            except ValueError:
                pass
            continue
        for pr in rdata.get("providers", {}).get(prov, {}).get("scopes", {}).get(scope, []):
            n = ipaddress.ip_network(pr, strict=False)
            if n.version == 4:
                nets.append(n)
    out, cs, ce = [], None, None
    for n in ipaddress.collapse_addresses([n for n in nets if n.version == 4]):
        s, e = int(n.network_address), int(n.broadcast_address)
        if cs is not None and s <= ce + 1:
            ce = max(ce, e)
        else:
            if cs is not None:
                out.append((cs, ce))
            cs, ce = s, e
    if cs is not None:
        out.append((cs, ce))
    fmt = lambda x: str(ipaddress.IPv4Address(x))
    return [fmt(s) if s == e else f"{fmt(s)}-{fmt(e)}" for s, e in out]


# ============================================================================ 快速测速（不用开游戏）
# 机房的测速 IP 不回 ping（云防火墙挡掉，而且每次启动都换），所以改测"同一厂商、同一城市"的官方端点：
#   · Vultr：官方测速主机 xxx-ping.vultr.com（ICMP ping）
#   · Azure：微软各地区专属的服务地址（TCP 握手），解析出的 IP 必须落在该地区的 Azure IP 段里才用
#   · Google：Google 云各地区专属的服务地址 *.{地区}.rep.googleapis.com（TCP 握手）
# 实测和游戏自己测的延迟：中位数差 1~2ms（中东地区会偏高约 50ms）
VULTR_PING_HOSTS = ["sgp-ping", "hnd-jp-ping", "sel-kor-ping", "fra-de-ping", "ams-nl-ping", "par-fr-ping", "lon-gb-ping",
                    "syd-au-ping", "nj-us-ping", "il-us-ping", "ga-us-ping", "fl-us-ping", "tx-us-ping", "wa-us-ping",
                    "sjo-ca-us-ping", "lax-ca-us-ping", "mad-es-ping", "waw-pl-ping", "jnb-za-ping", "sao-br-ping",
                    "scl-cl-ping", "mil-it-ping", "stl-us-ping", "osk-jp-ping", "mel-au-ping", "sto-se-ping", "tor-ca-ping",
                    "mex-mx-ping", "blr-in-ping", "bom-in-ping", "del-in-ping", "man-uk-ping", "tlv-il-ping", "hnl-us-ping"]
AZ_ALIAS = {"centralfrance": "francecentral", "germanywc": "germanywestcentral", "southfrance": "francesouth",
            "germanyn": "germanynorth", "usstagee": "eastusstg"}
AZ_PATTERNS = ["{r}.handler.control.monitor.azure.com", "{r}.in.applicationinsights.azure.com",
               "{r}.api.cognitive.microsoft.com"]
GOOGLE_PATTERNS = ["pubsub.{r}.rep.googleapis.com", "logging.{r}.rep.googleapis.com"]


class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", wt.ULONG), ("Status", wt.ULONG), ("RoundTripTime", wt.ULONG),
                ("DataSize", wt.USHORT), ("Reserved", wt.USHORT), ("Data", ctypes.c_void_p),
                ("Options", IP_OPTION_INFORMATION)]


_iphlp.IcmpCreateFile.restype = ctypes.c_void_p
_iphlp.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
_iphlp.IcmpSendEcho.argtypes = [ctypes.c_void_p, wt.ULONG, ctypes.c_void_p, wt.WORD,
                                ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, wt.DWORD]
_iphlp.IcmpSendEcho.restype = wt.DWORD


def icmp_ping(ip, count=4, timeout_ms=1500):
    """最小往返时间(ms)，不通返回 None"""
    h = _iphlp.IcmpCreateFile()
    if not h or h == ctypes.c_void_p(-1).value:
        return None
    try:
        addr = struct.unpack("<I", socket.inet_aton(ip))[0]
        payload = b"cod-geofence-latency-probe-32byt"
        data = ctypes.create_string_buffer(payload, len(payload))
        buf = ctypes.create_string_buffer(ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 64)
        best = None
        for _ in range(count):
            if _iphlp.IcmpSendEcho(h, addr, data, len(payload), None, buf, len(buf), timeout_ms):
                rep = ICMP_ECHO_REPLY.from_buffer(buf)
                if rep.Status == 0:
                    best = rep.RoundTripTime if best is None else min(best, rep.RoundTripTime)
        return best
    finally:
        _iphlp.IcmpCloseHandle(h)


def tcp_rtt(host, port=443, count=4, timeout=3.0):
    """TCP 握手时间（最小值，ms）。返回 (ip, rtt)，失败 rtt 为 None"""
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return None, None
    best = None
    for _ in range(count):
        t = time.perf_counter()
        try:
            s = socket.create_connection((ip, port), timeout=timeout)
            dt = (time.perf_counter() - t) * 1000
            s.close()
            best = dt if best is None else min(best, dt)
        except OSError:
            pass
    return ip, (round(best) if best is not None else None)


def quick_measure(dcs, index):
    """返回 {key: (rtt 或 None, 方法说明)}"""
    hosts = [h + ".vultr.com" for h in VULTR_PING_HOSTS]

    def resolve(h):
        try:
            return h, socket.gethostbyname(h)
        except OSError:
            return h, None
    vultr = {}
    with ThreadPoolExecutor(32) as ex:
        for h, ip in ex.map(resolve, hosts):
            k = index.lookup(ip) if ip else None
            if k and k.startswith("Vultr:") and k not in vultr:
                vultr[k] = (h, ip)

    def one(k):
        d = dcs[k]
        if k in vultr:
            h, ip = vultr[k]
            return k, icmp_ping(ip), f"ping Vultr 测速点 {h}"
        best = None   # 同一机房的几个地址都测，取最低（单个地址偶尔会波动）
        if k.startswith("Azure:"):
            reg = AZ_ALIAS.get(d["scope"], d["scope"])
            for p in AZ_PATTERNS:
                h = p.format(r=reg)
                ip, r = tcp_rtt(h)
                if ip and index.lookup(ip) == k and r is not None and (best is None or r < best[0]):
                    best = (r, h)
        elif k.startswith("Google:"):
            for p in GOOGLE_PATTERNS:
                h = p.format(r=d["scope"])
                ip, r = tcp_rtt(h)
                if r is not None and (best is None or r < best[0]):
                    best = (r, h)
        if best:
            return k, best[0], f"TCP 握手 {best[1]}"
        return k, None, "没有可用的测速点"
    with ThreadPoolExecutor(32) as ex:
        return {k: (r, how) for k, r, how in ex.map(one, list(dcs))}


# ============================================================================ 防火墙（只针对游戏程序）
def fw_remove(name=RULE_NAME):
    run(f'netsh advfirewall firewall delete rule name="{name}"')


def fw_count(name=RULE_NAME):
    code, out = run(f'netsh advfirewall firewall show rule name="{name}"')
    return out.count(name) if code == 0 else 0


def _fw_add(base, ranges, errs):
    code, out = run(base + ",".join(ranges), 90)
    if code == 0:
        return 1
    if len(ranges) > 10:   # 失败就对半拆开再试
        h = len(ranges) // 2
        return _fw_add(base, ranges[:h], errs) + _fw_add(base, ranges[h:], errs)
    errs.append(out.strip()[:200])
    return 0


def fw_written():
    """读回防火墙里实际写进去的 IP 段数量（netsh 太长会悄悄截断，必须核对）"""
    code, out = run(f'netsh advfirewall firewall show rule name="{RULE_NAME}" verbose', 90)
    total = 0
    for line in out.splitlines():
        m = re.match(r"\s*(远程 IP|RemoteIP|Remote IP)\s*[:：]\s*(.+)$", line)
        if m:
            total += len([x for x in m.group(2).split(",") if x.strip()])
    return total


def fw_apply(ranges, programs, max_cmd=7000):
    """先删后建：阻止游戏程序与这些 IP 区间的 UDP（出站 + 入站）。每条命令控制在 max_cmd 字符内，写完读回核对。
    入站也挡：实测测速时围栏外的服务器会主动给你发包，挡掉更干净。返回 (规则数, 错误列表)"""
    errs = []
    for budget in (max_cmd, max_cmd // 2, max_cmd // 4):
        fw_remove()
        n, errs = 0, []
        for prog in programs:
            for direction in ("out", "in"):
                base = (f'netsh advfirewall firewall add rule name="{RULE_NAME}" dir={direction} action=block '
                        f'protocol=UDP enable=yes profile=any description="COD geofence" program="{prog}" remoteip=')
                chunk, size = [], len(base)
                for r in ranges:
                    if chunk and size + len(r) + 1 > budget:
                        n += _fw_add(base, chunk, errs)
                        chunk, size = [], len(base)
                    chunk.append(r)
                    size += len(r) + 1
                if chunk:
                    n += _fw_add(base, chunk, errs)
        written, expected = fw_written(), len(ranges) * len(programs) * 2
        if written >= expected:
            return n, errs
        errs = [f"规则核对：应写入 {expected} 段 IP，实际只有 {written} 段（命令长度 {budget}），正在用更短的命令重写…"]
    return n, errs


# ============================================================================ pktmon 实时抓包
# pktmon 的实时模式实际上还会把包头写进一个 .etl 文件（不指定就写到当前目录、最大 512MB）。
# 固定写到临时目录、限制 16MB，停止后删掉。
PKTMON_ETL = os.path.join(os.environ.get("TEMP", os.path.expanduser("~")), "codgeofence-pktmon.etl")


def pktmon_cleanup():
    run("pktmon stop", 60)
    run("pktmon filter remove", 30)
    try:
        os.remove(PKTMON_ETL)
    except OSError:
        pass


def pktmon_start():
    pktmon_cleanup()
    code, out = run("pktmon filter add cgudp -t UDP", 30)
    if code != 0:
        raise RuntimeError(f"pktmon 添加筛选器失败: {out.strip()[:150]}")
    return subprocess.Popen(
        ["pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", "64", "--log-mode", "real-time",
         "--file-name", PKTMON_ETL, "--file-size", "16"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW, bufsize=0, cwd=os.path.dirname(PKTMON_ETL))


class PktParser:
    """解析 pktmon 实时输出：时间行 + 包头行 → (时间戳, 源IP, 源端口, 目的IP, 目的端口, UDP 长度)"""
    TS = re.compile(rb"^(\d{2}):(\d{2}):(\d{2})\.(\d{1,9})")
    PKT = re.compile(r"(\S+)\.(\d+) > (\S+)\.(\d+): UDP, length (\d+)")

    def __init__(self, clock=time.time):
        self.clock = clock
        self.cur_ts = None
        self.recent = {}
        self._mid_day, self._mid = None, 0.0

    def _midnight(self, now):
        lt = time.localtime(now)
        if self._mid_day != lt.tm_yday:
            self._mid_day = lt.tm_yday
            self._mid = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        return self._mid

    def feed(self, line):
        m = self.TS.match(line)
        if m:
            now = self.clock()
            frac = int(m.group(4)) / (10 ** len(m.group(4)))
            ts = self._midnight(now) + int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) + frac
            if ts - now > 43200:
                ts -= 86400
            elif now - ts > 43200:
                ts += 86400
            self.cur_ts = ts
            return None
        if b" UDP" not in line:
            return None
        m = self.PKT.search(line.decode("ascii", "ignore"))
        if not m:
            return None
        ts = self.cur_ts if self.cur_ts is not None else self.clock()
        key = m.groups()
        last = self.recent.get(key)
        self.recent[key] = ts
        if len(self.recent) > 4000:
            self.recent = {k: v for k, v in self.recent.items() if ts - v < 1.0}
        if last is not None and abs(ts - last) < 0.003:
            return None  # 同一个包在两个网卡组件各记了一次
        return ts, m.group(1), int(m.group(2)), m.group(3), int(m.group(4)), int(m.group(5))


# ============================================================================ 核心：机房库、围栏、核对
DEFAULT_CFG = {"allowed": None, "fence_on": False, "use_geo": True, "full_measure_pending": False,
               "rtt_pick": 60, "party_mode": False, "programs": []}


class Core:
    def __init__(self, fw=None, persist=True, ranges=None):
        self.lock = threading.RLock()
        self._loglock = threading.Lock()
        self.logq = queue.Queue()
        self.persist = persist
        self.fw_apply, self.fw_remove, self.fw_count = fw or (fw_apply, fw_remove, fw_count)
        self.cfg = {**DEFAULT_CFG, **(load_json(CFG_FILE, {}) if persist else {})}
        self.ranges = ranges or self._load_ranges()
        self.index = RangeIndex(self.ranges)
        self.db = load_json(DB_FILE, {}) if persist else {}
        if self.db.get("version") != 2 or not self.db.get("dcs"):
            self._migrate_or_seed()
        if self.cfg.get("allowed") is None:
            self.allowed = set(self.db["dcs"])      # 第一次打开：全部勾选、不开围栏，由用户自己选
        else:
            self.allowed = set(self.cfg["allowed"]) & set(self.db["dcs"])
        self.rules_active = False       # 防火墙规则此刻是否存在
        self.applied_allowed = set()    # 规则对应的勾选
        self.lifted = False             # 组队模式：本局已临时放开
        self.pending_apply = False      # 游戏退出后再让围栏生效
        self.last_check = None
        self.current_server = None
        self.version = 0
        self.busy = False

    # ---------------------------------------------------------------- 基础
    def log(self, msg):
        line = time.strftime("%H:%M:%S ") + msg
        self.logq.put(line)
        if self.persist:                      # 同时按天写进日志文件
            try:
                os.makedirs(LOG_DIR, exist_ok=True)
                with self._loglock, open(os.path.join(LOG_DIR, time.strftime("%Y-%m-%d") + ".log"), "a",
                                         encoding="utf-8") as f:
                    f.write(time.strftime("%Y-%m-%d ") + line + "\n")
            except OSError:
                pass

    @staticmethod
    def clean_old_logs():
        try:
            cutoff = time.time() - LOG_KEEP_DAYS * 86400
            for name in os.listdir(LOG_DIR):
                path = os.path.join(LOG_DIR, name)
                if name.endswith(".log") and os.path.getmtime(path) < cutoff:
                    os.remove(path)
        except OSError:
            pass

    def touch(self):
        self.version += 1

    def save(self):
        if not self.persist:
            return
        with self.lock:
            self.cfg["allowed"] = sorted(self.allowed)
            save_json(CFG_FILE, self.cfg)
            save_json(DB_FILE, self.db)

    def _load_ranges(self):
        for path in (RANGES_FILE, RANGES_BUNDLED):
            d = load_json(path, None)
            if d and d.get("providers"):
                return d
        return {"time": 0, "providers": {}}

    def _migrate_or_seed(self):
        old = self.db if self.db.get("dcs") and self.db.get("version") != 2 else {}
        seed = load_json(SEED_FILE, {})
        db = {"version": 2, "dcs": {k: dict(v) for k, v in seed.get("dcs", {}).items()}, "servers": {}}
        old_allowed, keys = set(self.cfg.get("allowed") or []), set()
        for ip, d in old.get("dcs", {}).items():          # v1（按 IP）→ v2（按地区）
            key = self.index.lookup(ip)
            if not key:
                continue
            dc = db["dcs"].setdefault(key, make_dc(key, d))
            if d.get("rtt") and (d.get("rtt_time") or 0) > (dc.get("rtt_time") or 0):
                dc["rtt"], dc["rtt_time"] = d["rtt"], d["rtt_time"]
            if ip not in dc["ips"]:
                dc["ips"].append(ip)
            if ip in old_allowed:
                keys.add(key)
        if old and self.cfg.get("allowed") is not None:
            self.cfg["allowed"] = sorted(keys)
            self.log(f"已把旧版的机房记录换算成 {len(db['dcs'])} 个云地区，保留了你的勾选。")
        elif seed:
            self.log(f"已载入初始机房库：{len(db['dcs'])} 个机房（{seed.get('note', '')}）")
        self.db = db

    def dcs(self):
        with self.lock:
            return dict(self.db["dcs"])

    def nets_count(self, key):
        return self.index.count.get(key, 1 if key.startswith("IP:") else 0)

    def fence_state(self):
        if self.rules_active:
            return "on" if self.applied_allowed == self.allowed else "changed"
        if self.lifted:
            return "lifted"
        if self.pending_apply:
            return "pending"
        return "off"

    def blocked_now(self):
        return set(self.db["dcs"]) - self.applied_allowed if self.rules_active else set()

    # ---------------------------------------------------------------- IP 段数据
    def ranges_age(self):
        return time.time() - (self.ranges.get("time") or 0)

    def ranges_info(self):
        ps = self.ranges.get("providers", {})
        return "、".join(f"{p} {ps[p].get('updated', '')}" for p in ("Google", "Azure", "Vultr", "AWS") if p in ps) or "无"

    def refresh_ranges(self, force=False):
        if not force and self.ranges_age() < RANGES_MAX_AGE:
            return False
        self.log("正在更新云厂商的官方 IP 段数据…")
        new = fetch_ranges(self.ranges, self.log)
        with self.lock:
            self.ranges, self.index = new, RangeIndex(new)
            self.touch()
        if self.persist:
            save_json(RANGES_FILE, new)
        self.log(f"IP 段数据已更新：{self.ranges_info()}")
        return True

    # ---------------------------------------------------------------- 游戏程序
    def ensure_programs(self, redetect=False):
        progs = [p for p in self.cfg.get("programs", []) if os.path.isfile(p)]
        if redetect or not progs:
            progs = detect_programs(progs)
            self.cfg["programs"] = progs
            self.save()
            self.log("检测到游戏程序：" + ("；".join(progs) if progs else "无（请启动一次游戏，或手动添加 cod.exe）"))
        return progs

    def add_program(self, path):
        path = os.path.normpath(path)
        progs = self.cfg.get("programs", [])
        if path.lower() not in (p.lower() for p in progs):
            progs.append(path)
            self.cfg["programs"] = progs
            self.save()
            self.touch()
            self.log(f"已添加游戏程序：{path}")

    # ---------------------------------------------------------------- 围栏
    def apply_fence(self):
        with self.lock:
            if not self.allowed:
                self.log("一个机房都没勾选，游戏会匹配不到任何机房，已取消。")
                return False
            allowed = set(self.allowed)
            blocked = set(self.db["dcs"]) - allowed
        if not blocked:                       # 全部勾上 = 不限制，不用写规则
            self.fw_remove()
            with self.lock:
                self.rules_active, self.lifted, self.pending_apply = False, False, False
                self.applied_allowed = set()
                self.cfg["fence_on"] = False
                self.touch()
            self.save()
            self.log("所有机房都勾上了，等于不限制：已按【解除围栏】处理（不写任何规则）。")
            return True
        progs = self.ensure_programs()
        if not progs:
            self.log("没找到游戏程序 cod.exe，围栏没法生效。请先启动一次游戏，或点【添加…】选择 cod.exe。")
            return False
        missing = [k for k in blocked if not self.nets_count(k)]
        ranges = block_ranges(blocked, self.ranges)
        t0 = time.time()
        n, errs = self.fw_apply(ranges, progs)
        with self.lock:
            self.rules_active, self.lifted, self.pending_apply = n > 0, False, False
            self.applied_allowed = allowed
            self.cfg["fence_on"] = True
            self.cfg["full_measure_pending"] = False
            self.cfg["prev_allowed"] = sorted(allowed)       # 记住这次的围栏，解除后可以一键恢复
            self.touch()
        self.save()
        subs = sorted({self.db["dcs"][k]["sub"] for k in allowed})
        self.log(f"围栏已生效：放行 {len(allowed)} 个机房（{'、'.join(subs)}），屏蔽另外 {len(blocked)} 个机房的 "
                 f"{len(ranges)} 段 IP（{n} 条规则，覆盖 {len(progs)} 个游戏程序，用时 {time.time() - t0:.0f} 秒"
                 f"{'，已读回核对 ✔' if not errs else ''}）。游戏开着的话：重启游戏立刻生效，或等游戏下次重新测速（约 20–30 分钟）。")
        if missing:
            self.log(f"⚠ 有 {len(missing)} 个机房没有 IP 段数据，挡不住：{', '.join(missing[:5])}")
        for e in errs[:3]:
            self.log("规则添加失败: " + e)
        return n > 0 and not errs

    def remove_fence(self, keep_pref=False, quiet=False):
        self.fw_remove()
        with self.lock:
            self.rules_active, self.lifted, self.pending_apply = False, False, False
            self.applied_allowed = set()
            if not keep_pref:
                self.cfg["fence_on"] = False
                self.cfg["full_measure_pending"] = False
                all_keys = set(self.db["dcs"])
                if self.allowed and self.allowed != all_keys:
                    self.cfg["prev_allowed"] = sorted(self.allowed)
                self.allowed = all_keys               # 没有围栏 = 所有机房都可用，界面上全部勾上
            self.touch()
        self.save()
        if not quiet:
            self.log("围栏已解除，所有机房已全部勾上（不限制）。重启游戏后恢复正常匹配。"
                     + ("之前的勾选已记住，点【恢复上次】可以找回。" if self.cfg.get("prev_allowed") else ""))

    def select_all(self):
        self.set_allowed(self.db["dcs"])
        self.log("已全选（等于不限制）。")

    def select_none(self):
        self.set_allowed([])
        self.log("已全部取消勾选，请勾选要保留的机房。")

    def restore_prev(self):
        prev = set(self.cfg.get("prev_allowed") or []) & set(self.db["dcs"])
        if not prev:
            self.log("还没有上次的围栏记录。")
            return
        self.set_allowed(prev)
        subs = sorted({self.db["dcs"][k]["sub"] for k in prev})
        self.log(f"已恢复上次的勾选：{len(prev)} 个机房（{'、'.join(subs)}），确认后点【应用围栏】。")

    def quick_measure(self):
        t0 = time.time()
        self.log("快速测速中：ping 每个机房同一厂商、同一城市的官方测速点（不用开游戏）…")
        with self.lock:
            dcs, idx = dict(self.db["dcs"]), self.index
        res = quick_measure(dcs, idx)
        now, n = time.time(), 0
        with self.lock:
            for k, (r, how) in res.items():
                dc = self.db["dcs"].get(k)
                if dc is None:
                    continue
                dc["est_how"] = how
                if r is not None:
                    dc["est_rtt"], dc["est_time"] = r, now
                    n += 1
            self.touch()
        self.save()
        mine = sorted((self.db["dcs"][k] for k in self.allowed if self.db["dcs"][k].get("est_rtt") is not None),
                      key=lambda d: d["est_rtt"])
        self.log(f"快速测速完成：测到 {n}/{len(res)} 个机房，用时 {time.time() - t0:.0f} 秒。"
                 + ("你勾选的：" + "；".join(f"{dc_name(d)} {d['est_rtt']}ms" for d in mine[:6]) if mine else "")
                 + "（和游戏自己测的通常只差几毫秒，中东地区会偏高）")

    def start_full_measure(self):
        self.fw_remove()
        with self.lock:
            self.rules_active, self.lifted = False, False
            self.cfg["full_measure_pending"] = True
            self.touch()
        self.save()
        self.log("全量测速已准备：现在启动（或重启）游戏，工具会记录所有机房的延迟，测完自动恢复围栏。"
                 "注意这一局不带围栏，测完后要再重启一次游戏围栏才生效。")

    def set_party_mode(self, on, qos_done=False):
        """热切换：游戏已测完速时，开启 → 立刻放开；关闭 → 立刻恢复强制锁定"""
        self.cfg["party_mode"] = bool(on)
        self.save()
        self.touch()
        if on:
            if qos_done and self.rules_active:
                self.lift_now("组队模式已开启：这局游戏已经测完速，现在立刻放开（能进任何服务器，匹配仍按围栏内的测速），"
                              "游戏退出后自动恢复。")
            else:
                self.log("组队模式已开启：游戏启动测完速后会自动放开，这局能进队友所在的任何服务器。")
        else:
            self.log("组队模式已关闭（全程强制锁定）。")
            if self.lifted and self.cfg.get("fence_on"):
                self.apply_fence()

    def lift_now(self, msg):
        self.fw_remove()
        with self.lock:
            self.rules_active, self.lifted = False, True
            self.touch()
        self.log(msg)

    def startup(self, game_running=False):
        self.log(f"===== {APP_NAME} v{APP_VERSION} 启动（日志保存在 {LOG_DIR}）=====")
        if self.persist:
            self.clean_old_logs()
        for name in OLD_RULE_NAMES + [RULE_NAME]:
            if self.fw_count(name):
                self.fw_remove(name)
                self.log(f"已清理上次残留的防火墙规则（{name}）。")
        self.ensure_programs(redetect=True)
        try:
            self.refresh_ranges()
        except Exception as e:
            self.log(f"IP 段数据更新失败（用内置数据）: {e}")
        if self.cfg.get("full_measure_pending"):
            self.log("上次准备了全量测速：现在启动游戏就会测量全部机房。")
        elif self.cfg.get("fence_on"):
            if game_running:
                with self.lock:
                    self.pending_apply = True
                    self.touch()
                self.log("游戏已经在运行：它启动时的测速没被围栏限制，现在硬锁只会让本局匹配到被挡的机房后连不上。"
                         "围栏会在你退出游戏后自动生效（下次启动起作用）；想现在就锁可以点【应用围栏】。")
            else:
                self.apply_fence()
        else:
            self.log("围栏未启用：勾选机房后点【应用围栏】。")

    def shutdown(self):
        if self.rules_active or self.fw_count():
            self.fw_remove()
        with self.lock:
            self.rules_active, self.lifted = False, False
        self.log("工具已关闭，围栏已解除。")
        self.save()

    def on_game_exit(self):
        if self.cfg.get("fence_on") and (self.lifted or self.pending_apply):
            self.log("游戏已退出，" + ("恢复围栏（组队模式只放开那一局）…" if self.lifted else "现在让围栏生效（下次启动起作用）…"))
            self.apply_fence()

    # ---------------------------------------------------------------- 选择
    def set_allowed(self, keys):
        with self.lock:
            self.allowed = set(keys) & set(self.db["dcs"])
            self.touch()

    def toggle(self, keys):
        with self.lock:
            keys = set(keys)
            if keys <= self.allowed:
                self.allowed -= keys
            else:
                self.allowed |= keys
            self.touch()

    def policy_allow(self, dc, key, rtt=None):
        """新出现的机房怎么处理：
        · 同一小区已有的机房你全部放行了 → 放行
        · 它的延迟不高于你已放行机房里最慢的那个（比如以后出现马来西亚机房）→ 放行
        · 否则屏蔽"""
        same = [k for k, d in self.db["dcs"].items() if d["sub"] == dc["sub"] and k != key]
        if same and all(k in self.allowed for k in same):
            return True
        ok_rtts = [self.db["dcs"][k]["rtt"] for k in self.allowed if self.db["dcs"].get(k, {}).get("rtt")]
        return rtt is not None and bool(ok_rtts) and rtt <= max(ok_rtts)

    def key_for(self, ip, sig=True):
        key = self.index.lookup(ip)
        if key:
            return key
        if not sig:
            return None
        a = ipaddress.ip_address(ip)
        return f"IP:{ipaddress.ip_network(f'{ip}/{24 if a.version == 4 else 64}', strict=False)}"

    # ---------------------------------------------------------------- 测速结果（监听线程调用）
    def on_qos_result(self, start, res):
        """res: {ip: {"port", "rtt", "replied", "sig"}}"""
        by_key = defaultdict(list)
        for ip, r in res.items():
            key = self.key_for(ip, r.get("sig"))
            if key:
                by_key[key].append((ip, r))
        new_keys = [k for k in by_key if k not in self.db["dcs"]]
        geo = {}
        if new_keys and self.cfg["use_geo"]:
            try:
                geo = geo_lookup([by_key[k][0][0] for k in new_keys])
            except Exception as e:
                self.log(f"新机房位置查询失败（先按屏蔽处理）: {e}")
        need_reapply, new_lines = False, []
        with self.lock:
            fence = self.rules_active
            for key, lst in by_key.items():
                dc = self.db["dcs"].get(key)
                if dc is None:
                    dc = make_dc(key, geo.get(lst[0][0], {}))
                    dc["first_seen"] = start
                    new_rtts = [r["rtt"] for _, r in lst if r["rtt"] is not None]
                    allow = self.policy_allow(dc, key, min(new_rtts) if new_rtts else None)
                    self.db["dcs"][key] = dc
                    if allow:
                        self.allowed.add(key)
                        if fence:
                            self.applied_allowed.add(key)
                    elif fence:
                        need_reapply = True
                    new_lines.append(f"{dc_name(dc)}（{dc['sub']}，{key}）→ {'放行' if allow else '屏蔽'}")
                rtts = [r["rtt"] for _, r in lst if r["rtt"] is not None]
                replied = any(r["replied"] for _, r in lst)
                for ip, _ in lst:
                    if ip not in dc["ips"]:
                        dc["ips"].append(ip)
                dc["ips"] = dc["ips"][-12:]
                dc["last_seen"], dc["last_check"] = start, start
                dc["seen"] = dc.get("seen", 0) + 1
                dc["last_status"] = "ok" if replied else "noreply"
                if rtts:
                    dc["rtt"], dc["rtt_time"] = min(rtts), start
            replied_keys = sorted((k for k, lst in by_key.items() if any(r["replied"] for _, r in lst)),
                                  key=lambda k: self.db["dcs"][k].get("rtt") or 9999)
            outside = [k for k in replied_keys if fence and k not in self.applied_allowed]
            self.last_check = {"time": start, "replied": replied_keys, "outside": outside, "fence": fence}
            self.touch()
        self.save()
        names = [f"{dc_name(self.db['dcs'][k])} {self.db['dcs'][k].get('rtt') or '?'}ms" for k in replied_keys[:8]]
        self.log(f"游戏测速完成：{len(replied_keys)} 个机房有回应 —— {'；'.join(names)}"
                 f"{' …' if len(replied_keys) > 8 else ''}")
        for line in new_lines:
            self.log("发现新机房：" + line)
        if self.cfg.get("full_measure_pending"):
            self.log("全量测速完成，正在恢复围栏… 请再【重启一次游戏】让围栏对之后的匹配生效。")
            self.apply_fence()
            return
        if fence:
            if outside:
                self.log(f"⚠ 有 {len(outside)} 个围栏外的机房测通了：" + "、".join(dc_name(self.db['dcs'][k]) for k in outside[:6])
                         + "（新机房已加入屏蔽；如果都是老机房，说明规则没挡住，请截图反馈）")
            else:
                self.log("✔ 核对通过：这次只有围栏内的机房测得通，这局只会匹配到它们。")
            inside = [k for k in replied_keys if k in self.applied_allowed]
            missing = [k for k in self.applied_allowed if k in self.db["dcs"] and k not in replied_keys]
            if missing:
                self.log(f"⚠ 你勾选的机房里有 {len(missing)} 个这次游戏没有测到："
                         + "、".join(dc_name(self.db['dcs'][k]) for k in missing[:6])
                         + f"（游戏不是每次都测全部机房），这局实际可用 {len(inside)} 个。机房太少会很难匹配。")
            rtts = [self.db["dcs"][k]["rtt"] for k in inside if self.db["dcs"][k].get("rtt")]
            if rtts and min(rtts) > 130:
                self.log(f"提示：围栏内最低延迟 {min(rtts)}ms。游戏匹配是从低延迟开始、随等待时间逐步放宽的，"
                         f"这么高的延迟可能要等 5–10 分钟以上才排得到；勾选更多同区机房会快一些。")
            if need_reapply:
                self.apply_fence()
            elif self.cfg.get("party_mode"):
                self.fw_remove()
                with self.lock:
                    self.rules_active, self.lifted = False, True
                    self.touch()
                self.log("组队模式：测速已完成，已临时放开（这局能连任何服务器；匹配仍按围栏内的测速）。游戏退出后自动恢复。")
        elif self.lifted:
            self.log("提示：组队模式放开期间游戏重新测速了（游戏大约每 20–30 分钟会重测一次），这次测到的是所有机房，"
                     "所以之后的匹配不再限制在围栏内。游戏退出后会自动恢复围栏；想马上恢复可以取消勾选组队模式。")

    def on_current_server(self, ip):
        key = self.index.lookup(ip)
        info = self.db["dcs"].get(key) if key else None
        if info is None:
            info = self.db["servers"].get(ip)
            if info is None and self.cfg["use_geo"]:
                try:
                    g = geo_lookup([ip]).get(ip, {})
                except Exception:
                    g = {}
                info = make_dc(key or f"IP:{ip}", g)
                with self.lock:
                    self.db["servers"][ip] = info
                    if len(self.db["servers"]) > 300:
                        for k in list(self.db["servers"])[:100]:
                            del self.db["servers"][k]
        info = info or make_dc(key or f"IP:{ip}", {})
        rtt = info.get("rtt")
        inside = (key in self.allowed) if key in self.db["dcs"] else any(
            d["sub"] == info["sub"] for k, d in self.db["dcs"].items() if k in self.allowed)
        with self.lock:
            self.current_server = {"ip": ip, "info": info, "rtt": rtt, "inside": inside, "since": time.time()}
            self.touch()
        self.log(f"进入游戏服务器 {ip} —— {info['provider']} · {loc_text(info)}"
                 + (f"，该机房测速 {rtt}ms" if rtt else "")
                 + ("" if inside or not self.cfg.get("fence_on") else "  ⚠ 不在你的围栏内"))

    def clear_current(self):
        with self.lock:
            if self.current_server:
                self.current_server = None
                self.touch()


def geo_lookup(ips):
    out = {}
    ips = list(dict.fromkeys(ips))
    for i in range(0, len(ips), 100):
        if i:
            time.sleep(4.5)
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,country,countryCode,city,lat,lon,org,as,query",
            data=json.dumps(ips[i:i + 100]).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "COD-Geofence/2.0"})
        with urllib.request.urlopen(req, timeout=12) as r:
            for it in json.loads(r.read().decode("utf-8")):
                if it.get("status") == "success":
                    out[it["query"]] = it
    return out


# ============================================================================ 监听：进程、测速事件、当前服务器
class Monitor:
    WINDOW = 3.0          # 测速开始后多少秒内首次联系的新地址算测速目标
    FINALIZE_AFTER = 25.0

    def __init__(self, core, clock=time.time):
        self.core = core
        self.clock = clock
        self.lock = threading.RLock()
        self.game_pids, self.game_ports, self.port_owner = set(), set(), {}
        self.last_owner_refresh = 0.0
        self.launch = None
        self.event = None
        self.recent_new = deque()        # 最近 1.5 秒首次发包的新地址 (ts, rip, len, rport)
        self.seen_remotes = set()
        self.qos_ips = set()
        self.win = defaultdict(deque)    # rip -> 最近 3 秒包时间（找当前服务器）
        self.win_tx = defaultdict(deque)  # rip -> 最近 3 秒"你发出去"的包时间：只收不发的不算当前服务器
        self.cur_ip, self.cur_last = None, 0.0

    # ---------------------------------------------------------------- 进程
    def poll_processes(self, first=False):
        procs = list_processes()
        pids = {pid for pid, n in procs.items() if GAME_RE.match(n)}
        exited = False
        with self.lock:
            if pids and not self.game_pids:
                self.seen_remotes.clear()
                self.qos_ips.clear()
                if first:
                    self.launch = {"start": None, "qos_done": True}
                    self.core.log("游戏已经在运行：这次启动的测速已经做完了，围栏要等下次启动游戏才生效。")
                else:
                    self.launch = {"start": self.clock(), "qos_done": False}
                    self.core.log(f"检测到游戏启动（{', '.join(procs[p] for p in pids)}），等待游戏测速…")
                    for p in pids:
                        path = process_path(p)
                        if path and path.lower() not in (x.lower() for x in self.core.cfg.get("programs", [])):
                            self.core.add_program(path)
                            if self.core.rules_active:
                                threading.Thread(target=self.core.apply_fence, daemon=True).start()
            elif not pids and self.game_pids:
                self.launch, self.event, self.cur_ip = None, None, None
                self.core.clear_current()
                self.core.log("游戏已退出。")
                exited = True
            self.game_pids = pids
        self.refresh_ports()
        if exited:
            threading.Thread(target=self.core.on_game_exit, daemon=True).start()

    def qos_done_now(self):
        """游戏正在运行，且这次启动的测速已经做完"""
        with self.lock:
            return bool(self.game_pids) and self.launch is not None and bool(self.launch.get("qos_done"))

    def refresh_ports(self):
        try:
            owners = udp_port_owners()
        except Exception:
            return
        with self.lock:
            self.port_owner = owners
            self.last_owner_refresh = time.time()
            self.game_ports = {p for p, pid in owners.items() if pid in self.game_pids}

    # ---------------------------------------------------------------- 包
    def on_packet(self, ts, src, sp, dst, dp, ln):
        if is_public(dst) and not is_public(src):
            d, rip, rport, lport = "tx", dst, dp, sp
        elif is_public(src) and not is_public(dst):
            d, rip, rport, lport = "rx", src, sp, dp
        else:
            return
        if lport not in self.game_ports:
            if not self.game_pids or time.time() - self.last_owner_refresh < 0.5:
                return
            self.refresh_ports()
            if lport not in self.game_ports:
                return
        with self.lock:
            if is_protected(rip):
                return
            new = rip not in self.seen_remotes
            if new:
                self.seen_remotes.add(rip)
                if d == "tx":
                    self.recent_new.append((ts, rip, ln, rport))
            while self.recent_new and ts - self.recent_new[0][0] > 1.5:
                self.recent_new.popleft()
            self._track_qos(ts, d, rip, rport, ln, new)
            if rip not in self.qos_ips and not (self.event and rip in self.event["eps"]):
                self.win[rip].append(ts)
                if d == "tx":
                    self.win_tx[rip].append(ts)

    def _track_qos(self, ts, d, rip, rport, ln, new):
        ev = self.event
        if ev is None and new and d == "tx":
            in_launch = self.launch is not None and not self.launch.get("qos_done")
            n29 = len({r for t, r, l, _ in self.recent_new if l == 29})
            nall = len({r for t, r, l, _ in self.recent_new})
            if (in_launch and ln == 29) or n29 >= 2 or nall >= 5:
                ev = self.event = {"start": ts, "eps": {}, "finalize_at": ts + self.FINALIZE_AFTER}
                for t, r, l, rp in self.recent_new:          # 补上前 1 秒内的其他新地址
                    if ts - t <= 1.0:
                        self._add_ep(ev, t, r, rp, l)
                self.core.log("游戏开始测速…" if in_launch else "游戏又在测速了（重新测速）…")
                return
        if ev is not None:
            ep = ev["eps"].get(rip)
            if ep is None and new and d == "tx" and ts - ev["start"] <= self.WINDOW:
                self._add_ep(ev, ts, rip, rport, ln)
                return
            if ep is not None:
                ep["last"] = max(ep["last"], ts)
                ep[d] += 1
                ep["pk"].append((ts, d))
                if d == "rx" and ln == ep["first_len"]:
                    ep["echo"] = True

    @staticmethod
    def _add_ep(ev, ts, rip, rport, ln):
        if rip not in ev["eps"]:
            ev["eps"][rip] = {"port": rport, "first": ts, "last": ts, "tx": 1, "rx": 0, "pk": [(ts, "tx")],
                              "first_len": ln, "echo": False}

    # ---------------------------------------------------------------- 定时任务
    def housekeeping(self):
        now = self.clock()
        ev = None
        with self.lock:
            if self.event and now >= self.event["finalize_at"]:
                ev, self.event = self.event, None
                if self.launch is not None:
                    self.launch["qos_done"] = True
        if ev:
            self._finalize(ev)
        self._update_current(now)

    def _finalize(self, ev):
        res = {}
        for rip, ep in ev["eps"].items():
            if ep["tx"] + ep["rx"] > 60 or ep["last"] > ev["start"] + 12:
                continue                       # 一直有流量的是大厅/游戏服务器，不是测速
            samples, last_tx = [], None
            for ts, d in sorted(ep["pk"]):
                if d == "tx":
                    last_tx = ts
                elif last_tx is not None and ts - last_tx < 1.5:
                    samples.append((ts - last_tx) * 1000)
                    last_tx = None
            res[rip] = {"port": ep["port"], "rtt": round(statistics.median(samples)) if samples else None,
                        "replied": ep["rx"] > 0, "sig": ep["first_len"] == 29 and ep["echo"]}
        with self.lock:
            self.qos_ips |= set(res)
            for ip in res:
                self.win.pop(ip, None)
        if res:
            self.core.on_qos_result(ev["start"], res)

    def _update_current(self, now):
        best, bestn, curn = None, 0, 0
        with self.lock:
            for rip in list(self.win):
                dq, tq = self.win[rip], self.win_tx[rip]
                while dq and now - dq[0] > 3.0:
                    dq.popleft()
                while tq and now - tq[0] > 3.0:
                    tq.popleft()
                if not dq:
                    del self.win[rip]
                    self.win_tx.pop(rip, None)
                    continue
                if len(tq) < 3:       # 你这边没在往外发（比如被围栏挡掉了），只是对方单方面发来的，不算
                    continue
                if rip == self.cur_ip:
                    curn = len(dq)
                if len(dq) > bestn:
                    best, bestn = rip, len(dq)
        if best and bestn >= 10:
            self.cur_last = now
            if best != self.cur_ip and (curn == 0 or bestn >= 2 * curn):   # 防止在两台服务器之间来回跳
                self.cur_ip = best
                threading.Thread(target=self.core.on_current_server, args=(best,), daemon=True).start()
        elif self.cur_ip and now - self.cur_last > 15:
            self.cur_ip = None
            self.core.clear_current()


class Capture:
    def __init__(self, core, monitor):
        self.core, self.monitor = core, monitor
        self.proc, self.running = None, False

    def start(self):
        self.proc = pktmon_start()
        self.running = True
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()

    def stop(self):
        self.running = False
        p, self.proc = self.proc, None
        pktmon_cleanup()
        if p and p.poll() is None:
            try:
                p.kill()
            except Exception:
                pass

    def _reader(self, proc):
        parser, buf = PktParser(), b""
        while self.running and self.proc is proc and proc.poll() is None:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for line in lines:
                r = parser.feed(line)
                if r:
                    try:
                        self.monitor.on_packet(*r)
                    except Exception as e:
                        self.core.log(f"处理数据包出错: {e}")
        if self.running and self.proc is proc:
            self.core.log("抓包意外中断，正在重新开始…")
            try:
                self.start()
            except Exception as e:
                self.running = False
                self.core.log(f"重新开始抓包失败: {e}")


def start_watchdog():
    """工具异常退出（崩溃/被强制结束）时，后台小进程负责删掉防火墙规则、停止抓包"""
    etl = PKTMON_ETL.replace("'", "''")
    cmd = (f"Wait-Process -Id {os.getpid()} -ErrorAction SilentlyContinue; "
           f"netsh advfirewall firewall delete rule name='{RULE_NAME}' | Out-Null; "
           f"pktmon stop | Out-Null; pktmon filter remove | Out-Null; "
           f"Remove-Item -LiteralPath '{etl}' -ErrorAction SilentlyContinue")
    try:
        subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", cmd],
                         creationflags=CREATE_NO_WINDOW | 0x00000200, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


# ============================================================================ 界面
PRESETS = [
    ("只新加坡", lambda d: d["sub"] == "新加坡"),
    ("新加坡+香港", lambda d: d["sub"] in ("新加坡", "香港")),
    ("亚洲低延迟", lambda d: d["sub"] in ("新加坡", "香港", "台湾", "日本", "韩国")),
    ("只欧洲", lambda d: d["region"] == "欧洲"),
    ("欧西", lambda d: d["sub"] == "欧西"), ("欧中", lambda d: d["sub"] == "欧中"),
    ("欧北", lambda d: d["sub"] == "欧北"), ("欧东", lambda d: d["sub"] == "欧东"),
    ("北美", lambda d: d["region"] == "北美"), ("美西", lambda d: d["sub"] == "美西"),
    ("美中", lambda d: d["sub"] == "美中"), ("美东", lambda d: d["sub"] == "美东"),
]
CHK = {True: "☑", False: "☐", None: "◩"}


def eff_rtt(d):
    """选机房用的延迟：优先游戏自己测的，没有就用工具测的"""
    return d.get("rtt") or d.get("est_rtt")


class App:
    COLS = [("rtt", "游戏测速", 78), ("est", "工具测速", 78), ("scope", "云地区", 145), ("nets", "IP段", 50),
            ("time", "游戏测速时间", 100), ("state", "本次启动", 112)]

    def __init__(self, root):
        self.root = root
        self.core = Core()
        self.monitor = Monitor(self.core)
        self.capture = Capture(self.core, self.monitor)
        self.alive = True
        self.shown_version = -1
        self._launch_sig = None
        self._build()
        start_watchdog()
        threading.Thread(target=self._startup, daemon=True).start()
        self._tick()

    # ---------------------------------------------------------------- 界面搭建
    def _build(self):
        r = self.root
        r.title(APP_NAME)
        r.geometry("1240x900")
        r.minsize(1020, 720)
        st = ttk.Style()
        try:
            st.theme_use("vista")
        except tk.TclError:
            pass
        st.configure(".", font=("Microsoft YaHei UI", 9))
        st.configure("Treeview", rowheight=24)
        st.configure("Big.TButton", font=("Microsoft YaHei UI", 11, "bold"))

        top = ttk.Frame(r, padding=(10, 8, 10, 4))
        top.pack(fill="x")
        self.launch_frame = ttk.Frame(top)
        self.launch_frame.pack(side="left")
        self.btn_watch = ttk.Button(top, text="■ 停止监听", width=11, command=self.toggle_watch)
        self.btn_watch.pack(side="left", padx=(6, 0))
        self.v_status = tk.StringVar(value="启动中…")
        ttk.Label(top, textvariable=self.v_status, foreground="#444").pack(side="left", padx=12)

        lf = ttk.LabelFrame(r, text="日志（自动按天保存）", padding=4)
        lf.pack(side="bottom", fill="x", padx=10, pady=(4, 10))
        lb = ttk.Frame(lf)
        lb.pack(side="right", fill="y", padx=(6, 0))
        ttk.Button(lb, text="打开日志文件夹", command=self.open_logs).pack(fill="x")
        ttk.Button(lb, text="复制全部日志", command=self.copy_logs).pack(fill="x", pady=(4, 0))
        self.logbox = tk.Text(lf, height=7, font=("Consolas", 9), wrap="word", state="disabled")
        self.logbox.pack(side="left", fill="x", expand=True)

        body = ttk.Frame(r, padding=(10, 4))
        body.pack(fill="both", expand=True)
        left = ttk.Frame(body)
        left.pack(side="left", fill="both", expand=True)
        ttk.Label(left, text="点 ☑/☐ 勾选要保留的机房（大区、小区或单个都能点）。游戏测速 = 游戏启动时自己测的；"
                             "工具测速 = ping 同一厂商同一城市的官方测速点（随时可测，不用开游戏）。",
                  foreground="#555").pack(anchor="w", pady=(0, 4))
        tf = ttk.Frame(left)
        tf.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(tf, columns=[c[0] for c in self.COLS], show="tree headings", selectmode="none")
        self.tree.heading("#0", text="机房（勾选 = 保留）")
        self.tree.column("#0", width=280, anchor="w")
        for key, title, w in self.COLS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=w, anchor="w" if key in ("prov", "scope", "state") else "center")
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="left", fill="y")
        self.tree.tag_configure("group", font=("Microsoft YaHei UI", 9, "bold"))
        self.tree.tag_configure("on", foreground="#1e7b34")
        self.tree.tag_configure("off", foreground="#888")
        self.tree.bind("<Button-1>", self.on_tree_click)

        right = ttk.Frame(body, padding=(12, 0, 0, 0), width=300)
        right.pack(side="left", fill="y")
        pf = ttk.LabelFrame(right, text="快速选择（替换当前勾选）", padding=8)
        pf.pack(fill="x")
        for i, (name, _) in enumerate(PRESETS):
            ttk.Button(pf, text=name, width=11, command=lambda n=name: self.apply_preset(n)).grid(
                row=i // 3, column=i % 3, padx=2, pady=2)
        rf = ttk.Frame(pf)
        rf.grid(row=len(PRESETS) // 3 + 1, column=0, columnspan=3, pady=(6, 0), sticky="w")
        ttk.Label(rf, text="延迟 ≤").pack(side="left")
        self.v_rtt = tk.IntVar(value=self.core.cfg.get("rtt_pick", 60))
        ttk.Spinbox(rf, from_=5, to=400, increment=5, width=5, textvariable=self.v_rtt).pack(side="left", padx=3)
        ttk.Label(rf, text="ms").pack(side="left")
        ttk.Button(rf, text="按延迟选", command=self.pick_by_rtt).pack(side="left", padx=6)
        sf = ttk.Frame(pf)
        sf.grid(row=len(PRESETS) // 3 + 2, column=0, columnspan=3, pady=(6, 0), sticky="w")
        ttk.Button(sf, text="全选", width=8, command=self.core.select_all).pack(side="left", padx=2)
        ttk.Button(sf, text="全不选", width=8, command=self.core.select_none).pack(side="left", padx=2)
        ttk.Button(sf, text="恢复上次", width=10, command=self.core.restore_prev).pack(side="left", padx=2)

        ff = ttk.LabelFrame(right, text="围栏", padding=8)
        ff.pack(fill="x", pady=8)
        self.v_sel = tk.StringVar()
        ttk.Label(ff, textvariable=self.v_sel, wraplength=275, justify="left").pack(anchor="w")
        self.v_fence = tk.StringVar()
        self.lbl_fence = ttk.Label(ff, textvariable=self.v_fence, wraplength=275, justify="left",
                                   font=("Microsoft YaHei UI", 9, "bold"))
        self.lbl_fence.pack(anchor="w", pady=(4, 6))
        ttk.Button(ff, text="应用围栏", style="Big.TButton", command=self.on_apply).pack(fill="x", ipady=4)
        self.v_party = tk.BooleanVar(value=self.core.cfg.get("party_mode", False))
        ttk.Checkbutton(ff, text="组队模式：测速完成后放开（能进队友的服务器，可随时切换）", variable=self.v_party,
                        command=self.on_party_toggle).pack(anchor="w", pady=(6, 0))
        bf = ttk.Frame(ff)
        bf.pack(fill="x", pady=(6, 0))
        ttk.Button(bf, text="解除围栏", command=lambda: self.bg(self.core.remove_fence)).pack(side="left", expand=True,
                                                                                         fill="x")
        ttk.Button(bf, text="快速测速", command=self.quick_measure).pack(side="left", expand=True, fill="x", padx=(4, 0))
        ttk.Button(bf, text="全量测速", command=self.full_measure).pack(side="left", expand=True, fill="x", padx=(4, 0))
        ttk.Label(ff, text="· 改了围栏：重启游戏立刻生效，或等游戏\n  下次重新测速（约 20–30 分钟一次）\n· 关闭本工具会自动解除围栏", foreground="#a05a00",
                  justify="left").pack(anchor="w", pady=(6, 0))

        cf = ttk.LabelFrame(right, text="游戏状态", padding=8)
        cf.pack(fill="both", expand=True)
        self.v_cur = tk.StringVar(value="当前对局服务器：—")
        ttk.Label(cf, textvariable=self.v_cur, wraplength=275, justify="left", foreground="#1a5fb4").pack(anchor="w")
        self.v_check = tk.StringVar(value="上次启动核对：暂无")
        ttk.Label(cf, textvariable=self.v_check, wraplength=275, justify="left").pack(anchor="w", pady=(6, 0))
        self.v_progs = tk.StringVar()
        ttk.Label(cf, textvariable=self.v_progs, wraplength=275, justify="left", foreground="#666").pack(
            anchor="w", pady=(8, 0))
        gb = ttk.Frame(cf)
        gb.pack(fill="x", pady=(4, 0))
        ttk.Button(gb, text="重新检测游戏", command=lambda: self.bg(lambda: self.core.ensure_programs(True))).pack(
            side="left")
        ttk.Button(gb, text="添加 cod.exe…", command=self.add_program).pack(side="left", padx=4)
        ttk.Button(gb, text="更新IP段", command=lambda: self.bg(self._refresh_ranges)).pack(side="left")
        r.protocol("WM_DELETE_WINDOW", self.on_close)
        try:
            r.protocol("WM_SAVE_YOURSELF", self.on_session_end)
        except tk.TclError:
            pass

    # ---------------------------------------------------------------- 树
    def _groups(self):
        dcs = self.core.dcs()
        tree = defaultdict(lambda: defaultdict(list))
        for k, d in dcs.items():
            tree[d["region"]][d["sub"]].append(k)
        return dcs, tree

    @staticmethod
    def _rtt_range(dcs, keys, field="rtt"):
        v = [dcs[k][field] for k in keys if dcs[k].get(field) is not None]
        if not v:
            return "—"
        return f"{min(v)} ms" if min(v) == max(v) else f"{min(v)}–{max(v)} ms"

    def rebuild_tree(self):
        opened = {iid for iid in self._all_items() if self.tree.item(iid, "open")}
        first = not self.tree.get_children()
        self.tree.delete(*self.tree.get_children())
        dcs, groups = self._groups()
        allowed = set(self.core.allowed)
        blocked_now = self.core.blocked_now()
        chk = self.core.last_check
        minrtt = lambda ks: min([eff_rtt(dcs[k]) for k in ks if eff_rtt(dcs[k])] or [9999])
        for region in sorted(groups, key=lambda g: REGION_ORDER.index(g) if g in REGION_ORDER else 99):
            subs = groups[region]
            all_keys = [k for s in subs.values() for k in s]
            rid = f"R:{region}"
            n_on = sum(1 for k in all_keys if k in allowed)
            self.tree.insert("", "end", iid=rid, open=(rid in opened) or (first and region == "亚洲"),
                             text=f"{CHK[self._state(all_keys, allowed)]} {region}（{n_on}/{len(all_keys)}）",
                             values=(self._rtt_range(dcs, all_keys), self._rtt_range(dcs, all_keys, "est_rtt"),
                                     "", "", "", ""), tags=("group",))
            order = SUB_FIXED.get(region)
            for sub in sorted(subs, key=lambda s: (order.index(s) if order and s in order else 50, minrtt(subs[s]))):
                keys = sorted(subs[sub], key=lambda k: eff_rtt(dcs[k]) or 9999)
                sid = f"S:{region}/{sub}"
                n_on = sum(1 for k in keys if k in allowed)
                hint = f"  {SUB_HINT[sub]}" if sub in SUB_HINT else ""
                self.tree.insert(rid, "end", iid=sid, open=sid in opened,
                                 text=f"{CHK[self._state(keys, allowed)]} {sub}（{n_on}/{len(keys)}）{hint}",
                                 values=(self._rtt_range(dcs, keys), self._rtt_range(dcs, keys, "est_rtt"),
                                         "", "", "", ""), tags=("group",))
                for k in keys:
                    d = dcs[k]
                    on = k in allowed
                    city = d.get("city_zh") or d.get("city") or "?"
                    if d.get("cc") and d["region"] in ("欧洲", "北美"):
                        city = f"{CC_ZH.get(d['cc'], d['cc'])} {city}"
                    if chk and k in chk["replied"]:
                        state = f"✔ 测通 {d.get('rtt') or '?'}ms"
                    elif k in blocked_now:
                        state = "已屏蔽"
                    elif chk and d.get("last_check") == chk["time"] and d.get("last_status") == "noreply":
                        state = "✖ 无回应"
                    else:
                        state = ""
                    est = d.get("est_rtt")
                    self.tree.insert(sid, "end", iid=f"D:{k}", text=f"{CHK[on]} {d['provider']} · {city}",
                                     values=(f"{d['rtt']} ms" if d.get("rtt") else "—",
                                             f"{est} ms" if est is not None else "—", d["scope"],
                                             self.core.nets_count(k) or "无", fmt_time(d.get("rtt_time")), state),
                                     tags=("on" if on else "off",))

    def _all_items(self, parent=""):
        for iid in self.tree.get_children(parent):
            yield iid
            yield from self._all_items(iid)

    @staticmethod
    def _state(keys, allowed):
        n = sum(1 for k in keys if k in allowed)
        return True if n == len(keys) and keys else (False if n == 0 else None)

    def _keys_under(self, iid):
        if iid.startswith("D:"):
            return [iid[2:]]
        return [x[2:] for x in self._all_items(iid) if x.startswith("D:")]

    def on_tree_click(self, ev):
        iid = self.tree.identify_row(ev.y)
        if not iid or "indicator" in self.tree.identify("element", ev.x, ev.y):
            return
        if self.tree.identify_column(ev.x) != "#0":
            return
        self.core.toggle(self._keys_under(iid))
        return "break"

    # ---------------------------------------------------------------- 操作
    def apply_preset(self, name):
        fn = dict(PRESETS)[name]
        self.core.set_allowed([k for k, d in self.core.dcs().items() if fn(d)])
        self.core.log(f"已选择「{name}」，确认后点【应用围栏】。")

    def pick_by_rtt(self):
        try:
            n = int(self.v_rtt.get())
        except (tk.TclError, ValueError):
            return
        self.core.cfg["rtt_pick"] = n
        keys = [k for k, d in self.core.dcs().items() if eff_rtt(d) and eff_rtt(d) <= n]
        self.core.set_allowed(keys)
        self.core.log(f"已选择延迟 ≤ {n}ms 的 {len(keys)} 个机房，确认后点【应用围栏】。")

    def _render_launchers(self):
        for w in self.launch_frame.winfo_children():
            w.destroy()
        launchers = self.core.cfg.get("launchers") or []
        for l in launchers:
            ttk.Button(self.launch_frame, text=f"▶ 启动 {l['label']}", command=lambda l=l: self.launch_game(l)).pack(
                side="left", padx=(0, 6))
        if not launchers:
            ttk.Label(self.launch_frame, text="（没找到可启动的游戏）", foreground="#888").pack(side="left")

    def launch_game(self, l):
        if self.monitor.game_pids:
            messagebox.showinfo(APP_NAME, "游戏已经在运行了。\n要让围栏改动生效，请先退出游戏再从这里启动。")
            return

        def job():
            for _ in range(240):                  # 等正在进行的操作（比如写围栏规则）结束
                if not self.core.busy:
                    break
                time.sleep(0.25)
            c = self.core
            if c.cfg.get("fence_on") and not c.rules_active and not c.cfg.get("full_measure_pending"):
                c.apply_fence()
            try:   # 交给资源管理器打开：和点开始菜单一样，游戏以普通权限运行
                subprocess.Popen(["explorer.exe", l["target"]])
            except OSError as e:
                c.log(f"启动游戏失败: {e}")
                return
            if c.rules_active:
                subs = sorted({c.db["dcs"][k]["sub"] for k in c.applied_allowed if k in c.db["dcs"]})
                state = f"围栏生效中（{'、'.join(subs)}，{'组队模式' if c.cfg.get('party_mode') else '强制锁定'}）"
            elif c.cfg.get("full_measure_pending"):
                state = "全量测速（这一局不带围栏）"
            else:
                state = "围栏未启用"
            c.log(f"已启动游戏：{l['label']}。{state}。等待游戏测速…")
        threading.Thread(target=job, daemon=True).start()

    def open_logs(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        try:
            os.startfile(LOG_DIR)
        except OSError as e:
            self.core.log(f"打开日志文件夹失败: {e}（位置：{LOG_DIR}）")

    def copy_logs(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.logbox.get("1.0", "end").strip())
        self.core.log("日志已复制到剪贴板，可以直接粘贴给别人看。")

    def on_apply(self):
        if self.monitor.game_pids and not messagebox.askokcancel(
                APP_NAME, "游戏正在运行。\n\n围栏的「能不能连上」会立刻生效，但「匹配去哪」是游戏启动时测速决定的：\n"
                          "· 扩大范围（比如加上香港）：要重启游戏，或等游戏下次重新测速（约 20–30 分钟），匹配才会去新加的机房；\n"
                          "· 缩小范围：本局还可能匹配到刚挡掉的机房，然后连接失败。\n\n"
                          "建议应用后找机会重启游戏。现在应用？"):
            return
        self.bg(self.core.apply_fence)

    def on_party_toggle(self):
        on = bool(self.v_party.get())
        self.bg(lambda: self.core.set_party_mode(on, qos_done=self.monitor.qos_done_now()))

    def quick_measure(self):
        threading.Thread(target=self.core.quick_measure, daemon=True).start()

    def full_measure(self):
        if messagebox.askokcancel(APP_NAME, "全量测速：\n\n1. 现在会临时撤掉围栏；\n2. 你启动（或重启）游戏，工具记录全部机房的延迟；"
                                            "\n3. 测完自动恢复围栏；\n4. 再重启一次游戏，围栏才对之后的匹配生效。\n\n继续？"):
            self.bg(self.core.start_full_measure)

    def add_program(self):
        p = filedialog.askopenfilename(title="选择游戏的 cod.exe", filetypes=[("cod.exe", "cod*.exe"), ("程序", "*.exe")])
        if p:
            self.core.add_program(p)
            if self.core.rules_active:
                self.bg(self.core.apply_fence)

    def _refresh_ranges(self):
        if self.core.refresh_ranges(force=True) and self.core.rules_active:
            self.core.apply_fence()

    def bg(self, fn):
        if self.core.busy:
            self.core.log("上一个操作还在进行，请稍等…")
            return

        def _run():
            self.core.busy = True
            try:
                fn()
            except Exception as e:
                self.core.log(f"操作失败: {e}")
            finally:
                self.core.busy = False
        threading.Thread(target=_run, daemon=True).start()

    def toggle_watch(self):
        if self.capture.running:
            self.capture.stop()
            self.core.log("已停止监听（围栏规则不受影响）。")
        else:
            self.bg(self._start_capture)

    def _start_capture(self):
        try:
            self.capture.start()
            self.core.log("监听已开始（pktmon 抓 UDP 包头，按游戏进程过滤）。")
        except Exception as e:
            self.core.log(f"开始监听失败: {e}")

    def _startup(self):
        self.core.busy = True
        try:
            self.monitor.poll_processes(first=True)
            self._start_capture()
            try:
                ls = detect_launchers()
                self.core.cfg["launchers"] = ls
                self.core.touch()
                self.core.log("可以从工具直接启动：" + ("、".join(l["label"] for l in ls) if ls else "没找到（可以照常从别处启动）"))
            except Exception as e:
                self.core.log(f"查找游戏启动方式出错: {e}")
            self.core.startup(game_running=bool(self.monitor.game_pids))
        except Exception as e:
            self.core.log(f"启动出错: {e}")
        finally:
            self.core.busy = False
        threading.Thread(target=self.core.quick_measure, daemon=True).start()   # 打开工具顺便测一遍
        threading.Thread(target=self._housekeeping, daemon=True).start()

    def _housekeeping(self):
        last_poll = 0.0
        while self.alive:
            try:
                now = time.time()
                if now - last_poll >= 1.0:
                    last_poll = now
                    self.monitor.poll_processes()
                self.monitor.housekeeping()
            except Exception as e:
                self.core.log(f"后台任务出错: {e}")
            time.sleep(0.5)

    # ---------------------------------------------------------------- 刷新
    def _tick(self):
        try:
            while True:
                msg = self.core.logq.get_nowait()
                self.logbox.config(state="normal")
                self.logbox.insert("end", msg + "\n")
                self.logbox.see("end")
                self.logbox.config(state="disabled")
        except queue.Empty:
            pass
        if self.core.version != self.shown_version:
            self.shown_version = self.core.version
            self.rebuild_tree()
            self._refresh_panels()
            sig = tuple(l["target"] for l in self.core.cfg.get("launchers") or [])
            if sig != self._launch_sig and "launchers" in self.core.cfg:
                self._launch_sig = sig
                self._render_launchers()
        game = "运行中" if self.monitor.game_pids else "未运行"
        ports = sorted(self.monitor.game_ports)
        self.v_status.set(f"监听：{'开' if self.capture.running else '关'}　|　游戏：{game}"
                          + (f"（UDP 端口 {ports[:4]}{'…' if len(ports) > 4 else ''}）" if ports else "")
                          + ("　|　正在处理，请稍等…" if self.core.busy else ""))
        self.btn_watch.config(text="■ 停止监听" if self.capture.running else "▶ 开始监听")
        self.root.after(500, self._tick)

    def _refresh_panels(self):
        c = self.core
        dcs = c.dcs()
        allowed = c.allowed
        subs = defaultdict(int)
        for k in allowed:
            subs[dcs[k]["sub"]] += 1
        self.v_sel.set(f"已勾选 {len(allowed)} / {len(dcs)} 个机房：" + ("、".join(f"{s}×{n}" for s, n in subs.items()) or "（无）"))
        st = c.fence_state()
        if c.cfg.get("full_measure_pending"):
            self.v_fence.set("全量测速等待中：请启动游戏（这一局不带围栏）")
            self.lbl_fence.configure(foreground="#a05a00")
        elif st == "on":
            self.v_fence.set(f"✔ 围栏生效中：放行 {len(c.applied_allowed)} 个、屏蔽 {len(dcs) - len(c.applied_allowed)} 个机房"
                             + ("\n（组队模式：测速完成后会放开）" if c.cfg.get("party_mode") else "\n（全程强制锁定）"))
            self.lbl_fence.configure(foreground="#1e7b34")
        elif st == "changed":
            self.v_fence.set("● 勾选有改动，还没应用 → 点【应用围栏】")
            self.lbl_fence.configure(foreground="#c01c28")
        elif st == "lifted":
            self.v_fence.set("组队模式：本局已放开（匹配仍按围栏内的测速），游戏退出后自动恢复")
            self.lbl_fence.configure(foreground="#1a5fb4")
        elif st == "pending":
            self.v_fence.set("等游戏退出后生效（这局启动时没带围栏）\n想现在就锁：点【应用围栏】")
            self.lbl_fence.configure(foreground="#a05a00")
        else:
            self.v_fence.set("围栏未生效：所有机房都可用（正常匹配）" if len(allowed) == len(dcs)
                             else "围栏未生效（正常匹配）\n勾好要保留的机房后点【应用围栏】")
            self.lbl_fence.configure(foreground="#666")
        chk = c.last_check
        if chk:
            names = [f"{dc_name(dcs[k])} {dcs[k].get('rtt') or '?'}ms" for k in chk["replied"] if k in dcs]
            txt = f"上次启动核对（{fmt_time(chk['time'])}）：{len(chk['replied'])} 个机房测得通\n" + "\n".join(names[:6])
            if len(names) > 6:
                txt += f"\n…等 {len(names)} 个"
            if chk["fence"] and not chk["outside"]:
                txt += "\n✔ 全部在围栏内"
            elif chk["outside"]:
                txt += f"\n⚠ 有 {len(chk['outside'])} 个在围栏外"
            self.v_check.set(txt)
        cur = c.current_server
        if cur:
            i = cur["info"]
            self.v_cur.set(f"当前对局服务器：{cur['ip']}\n{i['provider']} · {loc_text(i)}"
                           + (f"\n该机房测速 ≈ {cur['rtt']} ms" if cur["rtt"] else "")
                           + ("" if cur["inside"] or not c.cfg.get("fence_on") else "\n⚠ 不在围栏内"))
        else:
            self.v_cur.set("当前对局服务器：—（进入对局后显示）")
        progs = c.cfg.get("programs", [])
        self.v_progs.set("游戏程序：" + ("、".join(program_label(p) for p in progs) or "未找到")
                         + f"\nIP 段数据：{c.ranges_info()}")

    def on_close(self):
        if self.monitor.game_pids and self.core.rules_active:
            if not messagebox.askyesno(APP_NAME, "游戏正在运行。关闭本工具会解除围栏：\n\n"
                                                 "这局游戏启动时的测速结果不会变，匹配仍只看围栏内的机房，"
                                                 "但游戏服务器不再被强制挡住（相当于组队模式）。\n\n确定关闭？"):
                return
        self._shutdown()

    def on_session_end(self):
        self._shutdown()

    def _shutdown(self):
        self.alive = False
        try:
            self.capture.stop()
        except Exception:
            pass
        try:
            self.core.shutdown()
        finally:
            self.root.destroy()


def smoke_test(out_path):
    """打包后自检（不需要管理员）：数据文件是否带上、能否载入"""
    lines = [f"version={APP_VERSION}", f"frozen={getattr(sys, 'frozen', False)}", f"base_dir={base_dir()}",
             f"seed_exists={os.path.isfile(SEED_FILE)}", f"ranges_exists={os.path.isfile(RANGES_BUNDLED)}"]
    try:
        core = Core(fw=(lambda r, p: (0, []), lambda *x: None, lambda *x: 0), persist=False)
        sg = {k for k, d in core.db["dcs"].items() if d["sub"] == "新加坡"}
        lines += [f"dcs={len(core.db['dcs'])}", f"ranges={core.ranges_info()}",
                  f"sg_only_block_ranges={len(block_ranges(set(core.db['dcs']) - sg, core.ranges))}",
                  f"lookup_paris={core.index.lookup('45.77.63.34')}"]
        root = tk.Tk()
        root.withdraw()
        lines.append(f"tk_ok={root.tk.call('info', 'patchlevel')}")
        root.destroy()
    except Exception as e:
        lines.append(f"ERROR={e!r}")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


_instance_mutex = None


def already_running():
    """防止同时开两个（会抢 pktmon 和防火墙规则）。旧版脚本没有互斥量，用窗口标题兜底。"""
    global _instance_mutex
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    _instance_mutex = k32.CreateMutexW(None, False, "Local\\CODGeofenceSingleInstance")
    if ctypes.get_last_error() == 183:          # ERROR_ALREADY_EXISTS
        return True
    return bool(ctypes.windll.user32.FindWindowW(None, APP_NAME))


def main():
    if "--smoke" in sys.argv:
        smoke_test(sys.argv[sys.argv.index("--smoke") + 1])
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    if not is_admin():
        if relaunch_as_admin():
            return
        tk.Tk().withdraw()
        messagebox.showerror(APP_NAME, "需要管理员权限（修改防火墙 + pktmon 抓包）。")
        return
    if already_running():
        tk.Tk().withdraw()
        messagebox.showinfo(APP_NAME, "COD 机房围栏已经开着了（同时开两个会互相干扰）。\n\n"
                                      "请先关闭已经打开的那个窗口，再重新打开。")
        return
    os.makedirs(DATA_DIR, exist_ok=True)
    os.chdir(DATA_DIR)          # 工作目录固定到数据文件夹，不往 exe 所在的文件夹里写任何东西
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
