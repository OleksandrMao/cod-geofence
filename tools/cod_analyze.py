# -*- coding: utf-8 -*-
"""
分析 cod_capture.py 的采集结果：
  · 游戏进程（cod*.exe）发过/收过 UDP 的所有远端 IP 和端口（按首次出现时间、按阶段）
  · 每 5 秒的新远端数量（看测速"爆发"在什么时候）
  · 游戏的 TCP 连接、全部 DNS 解析、本机发往公网的 ICMP、无法归属进程的 UDP 流
  · 可选：位置/运营商（ip-api.com）、反向 DNS、ICMP 延迟
用法：python cod_analyze.py <采集目录> [--no-enrich]
输出：<采集目录>/report.txt 和 report.json
"""
import ctypes
import ctypes.wintypes as wt
import ipaddress
import json
import os
import socket
import struct
import sys
import time
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

PHASE_NAMES = {"start": "启动/准备", "lobby": "大厅", "search1": "匹配#1", "match": "对局", "search2": "匹配#2",
               "mark": "标记后", "end": "结束"}


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private or a.is_link_local


# ----------------------------------------------------------------------------- pcapng
def read_pcapng(path):
    endian = "<"
    links, tsres, tsoff = [], [], []
    with open(path, "rb") as f:
        while True:
            hdr = f.read(8)
            if len(hdr) < 8:
                return
            btype, blen = struct.unpack(endian + "II", hdr)
            if btype == 0x0A0D0D0A:
                magic = f.read(4)
                endian = "<" if struct.unpack("<I", magic)[0] == 0x1A2B3C4D else ">"
                blen = struct.unpack(endian + "I", hdr[4:8])[0]
                f.read(blen - 12)
                links, tsres, tsoff = [], [], []
                continue
            if blen < 12:
                return
            body = f.read(blen - 8)
            if len(body) < blen - 8:
                return
            if btype == 1:  # IDB
                link = struct.unpack_from(endian + "H", body, 0)[0]
                res, off = 1e-6, 0
                o, end = 8, len(body) - 4
                while o + 4 <= end:
                    code, olen = struct.unpack_from(endian + "HH", body, o)
                    if code == 0:
                        break
                    val = body[o + 4:o + 4 + olen]
                    if code == 9 and olen >= 1:
                        v = val[0]
                        res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                    elif code == 14 and olen == 8:
                        off = struct.unpack(endian + "q", val)[0]
                    o += 4 + ((olen + 3) & ~3)
                links.append(link)
                tsres.append(res)
                tsoff.append(off)
            elif btype == 6:  # EPB
                iface, th, tl, caplen, origlen = struct.unpack_from(endian + "IIIII", body, 0)
                data = body[20:20 + caplen]
                r = tsres[iface] if iface < len(tsres) else 1e-6
                o = tsoff[iface] if iface < len(tsoff) else 0
                yield ((th << 32) | tl) * r + o, (links[iface] if iface < len(links) else 1), data


def decode(link, data):
    off = 0
    if link == 1:
        if len(data) < 14:
            return None
        et = struct.unpack_from("!H", data, 12)[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(data) >= off + 4:
            et = struct.unpack_from("!H", data, off + 2)[0]
            off += 4
    elif link in (12, 14, 101, 228, 229):
        if not data:
            return None
        v = data[0] >> 4
        et = 0x0800 if v == 4 else (0x86DD if v == 6 else None)
    else:
        return None
    if et == 0x0800:
        if len(data) < off + 20:
            return None
        ihl = (data[off] & 0x0F) * 4
        length, ipid, frag = struct.unpack_from("!HHH", data, off + 2)
        proto = data[off + 9]
        src = socket.inet_ntoa(data[off + 12:off + 16])
        dst = socket.inet_ntoa(data[off + 16:off + 20])
        l4 = off + ihl
        if frag & 0x1FFF:
            proto = -1
    elif et == 0x86DD:
        if len(data) < off + 40:
            return None
        plen = struct.unpack_from("!H", data, off + 4)[0]
        proto = data[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
        l4, ipid, length = off + 40, None, plen + 40
        hops = 0
        while proto in (0, 43, 44, 60) and len(data) >= l4 + 8 and hops < 4:
            nh = data[l4]
            if proto == 44:
                if struct.unpack_from("!H", data, l4 + 2)[0] & 0xFFF8:
                    nh = -1
                l4 += 8
            else:
                l4 += (data[l4 + 1] + 1) * 8
            proto, hops = nh, hops + 1
    else:
        return None
    d = {"src": src, "dst": dst, "proto": proto, "len": length, "ipid": ipid}
    if proto == 17 and len(data) >= l4 + 8:
        d["sport"], d["dport"] = struct.unpack_from("!HH", data, l4)
        d["payload"] = data[l4 + 8:]
    elif proto == 6 and len(data) >= l4 + 4:
        d["sport"], d["dport"] = struct.unpack_from("!HH", data, l4)
    elif proto in (1, 58) and len(data) >= l4 + 2:
        d["icmp"] = (data[l4], data[l4 + 1])
    return d


def dns_name(p, off):
    labels, end, hops = [], None, 0
    while True:
        if off >= len(p):
            raise ValueError("trunc")
        n = p[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(p):
                raise ValueError("trunc")
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | p[off + 1]
            hops += 1
            if hops > 30:
                raise ValueError("loop")
            continue
        labels.append(p[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels), (end if end is not None else off)


def parse_dns(p):
    if len(p) < 12:
        return None
    _, flags, qd, an, _, _ = struct.unpack_from("!HHHHHH", p, 0)
    off, qs, ans = 12, [], []
    try:
        for _ in range(qd):
            name, off = dns_name(p, off)
            qt = struct.unpack_from("!H", p, off)[0]
            off += 4
            qs.append((name, qt))
        for _ in range(an):
            name, off = dns_name(p, off)
            typ, _, _, rdlen = struct.unpack_from("!HHIH", p, off)
            off += 10
            rd = p[off:off + rdlen]
            if typ == 1 and len(rd) == 4:
                ans.append((name, "A", socket.inet_ntoa(rd)))
            elif typ == 28 and len(rd) == 16:
                ans.append((name, "AAAA", socket.inet_ntop(socket.AF_INET6, rd)))
            elif typ == 5:
                ans.append((name, "CNAME", dns_name(p, off)[0]))
            off += rdlen
    except (ValueError, struct.error, IndexError):
        pass
    return {"qr": flags >> 15, "qs": qs, "ans": ans}


# ----------------------------------------------------------------------------- 丰富信息
class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", wt.ULONG), ("Status", wt.ULONG), ("RoundTripTime", wt.ULONG),
                ("DataSize", wt.USHORT), ("Reserved", wt.USHORT), ("Data", ctypes.c_void_p),
                ("Options", IP_OPTION_INFORMATION)]


_iphlp = ctypes.WinDLL("iphlpapi")
_iphlp.IcmpCreateFile.restype = ctypes.c_void_p
_iphlp.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
_iphlp.IcmpSendEcho.argtypes = [ctypes.c_void_p, wt.ULONG, ctypes.c_void_p, wt.WORD,
                                ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, wt.DWORD]
_iphlp.IcmpSendEcho.restype = wt.DWORD


def icmp_ping(ip, count=3, timeout_ms=1000):
    if ipaddress.ip_address(ip).version != 4:
        return None
    h = _iphlp.IcmpCreateFile()
    try:
        addr = struct.unpack("<I", socket.inet_aton(ip))[0]
        payload = b"cod-analyze-latency-probe-32byte"
        data = ctypes.create_string_buffer(payload, len(payload))
        buf = ctypes.create_string_buffer(ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 64)
        best = None
        for _ in range(count):
            if _iphlp.IcmpSendEcho(h, addr, data, len(payload), None, buf, len(buf), timeout_ms):
                rep = ICMP_ECHO_REPLY.from_buffer(buf)
                if rep.Status == 0:
                    best = rep.RoundTripTime if best is None else min(best, rep.RoundTripTime)
        return best if best is not None else -1
    finally:
        _iphlp.IcmpCloseHandle(h)


def geo_batch(ips):
    out = {}
    for i in range(0, len(ips), 100):
        if i:
            time.sleep(4.5)  # ip-api 免费限速
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,countryCode,regionName,city,org,as,query",
            data=json.dumps(ips[i:i + 100]).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "cod-analyze/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            for it in json.loads(r.read().decode("utf-8")):
                if it.get("status") == "success":
                    out[it["query"]] = it
    return out


def ptr(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def enrich(ips):
    ips = sorted(set(ips))
    info = {ip: {} for ip in ips}
    with ThreadPoolExecutor(32) as pool:
        pings = dict(zip(ips, pool.map(icmp_ping, ips)))
        ptrs = dict(zip(ips, pool.map(ptr, ips)))
    try:
        geo = geo_batch(ips)
    except Exception as e:
        print("ip-api 查询失败:", e)
        geo = {}
    for ip in ips:
        g = geo.get(ip, {})
        info[ip] = {"ping": pings.get(ip), "ptr": ptrs.get(ip, ""), "cc": g.get("countryCode", ""),
                    "city": g.get("city", ""), "org": g.get("org", ""), "as": g.get("as", "")}
    return info


# ----------------------------------------------------------------------------- 主分析
def analyze(capdir, do_enrich=True):
    sess = json.load(open(os.path.join(capdir, "session.json"), encoding="utf-8"))
    t0, t_end = sess["start"], sess["end"]
    markers = sorted(sess.get("markers", []))
    procs = {int(k): v for k, v in sess.get("procs", {}).items()}
    own = set(sess.get("own_ips", []))
    owners = defaultdict(list)
    for port, pid, a, b in sess.get("udp_owners", []):
        owners[port].append((a, b, pid))

    def owner_of(port, ts):
        best, bd = None, 1e9
        for a, b, pid in owners.get(port, ()):
            d = 0.0 if a - 0.3 <= ts <= b + 0.3 else min(abs(ts - a), abs(ts - b))
            if d < bd:
                best, bd = pid, d
        return best if bd <= 3.0 else None

    def phase(ts):
        lab = "start"
        for t, k in markers:
            if ts >= t and k != "mark":
                lab = k
        return lab

    def pname(pid):
        return procs.get(pid, "?") if pid is not None else "?"

    def is_cod(pid):
        n = pname(pid).lower()
        return n.startswith("cod") and not n.startswith(("codlock", "codex"))

    def is_local(ip):
        return ip in own or is_private(ip)

    seen, n_pkts, n_uniq = {}, 0, 0
    cod = {}            # rip -> stats
    other = defaultdict(lambda: {"pkts": 0, "remotes": set()})
    unattr = {}         # (lport, rip, rport) -> stats
    dns_ans, dns_q = [], defaultdict(int)
    icmp_out = defaultdict(lambda: {"n": 0, "first": None, "types": set()})
    timeline = defaultdict(set)
    first_seen_bucket = defaultdict(int)

    pcap = os.path.join(capdir, "capture.pcapng")
    for ts, link, data in read_pcapng(pcap):
        n_pkts += 1
        d = decode(link, data)
        if not d:
            continue
        key = (d["src"], d["dst"], d["proto"], d.get("sport"), d.get("dport"), d["len"], d["ipid"],
               bytes(d.get("payload", b"")[:24]))
        last = seen.get(key)
        seen[key] = ts
        if last is not None and abs(ts - last) < 0.05:
            continue  # 同一个包在多个网卡组件被重复记录
        n_uniq += 1
        if n_uniq % 20000 == 0:
            seen = {k: v for k, v in seen.items() if ts - v < 1.0}
        src, dst, proto = d["src"], d["dst"], d["proto"]
        if proto == 17 and 53 in (d.get("sport"), d.get("dport")):
            r = parse_dns(d.get("payload", b""))
            if r:
                if r["qr"] == 1 and r["ans"]:
                    dns_ans.append((ts, r["qs"], r["ans"]))
                elif r["qr"] == 0:
                    for name, qt in r["qs"]:
                        dns_q[name] += 1
            continue
        if proto in (1, 58) and "icmp" in d and is_local(src) and is_public(dst):
            s = icmp_out[dst]
            s["n"] += 1
            s["first"] = s["first"] or ts
            s["types"].add(d["icmp"][0])
            continue
        if proto != 17:
            continue
        if is_local(src) and is_public(dst):
            direction, rip, rport, lport = "tx", dst, d["dport"], d["sport"]
        elif is_local(dst) and is_public(src):
            direction, rip, rport, lport = "rx", src, d["sport"], d["dport"]
        else:
            continue
        pid = owner_of(lport, ts)
        if pid is not None and is_cod(pid):
            s = cod.get(rip)
            if s is None:
                s = cod[rip] = {"first": ts, "last": ts, "tx": 0, "rx": 0, "bytes": 0, "rports": set(),
                                "lports": set(), "procs": set(), "phases": set()}
                first_seen_bucket[int((ts - t0) // 5)] += 1
            s["last"] = ts
            s[direction] += 1
            s["bytes"] += d["len"]
            s["rports"].add(rport)
            s["lports"].add(lport)
            s["procs"].add(pname(pid))
            s["phases"].add(phase(ts))
            timeline[int((ts - t0) // 5)].add(rip)
        elif pid is None:
            k = (lport, rip, rport)
            s = unattr.get(k)
            if s is None:
                s = unattr[k] = {"first": ts, "last": ts, "pkts": 0}
            s["last"] = ts
            s["pkts"] += 1
        else:
            o = other[pname(pid)]
            o["pkts"] += 1
            o["remotes"].add(rip)

    cod_tcp = [t for t in sess.get("tcp", []) if is_cod(t[0])]
    cod_ips = set(cod) | {t[3] for t in cod_tcp if is_public(t[3])}
    ip2names = defaultdict(set)
    for ts, qs, ans in dns_ans:
        for name, typ, val in ans:
            if typ in ("A", "AAAA"):
                ip2names[val].add(qs[0][0] if qs else name)
    info = {}
    if do_enrich:
        targets = set(cod_ips) | set(list(icmp_out)[:100]) | {k[1] for k in sorted(
            unattr, key=lambda k: -unattr[k]["pkts"])[:40]}
        print(f"正在查询 {len(targets)} 个 IP 的延迟/位置/反向 DNS …")
        info = enrich(targets)

    def desc(ip):
        i = info.get(ip, {})
        p = i.get("ping")
        ptxt = "-" if p is None else ("无响应" if p == -1 else f"{p}ms")
        loc = " ".join(x for x in (i.get("cc", ""), i.get("city", "")) if x)
        org = i.get("org") or i.get("as", "")
        extra = []
        if i.get("ptr"):
            extra.append("PTR=" + i["ptr"])
        if ip2names.get(ip):
            extra.append("DNS=" + ",".join(sorted(ip2names[ip])[:3]))
        return ptxt, loc, org, " ".join(extra)

    L = []
    rel = lambda ts: f"+{ts - t0:6.1f}s"
    L.append(f"采集时长 {t_end - t0:.0f} 秒；原始包 {n_pkts}，去重后 {n_uniq}")
    L.append("游戏进程: " + ", ".join(f"{v} (PID {k}) {sess.get('paths', {}).get(str(k), '')}"
                                    for k, v in procs.items() if is_cod(k)))
    L.append("\n== 时间标记 ==")
    for t, k in markers:
        L.append(f"  {rel(t)}  {PHASE_NAMES.get(k, k)}")
    L.append(f"\n== 游戏 UDP 远端：共 {len(cod)} 个（按首次出现时间）==")
    L.append("  首次      阶段      远端IP                 远端端口        发/收包      延迟    位置 / 运营商")
    for rip, s in sorted(cod.items(), key=lambda x: x[1]["first"]):
        ptxt, loc, org, extra = desc(rip)
        ports = ",".join(map(str, sorted(s["rports"])))[:16]
        L.append(f"  {rel(s['first'])} {PHASE_NAMES.get(phase(s['first']), ''):6} {rip:22} {ports:15} "
                 f"{s['tx']:>5}/{s['rx']:<5} {ptxt:>7}  {loc} · {org} {extra}".rstrip())
    L.append("\n== 每 5 秒：游戏活跃远端数 / 新出现远端数 ==")
    for b in sorted(set(timeline) | set(first_seen_bucket)):
        bar = "#" * min(60, first_seen_bucket.get(b, 0))
        L.append(f"  +{b * 5:5d}s  活跃 {len(timeline.get(b, ())):3d}  新 {first_seen_bucket.get(b, 0):3d} {bar}")
    L.append(f"\n== 游戏 TCP 连接：{len(cod_tcp)} 条 ==")
    for pid, la, lp, ra, rp, st, a, b in sorted(cod_tcp, key=lambda x: x[6]):
        ptxt, loc, org, extra = desc(ra)
        L.append(f"  {rel(a)}~{rel(b)} {pname(pid):14} {ra}:{rp:<6} {ptxt:>7} {loc} · {org} {extra}".rstrip())
    L.append(f"\n== 本机发往公网的 ICMP：{len(icmp_out)} 个目标 ==")
    for ip, s in sorted(icmp_out.items(), key=lambda x: x[1]["first"])[:100]:
        ptxt, loc, org, extra = desc(ip)
        L.append(f"  {rel(s['first'])} {ip:22} 次数 {s['n']:<4} 类型 {sorted(s['types'])} {loc} · {org}")
    L.append(f"\n== DNS 解析（共 {len(dns_ans)} 次应答；与游戏 IP 相关的标 ★）==")
    for ts, qs, ans in dns_ans:
        q = qs[0][0] if qs else "?"
        ips = [v for _, typ, v in ans if typ in ("A", "AAAA")]
        star = "★" if any(ip in cod_ips for ip in ips) else " "
        L.append(f" {star}{rel(ts)} {q} -> {', '.join(ips[:6])}")
    L.append(f"\n== 无法归属进程的公网 UDP 流（前 40）==")
    for (lp, rip, rp), s in sorted(unattr.items(), key=lambda x: -x[1]["pkts"])[:40]:
        ptxt, loc, org, extra = desc(rip)
        L.append(f"  {rel(s['first'])}~{rel(s['last'])} 本地 {lp:<6} -> {rip}:{rp:<6} 包 {s['pkts']:<5} {loc} · {org}")
    L.append("\n== 其他进程的公网 UDP（汇总）==")
    for n, o in sorted(other.items(), key=lambda x: -x[1]["pkts"])[:20]:
        L.append(f"  {n:28} 包 {o['pkts']:<7} 远端 {len(o['remotes'])} 个")
    report = "\n".join(L)
    with open(os.path.join(capdir, "report.txt"), "w", encoding="utf-8") as f:
        f.write(report)
    js = {"cod_udp": {ip: {**{k: (sorted(v) if isinstance(v, set) else v) for k, v in s.items()},
                           "first_rel": s["first"] - t0, "info": info.get(ip, {}),
                           "dns": sorted(ip2names.get(ip, ()))} for ip, s in cod.items()},
          "cod_tcp": cod_tcp, "markers": markers, "start": t0,
          "icmp": {ip: {"n": s["n"], "first_rel": s["first"] - t0, "info": info.get(ip, {})} for ip, s in icmp_out.items()},
          "dns": [[ts - t0, qs, ans] for ts, qs, ans in dns_ans]}
    with open(os.path.join(capdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(js, f, ensure_ascii=False, indent=1)
    return report


if __name__ == "__main__":
    print(analyze(sys.argv[1], "--no-enrich" not in sys.argv))
