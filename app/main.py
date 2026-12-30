#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""netflow-monitor：按容器 / 系统服务 / 应用统计上下行流量

数据来源：
  1. nftables  socket cgroupv2 规则 → 容器、systemd 服务（内核精确计数）
  2. nethogs   进程级采样        → 飞牛应用、三方应用（这些进程共用一个 cgroup）
  3. /proc/net/dev               → 物理网卡总量（对外真实流量）

布局：
  /data/netflow.db   持久化
  :9877              Web
"""
import os
import io
import sys
import re
import json
import time
import socket
import sqlite3
import hashlib
import datetime
import ipaddress
import threading
import subprocess
import http.client
import fcntl
import struct
import gc
import ctypes

from flask import Flask, jsonify, send_from_directory, request

# ─────────────────────────── 配置 ───────────────────────────
DB_PATH   = os.environ.get("DB_PATH", "/data/netflow.db")
IFACE     = os.environ.get("IFACE", "enp1s0")
INTERVAL  = int(os.environ.get("INTERVAL", "3"))
PORT      = int(os.environ.get("PORT", "9877"))
TABLE     = "acct"
# bridge 网络的容器：宿主机上看不到它的 socket（包走 forward 链，
# socket cgroupv2 匹配不到），改为进入容器自己的 netns 计数。
NS_TABLE  = "acctc"
CGROUP_ROOT = "/sys/fs/cgroup"
DOCKER_SOCK = "/var/run/docker.sock"

# 这些 cgroup 名字属于“容器/基础设施”，不当作系统应用单独统计
SKIP_SERVICES = {"docker.service", "containerd.service", "systemd-journald.service",
                 "dbus.service", "polkit.service", "getty@tty1.service", "cron.service",
                 "systemd-logind.service", "systemd-udevd.service", "ssh.service"}


# ── 局域网判定 ───────────────────────────────────────────────
# 局域网 = 路由器所在网段（物理网口） + Docker 内部网段 + 本机回环。
# 外网 = 其余（公网 IP + 异地组网/VPN 等虚拟网口网段，如 Tailscale/ZeroTier/NodeBabyLink）。
# 可用 LAN_CIDR 逗号分隔覆盖，例如 "192.168.137.0/24,172.16.0.0/12,127.0.0.0/8"。
def _iface_ipv4_net(iface):
    """通过 ioctl 读网口 IPv4 地址 + 掩码，返回网络 CIDR 或 None"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            ip = socket.inet_ntoa(fcntl.ioctl(
                s.fileno(), 0x8915, struct.pack("256s", iface[:15].encode()))[20:24])
            mask = socket.inet_ntoa(fcntl.ioctl(
                s.fileno(), 0x891b, struct.pack("256s", iface[:15].encode()))[20:24])
        finally:
            s.close()
        return str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))
    except Exception:
        return None


def _is_physical(iface):
    """物理网口才有 device 链接；VPN/隧道/容器虚拟口没有，据此排除异地组网网段"""
    return os.path.isdir(os.path.join("/sys/class/net", iface, "device"))


def detect_docker_cidrs():
    """Docker 桥接网络网段（容器内部互访，算局域网）"""
    out = []
    try:
        for net in docker_json("/networks") or []:
            for cfg in (net.get("IPAM") or {}).get("Config") or []:
                sub = cfg.get("Subnet")
                if sub and sub not in out:
                    out.append(sub)
    except Exception as e:
        print(f"[lan] Docker 网段探测失败: {e}", flush=True)
    return out


def detect_lan_cidrs():
    env = (os.environ.get("LAN_CIDR") or "").strip()
    if env:
        out = [c.strip() for c in env.split(",") if c.strip()]
        if out:
            return out
    cidrs = []
    try:
        # 1) 路由器网段：只认物理网口（排除 NodeBabyLink 等异地组网虚拟口）
        for nm in sorted(os.listdir("/sys/class/net")):
            if not _is_physical(nm):
                continue
            net = _iface_ipv4_net(nm)
            if net and net not in cidrs:
                cidrs.append(net)
        if not cidrs:
            net = _iface_ipv4_net(IFACE)
            if net:
                cidrs.append(net)
        # 2) Docker 内部网段
        for sub in detect_docker_cidrs():
            if sub not in cidrs:
                cidrs.append(sub)
    except Exception as e:
        print(f"[lan] 探测网段失败: {e}", flush=True)
    cidrs.append("127.0.0.0/8")      # 本机（回环）也算局域网
    return cidrs


_LAN_CIDRS = None


def lan_cidrs():
    """惰性求值：首次调用时才探测（此时 docker_json 等已定义）"""
    global _LAN_CIDRS
    if _LAN_CIDRS is None:
        _LAN_CIDRS = detect_lan_cidrs()
    return _LAN_CIDRS


def lan_elements():
    return ", ".join(lan_cidrs())

APP_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(APP_DIR, "static")

# ─────────────────────────── 版本 ───────────────────────────
# 版本 = MAJOR.MINOR.PATCH，前端角标只读 /api/version，不写死任何数字。
#   MAJOR / MINOR：手工常量，改功能定位时才动（改完 PATCH 自动归零）
#   PATCH        ：全自动，main.py 或 static/ 里任一文件被覆盖（大小或 mtime 变）
#                  就 +1，计数持久化在 /data/version.json —— 重启容器不丢、不重复加。
# 也就是说：部署即升版，不用手工改常量，也不会出现版本号和代码对不上的情况。
MAJOR_VER, MINOR_VER = 1, 1
VERSION_FILE = os.environ.get("VERSION_FILE", "/data/version.json")

_vlock = threading.Lock()
_vcache = {"fp": None, "ver": None, "ts": 0}


def _deploy_fingerprint():
    """被部署覆盖的文件取指纹：main.py + static/ 下所有文件（跳过临时/备份）。"""
    paths = [os.path.join(APP_DIR, "main.py")]
    try:
        for name in sorted(os.listdir(STATIC_DIR)):
            if name.startswith((".", "_", "~")) or ".bak" in name or name.endswith("~"):
                continue
            p = os.path.join(STATIC_DIR, name)
            if os.path.isfile(p):
                paths.append(p)
    except OSError:
        pass
    h = hashlib.sha1()
    for p in paths:
        try:
            st = os.stat(p)
            h.update(("%s|%d|%d;" % (os.path.basename(p), st.st_size, st.st_mtime_ns)).encode())
        except OSError:
            h.update(("%s|-;" % os.path.basename(p)).encode())
    return h.hexdigest()[:20]


def _read_version_state():
    try:
        with open(VERSION_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_version_state(d):
    try:
        os.makedirs(os.path.dirname(VERSION_FILE) or ".", exist_ok=True)
        tmp = VERSION_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, VERSION_FILE)
        return True
    except OSError as e:
        print(f"[version] 状态写不进 {VERSION_FILE}（{e}），本次仅内存生效", flush=True)
        return False


def current_version():
    """返回 (版本串, 该版本确立时间)。部署文件一变，PATCH 自动 +1。"""
    fp = _deploy_fingerprint()
    with _vlock:
        if _vcache["fp"] == fp:
            return _vcache["ver"], _vcache["ts"]
        base = f"{MAJOR_VER}.{MINOR_VER}"
        st = _read_version_state()
        old_fp, old_base = st.get("fp") or "", st.get("base") or ""
        if not old_fp or old_base != base:
            # 首次初始化 / 手工抬了 major-minor：补丁号归零，不额外加
            patch, ts = 0, int(time.time())
            _write_version_state({"base": base, "patch": 0, "fp": fp, "ts": ts})
        elif old_fp != fp:
            # 文件被覆盖 → 自动升一个补丁号
            patch, ts = int(st.get("patch") or 0) + 1, int(time.time())
            _write_version_state({"base": base, "patch": patch, "fp": fp, "ts": ts})
        else:
            patch, ts = int(st.get("patch") or 0), int(st.get("ts") or time.time())
        ver = f"{base}.{patch}"
        _vcache.update({"fp": fp, "ver": ver, "ts": ts})
        return ver, ts


APP_VERSION, BUILD_TS = current_version()

# ─────────────────────────── 工具 ───────────────────────────
def sh(args, timeout=10, check=False, input_text=None):
    try:
        return subprocess.run(args, input=input_text, capture_output=True,
                              text=True, timeout=timeout, check=check)
    except Exception as e:
        print(f"[sh] {args[0]} 失败: {e}", flush=True)
        return None


def nft_script(script):
    return sh(["nft", "-f", "-"], timeout=15, input_text=script)


# ─────────────────────── 内存调优 ───────────────────────
def tune_malloc():
    """收紧 glibc 堆策略。

    CPython 多线程下，每个线程默认会新建一个 malloc arena，每个 arena 可各自
    膨胀到数十 MB 且释放后不归还系统——这是常驻内存偏高的一大来源。
    限制 arena 数量、并把大块分配固定走 mmap（free 即归还 OS），可显著压住 RSS。
    """
    try:
        libc = ctypes.CDLL("libc.so.6")
        # mallopt 参数常量（glibc）：M_TRIM_THRESHOLD=-1, M_MMAP_THRESHOLD=-3, M_ARENA_MAX=-8
        libc.mallopt(-8, 2)              # 最多 2 个 arena
        libc.mallopt(-3, 128 * 1024)     # ≥128KB 的块走 mmap，回收即归还系统
        libc.mallopt(-1, 128 * 1024)     # 堆顶空闲页回收阈值
    except Exception as e:
        print(f"[mem] mallopt 跳过: {e}", flush=True)


def malloc_trim():
    """把 glibc 已释放但仍攥在堆里的空闲页真正还给操作系统。"""
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def mem_tidy():
    """定期内存回收：gc 打破循环引用 → malloc_trim 归还空闲页。

    采样循环里大量短命对象（nft JSON、nethogs 行、SQLite 结果）释放后，
    CPython/glibc 通常只标记为空闲而不还给系统，长期运行会让 RSS 只涨不跌。
    """
    while True:
        try:
            time.sleep(600)
            gc.collect()
            malloc_trim()
        except Exception as e:
            print(f"[mem] tidy: {e}", flush=True)
            time.sleep(60)


def wal_tidy():
    """定期收缩 WAL 文件。

    SQLite 在 WAL 模式下只在 checkpoint 时回收 -wal，只有写入的最后一条连接
    关闭时才自动 TRUNCATE；本程序为每条线程保留长连接，导致 -wal 只涨不缩。
    超过 16MB 主动做一次 TRUNCATE checkpoint（有读事务时会稍后重试）。
    """
    while True:
        try:
            time.sleep(300)
            wal = DB_PATH + "-wal"
            try:
                size = os.path.getsize(wal)
            except OSError:
                continue
            if size < 16 * 1024 * 1024:
                continue
            conn = db()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            conn.close()
            print(f"[wal] 收缩完成，释放约 {size // 1048576}MB WAL", flush=True)
        except Exception as e:
            print(f"[wal] 收缩失败（稍后重试）: {e}", flush=True)


def key_hash(s):
    return hashlib.md5(s.encode()).hexdigest()[:10]


class UDSConn(http.client.HTTPConnection):
    def __init__(self, path, timeout=6):
        super().__init__("localhost", timeout=timeout)
        self.uds = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.uds)
        self.sock = s


# docker.sock 健康状态。
# 宿主机重启 dockerd 会把 /var/run/docker.sock 换成新 inode，而容器里的 bind
# mount 仍指向被替换掉的旧文件，于是所有 API 调用都 Connection refused。
# 过去这种失败被静默吞掉，结果「容器实体全部消失、只剩系统服务」，页面数字
# 看起来只是偏小，没有任何提示。这里把状态记下来，供降级提示与自愈使用。
DOCKER_HEALTH = {"ok": True, "since": 0, "ever_ok": False, "fails": 0}


def docker_json(path):
    try:
        c = UDSConn(DOCKER_SOCK)
        c.request("GET", path)
        r = c.getresponse()
        data = json.loads(r.read())
        if not DOCKER_HEALTH["ok"]:
            print("[docker] socket 已恢复", flush=True)
        DOCKER_HEALTH["ok"] = True
        DOCKER_HEALTH["ever_ok"] = True
        DOCKER_HEALTH["fails"] = 0
        return data
    except Exception as e:
        DOCKER_HEALTH["fails"] = DOCKER_HEALTH.get("fails", 0) + 1
        if DOCKER_HEALTH["ok"]:
            DOCKER_HEALTH["ok"] = False
            DOCKER_HEALTH["since"] = int(time.time())
            print(f"[docker] socket 不可用，暂停容器发现：{e}", flush=True)
        elif DOCKER_HEALTH["fails"] % 40 == 0:
            print(f"[docker] 仍不可用（第 {DOCKER_HEALTH['fails']} 次）：{e}", flush=True)
        return []


# ─────────────────────────── 数据库 ───────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS samples(
  ts INTEGER, kind TEXT, key TEXT, name TEXT, rx INTEGER, tx INTEGER,
  lan_rx INTEGER, lan_tx INTEGER,
  PRIMARY KEY(ts, kind, key));
CREATE TABLE IF NOT EXISTS hourly(
  hour INTEGER, kind TEXT, key TEXT, name TEXT, rx INTEGER, tx INTEGER,
  lan_rx INTEGER, lan_tx INTEGER,
  PRIMARY KEY(hour, kind, key));
CREATE TABLE IF NOT EXISTS daily(
  day TEXT, kind TEXT, key TEXT, name TEXT, rx INTEGER, tx INTEGER,
  lan_rx INTEGER, lan_tx INTEGER,
  PRIMARY KEY(day, kind, key));
CREATE TABLE IF NOT EXISTS iface(ts INTEGER PRIMARY KEY, rx INTEGER, tx INTEGER);
CREATE TABLE IF NOT EXISTS iface_daily(day TEXT PRIMARY KEY, rx INTEGER, tx INTEGER, lan_rx INTEGER DEFAULT 0, lan_tx INTEGER DEFAULT 0);
-- 按秒记录各网口的增量字节，供首页实时曲线按任意时间跨度聚合
CREATE TABLE IF NOT EXISTS iface_samples(
  ts INTEGER, iface TEXT, rx INTEGER, tx INTEGER, lan_rx INTEGER DEFAULT 0, lan_tx INTEGER DEFAULT 0, PRIMARY KEY(ts, iface));
CREATE INDEX IF NOT EXISTS idx_iface_samples ON iface_samples(iface, ts);
-- 覆盖索引：按天/按跨度聚合 iface_samples 时不再回表 2.9 万次随机 I/O，
-- 历史日详情冷查询从 4~13 秒降到 0.04 秒，实时曲线大跨度同样受益。
CREATE INDEX IF NOT EXISTS idx_iface_samples_cov ON iface_samples(iface, ts, rx, tx, lan_rx, lan_tx);
CREATE TABLE IF NOT EXISTS entities(
  key TEXT PRIMARY KEY, kind TEXT, name TEXT, rel TEXT, level INTEGER, updated INTEGER);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
CREATE INDEX IF NOT EXISTS idx_daily_day ON daily(day);
"""


class _SharedConn:
    """线程内复用的 SQLite 连接包装。

    采样线程每秒/每 3 秒都要落库，原来每次都 open + 3 条 PRAGMA + close，
    光系统调用和 WAL 协商就占了可观的 CPU。这里改成「每线程一条长连接」，
    close() 变成空操作（连接由线程退出时回收），重复调用是安全的。
    """
    __slots__ = ("_c",)

    def __init__(self, c):
        self._c = c

    def close(self):
        # 不真正关闭（线程内复用），但保留原来 close 的语义：
        # 回滚未提交事务，避免异常路径把写锁一直攥在手里
        try:
            self._c.rollback()
        except Exception:
            pass

    def __getattr__(self, name):
        return getattr(self._c, name)


_tls = threading.local()


def db():
    conn = getattr(_tls, "conn", None)
    if conn is not None:
        return conn
    raw = sqlite3.connect(DB_PATH, timeout=15)
    # journal_mode=WAL 是数据库级设置，只需在 init_db() 里设一次。
    # 之前每条线程首次 db() 都执行它，会争抢写锁并打印 database is locked。
    raw.execute("PRAGMA busy_timeout=15000")  # 写锁竞争时等待而非立刻抛错
    raw.execute("PRAGMA synchronous=NORMAL")
    raw.execute("PRAGMA cache_size=-2048")   # 每连接页缓存上限 2MB，防止大查询撑爆内存
    raw.execute("PRAGMA temp_store=FILE")    # GROUP BY 的临时表落盘，不占常驻内存
    raw.execute("PRAGMA mmap_size=0")        # 不用 mmap 读库，避免把库页映射进 RSS
    conn = _SharedConn(raw)
    _tls.conn = conn
    return conn


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = db()
    # WAL 模式只在启动时设一次，避免高并发下每个工作线程争抢写锁
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    # 老库迁移：补 lan_rx/lan_tx 列（默认 0，历史数据无法回溯，按外网计）
    for table in ("samples", "hourly", "daily", "iface_daily", "iface_samples"):
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for col in ("lan_rx", "lan_tx"):
            if col not in cols:
                conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
    conn.commit()
    conn.close()


# ─────────────────────────── 实体发现 ───────────────────────────
def _rel_level(path):
    """把 /sys/fs/cgroup/a/b 转成 ('a/b', 2)"""
    rel = path[len(CGROUP_ROOT):].lstrip("/")
    return rel, rel.count("/") + 1


def scope_main_pid(scope):
    """容器 cgroup 里任意一个 pid（容器内进程共享同一 netns，取第一个即可）"""
    try:
        with open(os.path.join(scope, "cgroup.procs"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    return int(line)
    except (OSError, ValueError):
        pass
    return None


# ── 中文显示名 ────────────────────────────────────────────────
# 只作用于展示：key / 数据库 / nft 规则全部沿用原名，
# 容器重建、服务改名都不会让历史数据接不上，只是看起来是中文。
# 键一律小写；进程名和单元名可能带路径或 ": root@pts/0" 后缀，zh_name() 会归一化。
NAME_ZH = {
    # ── 容器（9 个）──
    "netflow-monitor":   "流量监控",
    "v2raya":            "v2rayA 代理",
    "transmission-9113": "Transmission 下载器",
    "moviepilot-v3":     "MoviePilot 影视管家",
    "bitmatrix-web":     "比特矩阵网页",
    "postgresql-mp":     "影视数据库 PostgreSQL",
    "emby":              "Emby 影音服务器",
    "qbittorrent":       "qBittorrent 下载器",
    "redis":             "Redis 缓存",

    # ── 飞牛系统服务 ──
    "trim_app_center":      "应用中心",
    "trim_main":            "系统主服务",
    "trim_init":            "系统初始化",
    "trim_nginx":           "Web 服务器",
    "trim_http_cgi":        "Web 接口",
    "trim_sac":             "存储访问控制",
    "trim_connect":         "远程访问",
    "trim_open_gateway":    "开放网关",
    "trim_license":         "授权校验",
    "trim_tfa":             "两步验证",
    "trim_upload":          "上传服务",
    "trim_sharelink":       "分享链接",
    "trim_trashbind":       "回收站",
    "trim_diskpowerd":      "硬盘休眠",
    "trim_dnsafe":          "DNS 安全防护",
    "trim_file_monitor":    "文件变动监控",
    "trim-docs-docservice": "文档在线编辑",
    "trim-docs-fileconverter": "文档格式转换",
    "dockermgr":            "Docker 管理",
    "dlcenter":             "下载中心",
    "dsmgr":                "磁盘管理",
    "mediasrv":             "媒体服务",
    "imagesrv":             "图片服务",
    "accountsrv":           "账号服务",
    "usersrv":              "用户管理",
    "resmon_service":       "资源监控",
    "security_service":     "安全服务",
    "share_service":        "共享服务",
    "filestor_service":     "文件存储服务",
    "finder_service":       "文件检索",
    "backup_service":       "备份服务",
    "sync_server":          "同步服务",
    "sysinfo_service":      "系统信息",
    "eventlogger_service":  "事件日志",
    "extdev_service":       "外接设备服务",
    "multiple-downloads":   "多任务下载",
    "auto_thumbnailer":     "缩略图生成",
    "ai_manager":           "AI 服务管理",
    "cloud_storage_dav":    "云盘挂载（WebDAV）",
    "file-version":         "文件版本管理",
    "sysdiag":              "系统诊断",
    "sysrestore":           "系统还原",
    "updatemgr":            "系统更新",
    "ipblocker":            "IP 黑名单",
    "rpc_broker":           "远程调用代理",

    # ── 系统组件 ──
    "networkmanager":            "网络管理",
    "networkmanager-dispatcher": "网络事件分发",
    "network_service":           "网络服务",
    "modemmanager":              "移动网络管理",
    "wpa_supplicant":            "Wi-Fi 连接",
    "avahi":                     "局域网设备发现",
    "avahi-daemon":              "设备发现守护",
    "wsdd2":                     "Windows 网络发现",
    "upnp":                      "UPnP 端口映射",
    "unbound-dnsconfd":          "DNS 配置",
    "winbind":                   "Windows 域认证",
    "rpcbind":                   "RPC 端口映射",
    "rpc-statd":                 "NFS 状态服务",
    "nfsdcld":                   "NFS 客户端跟踪",
    "nfs-blkmap":                "NFS 块映射",
    "smbd":                      "SMB 文件共享",
    "nmbd":                      "SMB 名称解析",
    "webdav":                    "WebDAV 服务",
    "ovs-vswitchd":              "虚拟交换机",
    "ovsdb-server":              "虚拟交换机数据库",
    "libvirtd":                  "虚拟机管理",
    "systemd-machined":          "容器/虚拟机注册",
    "systemd-timedated":         "时间设置",
    "systemd-timesyncd":         "时间同步",
    "upower":                    "电源状态",
    "mdmonitor":                 "软 RAID 监控",
    "smartmontools":             "硬盘健康检测",
    "zfs-zed":                   "ZFS 事件监控",
    "nut-server":                "UPS 电源服务",
    "nut-monitor":               "UPS 状态监控",
    "pgbouncer":                 "数据库连接池",
    "rsyslog":                   "系统日志",
    "snmpd":                     "SNMP 监控",

    # ── 宿主机进程（nethogs，按需补充；没有的保持原名）──
    "sshd":                   "SSH 远程登录",
    "pxy":                    "代理转发",
    "trim.openclaw":          "飞牛 OpenClaw",
    "nginx":                  "Nginx 服务",
    "dockerd":                "Docker 引擎",
    "containerd":             "容器运行时",
    "docker-proxy":           "Docker 端口转发",
    "v2raya_core":            "代理内核",
    "ffmpeg":                 "视频转码",
    "rsync":                  "文件同步",
    "curl":                   "curl 传输",
    "wget":                   "wget 下载",
    "python":                 "Python 进程",
    "python3":                "Python 进程",
    "node":                   "Node 进程",
    "java":                   "Java 进程",
    "qemu-system-x86_64":     "虚拟机进程",
    # 飞牛应用与常见宿主进程
    "trim.media":             "影视中心",
    "trim-connect":           "远程访问",
    "trim-sharelink":         "分享链接",
    "trim_app_center":        "应用中心",
    "moviepilot":             "MoviePilot 影视管家",
    "liveupdate":             "在线更新",
    "lucky":                  "Lucky 内网穿透",
    "ddns-go":                "DDNS-GO 动态域名",
    "fnetstatsd":             "网络统计守护",
    "treatstarsfnetstats":    "网络统计工具",
    "bash":                   "Shell 终端",
    "nc":                     "网络调试（nc）",
    "nc.openbsd":             "网络调试（nc）",
    "owjdxb":                 "节点小宝远程助手",
    "owjdgj":                 "节点小宝守护",
    "owjdgjman":              "节点小宝守护",
    "nodebabylinkservice":    "节点小宝连接服务",
    "all.editor":             "万能编辑器",
    "fn-ups-manager":         "UPS 电源管理",
    "bunjs":                  "Node 运行时",
    "nodejs_v24":             "Node 运行时",
    "msedge":                 "Edge 浏览器",
    "chrome":                 "Chrome 浏览器",
    "chromium":               "Chromium 浏览器",
    "transmission-daemon":    "Transmission 进程",
    "qbittorrent-nox":        "qBittorrent 进程",
}


def zh_name(raw):
    """内部名 -> 中文显示名。

    nethogs 会把整条命令行当成进程名（能有两百多字符，还带 -- 开头的参数），
    所以只取第一段；命中不了就原样返回，宁可显示英文也不凭空编一个名字。
    """
    s0 = (raw or "").strip()
    if not s0:
        return s0
    token = s0.split(" ")[0]                       # 命令行 -> 可执行文件名
    base = os.path.basename(token).lower()
    for cand in (s0, s0.lower(), token, token.lower(), base, base.split(":")[0]):
        v = NAME_ZH.get(cand)
        if v:
            return v
    # 浏览器自动化留下的 profile：每个 profile 目录名都不同，会变成上百个实体
    for pre in ("playwright_chromiumdev_profile", "chrome_crashpad_handler"):
        if base.startswith(pre):
            return "浏览器自动化测试"
    if base.startswith("pid:"):
        return "未知进程"
    return token if len(token) <= 28 else token[:26] + "…"


def discover():
    """返回 [{key, kind, name, rel, level, mode}]

    mode = "host"：走 nft socket cgroupv2（宿主机 output/input 链）
    mode = "ns"  ：bridge 网络，改在容器 netns 内计数
    """
    out = []
    seen = set()

    # 1) 容器
    containers = docker_json("/containers/json")
    if not DOCKER_HEALTH["ok"]:
        # 拿不到容器列表时直接放弃，让上层保留上一次的实体快照。
        # 否则列表会瞬间退化成「只剩 systemd 服务」，看起来像流量凭空消失。
        return None
    for c in containers or []:
        cid = c.get("Id", "")
        if not cid:
            continue
        name = (c.get("Names") or ["/?"])[0].lstrip("/")
        scope = os.path.join(CGROUP_ROOT, "system.slice", f"docker-{cid}.scope")
        if not os.path.isdir(scope):
            continue
        rel, lvl = _rel_level(scope)
        # key 用容器名（不是 ID），容器重建后历史数据才能连上
        key = "docker:" + name
        netmode = ((c.get("HostConfig") or {}).get("NetworkMode") or "").lower()
        is_host = netmode == "host"
        e = {"key": key, "kind": "container", "name": name,
             "rel": rel, "level": lvl, "mode": "host" if is_host else "ns"}
        if not is_host:
            e["pid"] = scope_main_pid(scope)
            e["netmode"] = netmode or "bridge"
        out.append(e)
        seen.add(rel)

    # 2) systemd 服务（含飞牛应用所在的 trim_app_center）
    units_dir = os.path.join(CGROUP_ROOT, "system.slice")
    try:
        names = os.listdir(units_dir)
    except OSError:
        names = []
    for fn in names:
        if not fn.endswith(".service") or fn in SKIP_SERVICES:
            continue
        full = os.path.join(units_dir, fn)
        if not os.path.isdir(full):
            continue
        rel, lvl = _rel_level(full)
        if rel in seen:
            continue
        display = fn[:-8]
        out.append({"key": "svc:" + display, "kind": "service",
                    "name": display, "rel": rel, "level": lvl, "mode": "host"})
        seen.add(rel)

    return out


def _ns_refresh_lan_set(pid):
    """刷新容器 netns 内 lan_v4 集合内容（网段变化自动生效）"""
    sh(["nsenter", "-t", str(pid), "-n", "nft", "-f", "-"], timeout=6,
       input_text=f"add set inet {NS_TABLE} lan_v4 {{ type ipv4_addr; flags interval; }}\n")
    sh(["nsenter", "-t", str(pid), "-n", "nft", "-f", "-"], timeout=6,
       input_text=(f"flush set inet {NS_TABLE} lan_v4\n"
                   f"add element inet {NS_TABLE} lan_v4 {{ {lan_elements()} }}\n"))


def ensure_ns(pid):
    """确保容器 netns 内有计数表和规则（容器重启后 netns 是新的，需要重建）"""
    if not pid or not os.path.isdir(f"/proc/{pid}"):
        return False
    r = sh(["nsenter", "-t", str(pid), "-n", "nft", "list", "table", "inet", NS_TABLE],
           timeout=5)
    if r and r.returncode == 0:
        # 已存在：先刷新局域网网段集合，再补齐可能缺失的局域网计数
        _ns_refresh_lan_set(pid)
        need_lan = sh(["nsenter", "-t", str(pid), "-n", "nft", "-j", "list", "counters"],
                      timeout=6)
        has_lan = False
        if need_lan and need_lan.stdout:
            try:
                for item in json.loads(need_lan.stdout).get("nftables", []):
                    c = item.get("counter")
                    if c and c.get("name") == "c_in_lan":
                        has_lan = True
            except Exception:
                pass
        if not has_lan:
            add_ns_lan(pid)
        return True

    # 容器内所有流量都属于它自己，不需要 cgroup 匹配，直接全量计数
    stage1 = "\n".join([
        f"add table inet {NS_TABLE}",
        f"add chain inet {NS_TABLE} out {{ type filter hook output priority 0; policy accept; }}",
        f"add chain inet {NS_TABLE} in {{ type filter hook input priority 0; policy accept; }}",
        f"add set inet {NS_TABLE} lan_v4 {{ type ipv4_addr; flags interval; }}",
        f"add counter inet {NS_TABLE} c_out",
        f"add counter inet {NS_TABLE} c_in",
        f"add counter inet {NS_TABLE} c_out_lan",
        f"add counter inet {NS_TABLE} c_in_lan",
    ]) + "\n"
    sh(["nsenter", "-t", str(pid), "-n", "nft", "-f", "-"], timeout=6, input_text=stage1)
    sh(["nsenter", "-t", str(pid), "-n", "nft", "-f", "-"], timeout=6,
       input_text=f"add element inet {NS_TABLE} lan_v4 {{ {lan_elements()} }}\n")

    stage2 = "\n".join([
        f"add rule inet {NS_TABLE} out counter name c_out",
        f"add rule inet {NS_TABLE} in counter name c_in",
        f"add rule inet {NS_TABLE} out ip daddr @lan_v4 counter name c_out_lan",
        f"add rule inet {NS_TABLE} in ip saddr @lan_v4 counter name c_in_lan",
    ]) + "\n"
    r = sh(["nsenter", "-t", str(pid), "-n", "nft", "-f", "-"], timeout=6, input_text=stage2)
    if not r or r.returncode != 0:
        print(f"[ns] pid {pid} 建规则失败: {((r.stderr if r else '') or '')[:120]}", flush=True)
        return False
    return True


def add_ns_lan(pid):
    """为已存在的容器 netns 计数表补齐局域网计数"""
    _ns_refresh_lan_set(pid)
    stage1 = "\n".join([
        f"add counter inet {NS_TABLE} c_out_lan",
        f"add counter inet {NS_TABLE} c_in_lan",
    ]) + "\n"
    sh(["nsenter", "-t", str(pid), "-n", "nft", "-f", "-"], timeout=6, input_text=stage1)
    stage2 = "\n".join([
        f"add rule inet {NS_TABLE} out ip daddr @lan_v4 counter name c_out_lan",
        f"add rule inet {NS_TABLE} in ip saddr @lan_v4 counter name c_in_lan",
    ]) + "\n"
    r = sh(["nsenter", "-t", str(pid), "-n", "nft", "-f", "-"], timeout=6, input_text=stage2)
    if not r or r.returncode != 0:
        print(f"[ns] pid {pid} 补局域网规则失败: {((r.stderr if r else '') or '')[:120]}",
              flush=True)


def read_ns(pid):
    """读容器 netns 内的累计字节，返回 (rx, tx, lan_rx, lan_tx)；失败返回 None"""
    if not pid or not os.path.isdir(f"/proc/{pid}"):
        return None
    r = sh(["nsenter", "-t", str(pid), "-n", "nft", "-j", "list", "counters"], timeout=6)
    if not r or r.returncode != 0 or not r.stdout:
        return None
    try:
        data = json.loads(r.stdout)
    except Exception:
        return None
    rx = tx = lrx = ltx = None
    for item in data.get("nftables", []):
        c = item.get("counter")
        if not c:
            continue
        n = c.get("name")
        b = c.get("bytes", 0)
        if n == "c_in":
            rx = b
        elif n == "c_out":
            tx = b
        elif n == "c_in_lan":
            lrx = b
        elif n == "c_out_lan":
            ltx = b
    if rx is None and tx is None:
        return None
    return (rx or 0, tx or 0, lrx or 0, ltx or 0)


RULES_SIG_PATH = os.path.join(os.path.dirname(DB_PATH) or ".", "nft_rules.json")


def _load_rules_sig():
    """上次建规则时用的 {hash: [cgroup 路径, level]}；返回 None 表示未知（需要重建）"""
    try:
        with open(RULES_SIG_PATH, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _save_rules_sig(sig):
    try:
        tmp = RULES_SIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(sig, f)
        os.replace(tmp, RULES_SIG_PATH)
    except Exception as e:
        print(f"[nft] 写规则签名失败: {e}", flush=True)


def sync_nft(entities):
    """补齐缺失的 counter / rule，不动已有计数（避免清零）"""
    # 建表/建链逐条执行并忽略“已存在”错误（nft -f 遇错会中止整段脚本）
    for stmt in (
        f"add table inet {TABLE}",
        f"add chain inet {TABLE} out {{ type filter hook output priority 0; policy accept; }}",
        f"add chain inet {TABLE} in {{ type filter hook input priority 0; policy accept; }}",
    ):
        r = nft_script(stmt + "\n")
        if r and r.returncode != 0 and "File exists" not in (r.stderr or ""):
            print(f"[nft] {stmt}: {(r.stderr or '').strip()[:120]}", flush=True)

    # 局域网 named set：先建（已存在忽略），再刷新重填（网段变化自动生效）
    r = nft_script(f"add set inet {TABLE} lan_v4 {{ type ipv4_addr; flags interval; }}\n")
    if r and r.returncode != 0 and "File exists" not in (r.stderr or ""):
        print(f"[nft] lan_v4 建集合失败: {(r.stderr or '').strip()[:120]}", flush=True)
    nft_script(f"flush set inet {TABLE} lan_v4\n"
               f"add element inet {TABLE} lan_v4 {{ {lan_elements()} }}\n")

    # 只导出 counter 对象（34ms），不要 list table（要解析全部规则，约 2.8s，
    # 高频采样会导致 nft 进程堆积把 CPU 打满）
    r = sh(["nft", "-j", "list", "counters"], timeout=20)
    have_total = set()
    have_lan = set()
    have_iface_in = False
    have_iface_out = False
    if r and r.stdout:
        try:
            data = json.loads(r.stdout)
            for item in data.get("nftables", []):
                c = item.get("counter")
                if not c or c.get("table") != TABLE:
                    continue
                n = c.get("name", "")
                if n == "iface_in_lan":
                    have_iface_in = True
                elif n == "iface_out_lan":
                    have_iface_out = True
                elif n.endswith("_out_lan"):
                    have_lan.add(n[2:-8])
                elif n.endswith("_in_lan"):
                    have_lan.add(n[2:-7])
                elif n.endswith("_out"):
                    have_total.add(n[2:-4])
                elif n.endswith("_in"):
                    have_total.add(n[2:-3])
        except Exception:
            pass

    # 走 cgroup 计数的实体（host 网络容器 + systemd 服务）
    hosts = []
    for e in entities:
        # bridge 容器走 ns 计数，不在宿主机建 cgroup 规则
        if e.get("mode") != "host":
            continue
        h = key_hash(e["key"])
        e["hash"] = h
        hosts.append(e)

    # ⚠ cgroup 路径失效检测
    # 规则里的 cgroupv2 路径是硬编码的；容器一旦重建（docker compose up / 改配置 /
    # 升级镜像），cgroup 换成 docker-<新 id>.scope，旧规则就指向一个已删除的 cgroup——
    # nft 显示时会把路径退化成一个数字 id，计数器永久停在旧值，于是这个实体在
    # 「实时占用」里彻底消失（transmission 就踩过这个坑）。
    # 这里把「当前实体 → 路径」的签名和上次落盘的签名比一比，不一致就整体重建两条链。
    # 计数器是独立命名对象，重建链不会清零历史累计。
    rebuild = False
    want_sig = {e["hash"]: [e["rel"], e["level"]] for e in hosts}
    applied = _load_rules_sig()
    if hosts and applied != want_sig:
        nft_script(f"flush chain inet {TABLE} out\n"
                   f"flush chain inet {TABLE} in\n")
        have_total.clear()
        have_lan.clear()
        have_iface_in = have_iface_out = False
        rebuild = True
        print(f"[nft] 实体 cgroup 路径变化，重建计数链（{len(want_sig)} 个实体）", flush=True)
    rules_ok = not rebuild

    # 网卡级局域网计数：在物理口 IFACE 上按对端 IP 是否命中 lan_v4 拆分，
    # 供 lan/wan 总流量直接从网卡口径统计（一次传输只计一次，避免实体求和把
    # 服务间接力重复累加）。counter 与规则分两次提交（规则需引用已建好的 counter）。
    if not (have_iface_in and have_iface_out):
        s = []
        if not have_iface_in:
            s.append(f"add counter inet {TABLE} iface_in_lan")
        if not have_iface_out:
            s.append(f"add counter inet {TABLE} iface_out_lan")
        nft_script("\n".join(s) + "\n")
        s2 = []
        if not have_iface_in:
            s2.append(f'add rule inet {TABLE} in iifname "{IFACE}" ip saddr @lan_v4 counter name iface_in_lan')
        if not have_iface_out:
            s2.append(f'add rule inet {TABLE} out oifname "{IFACE}" ip daddr @lan_v4 counter name iface_out_lan')
        if s2:
            nft_script("\n".join(s2) + "\n")

    need_total = [(e, e["hash"]) for e in hosts if e["hash"] not in have_total]
    need_lan = [(e, e["hash"]) for e in hosts if e["hash"] not in have_lan]

    # 阶段一：先批量提交 counter 对象（总量 + 局域网两组）
    # 注意：nft 在同一事务里“创建 counter + 规则引用它”会把规则绑到空对象上，
    # 必须分成两次提交，规则才能引用到真正被内核统计的 counter。
    if need_total or need_lan:
        s = []
        for _, h in need_total:
            s.append(f'add counter inet {TABLE} n_{h}_out')
            s.append(f'add counter inet {TABLE} n_{h}_in')
        for _, h in need_lan:
            s.append(f'add counter inet {TABLE} n_{h}_out_lan')
            s.append(f'add counter inet {TABLE} n_{h}_in_lan')
        r = nft_script("\n".join(s) + "\n")
        if r and r.returncode != 0:
            print(f"[nft] counter 创建失败: {(r.stderr or '').strip()[:150]}", flush=True)

    # 阶段二：再批量提交规则（总量 + 局域网）
    added = 0
    if need_total or need_lan:
        s = []
        for e, h in need_total:
            rel, lvl = e["rel"], e["level"]
            s.append(f'add rule inet {TABLE} out socket cgroupv2 level {lvl} "{rel}" counter name n_{h}_out')
            s.append(f'add rule inet {TABLE} in socket cgroupv2 level {lvl} "{rel}" counter name n_{h}_in')
        for e, h in need_lan:
            rel, lvl = e["rel"], e["level"]
            s.append(f'add rule inet {TABLE} out socket cgroupv2 level {lvl} "{rel}" ip daddr @lan_v4 counter name n_{h}_out_lan')
            s.append(f'add rule inet {TABLE} in socket cgroupv2 level {lvl} "{rel}" ip saddr @lan_v4 counter name n_{h}_in_lan')
        r = nft_script("\n".join(s) + "\n")
        if r and r.returncode == 0:
            added = len(need_total) + len(need_lan)
            rules_ok = True
        else:
            # 批量失败则逐条重试，避免一条坏规则堵住全部
            # r 可能为 None（nft 调用超时/异常），不能直接读 r.stderr
            err = (r.stderr if r else "nft 调用超时") or ""
            print(f"[nft] 批量加规则失败，改逐条: {err.strip()[:100]}", flush=True)
            for e, h in need_total:
                rel, lvl = e["rel"], e["level"]
                one = "\n".join([
                    f'add rule inet {TABLE} out socket cgroupv2 level {lvl} "{rel}" counter name n_{h}_out',
                    f'add rule inet {TABLE} in socket cgroupv2 level {lvl} "{rel}" counter name n_{h}_in',
                ]) + "\n"
                rr = nft_script(one)
                if rr and rr.returncode == 0:
                    added += 1
                elif added < 3:
                    print(f"[nft] {e['name']}: {((rr.stderr if rr else 'nft 调用超时') or '').strip()[:90]}", flush=True)
            for e, h in need_lan:
                rel, lvl = e["rel"], e["level"]
                one = "\n".join([
                    f'add rule inet {TABLE} out socket cgroupv2 level {lvl} "{rel}" ip daddr @lan_v4 counter name n_{h}_out_lan',
                    f'add rule inet {TABLE} in socket cgroupv2 level {lvl} "{rel}" ip saddr @lan_v4 counter name n_{h}_in_lan',
                ]) + "\n"
                rr = nft_script(one)
                if rr and rr.returncode == 0:
                    added += 1
                elif added < 3:
                    print(f"[nft] {e['name']} LAN: {((rr.stderr if rr else 'nft 调用超时') or '').strip()[:90]}", flush=True)
    if added:
        print(f"[nft] 新增 {added} 条实体规则", flush=True)
    if rules_ok:
        _save_rules_sig(want_sig)

    # 记录实体元数据
    conn = db()
    now = int(time.time())
    for e in entities:
        conn.execute(
            "INSERT INTO entities(key,kind,name,rel,level,updated) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET name=excluded.name, rel=excluded.rel, "
            "level=excluded.level, updated=excluded.updated",
            (e["key"], e["kind"], e["name"], e["rel"], e["level"], now))
    conn.commit()
    conn.close()
    return entities


def read_nft():
    """一次 nft 调用同时读实体计数器和网卡级局域网计数器。
    返回 ({(hash, 'in'|'out'|'in_lan'|'out_lan'): bytes}, (iface_lan_rx, iface_lan_tx))"""
    out = {}
    lrx = ltx = 0
    r = sh(["nft", "-j", "list", "counters"], timeout=20)
    if not r or not r.stdout:
        return out, (0, 0)
    try:
        data = json.loads(r.stdout)
    except Exception:
        return out, (0, 0)
    for item in data.get("nftables", []):
        c = item.get("counter")
        if not c or c.get("table") != TABLE:
            continue
        n = c.get("name", "")
        if n == "iface_in_lan":
            lrx = c.get("bytes", 0)
        elif n == "iface_out_lan":
            ltx = c.get("bytes", 0)
        elif n.startswith("n_"):
            if n.endswith("_out_lan"):
                out[(n[2:-8], "out_lan")] = c.get("bytes", 0)
            elif n.endswith("_in_lan"):
                out[(n[2:-7], "in_lan")] = c.get("bytes", 0)
            elif n.endswith("_out"):
                out[(n[2:-4], "out")] = c.get("bytes", 0)
            elif n.endswith("_in"):
                out[(n[2:-3], "in")] = c.get("bytes", 0)
    return out, (lrx, ltx)


# ─────────────────────────── 分类 ───────────────────────────
APP_RE = re.compile(r"/@appcenter/([^/]+)/")
# nethogs 侧忽略：这类进程的流量属于“转发/基础设施”，单独列出没有意义
NETHOGS_SKIP = {"docker-proxy", "containerd-shim", "docker-init"}

def app_name_from_pid(pid):
    """从 /proc/<pid>/exe 或 cmdline 推断应用名（飞牛应用取 trim.xxx）"""
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = ""
    m = APP_RE.search(exe)
    if m:
        return m.group(1)
    if exe and not exe.startswith("("):
        base = os.path.basename(exe)
        if base:
            return base

    # 退路：cmdline（有些进程 exe 不可读，但参数里有路径）
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            parts = [p.decode("utf-8", "ignore") for p in f.read().split(b"\0") if p]
        joined = " ".join(parts[:3])
        m2 = APP_RE.search(joined)
        if m2:
            return m2.group(1)
        if parts:
            b = os.path.basename(parts[0])
            if b:
                return b
    except OSError:
        pass

    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="ignore") as f:
            return f.read().strip() or f"pid:{pid}"
    except OSError:
        return f"pid:{pid}"


def prog_to_name(prog):
    """把 nethogs 给的 program 字段整理成可读名
    "/usr/bin/qbittorrent-nox" -> qbittorrent-nox
    "nginx: worker process"    -> nginx
    "./ownbsv/NodeBabyLinkService" -> NodeBabyLinkService
    """
    p = (prog or "").strip()
    if not p:
        return None
    low = p.lower()
    if low.startswith("unknown") or low in ("-", "?"):
        return None
    # "nginx: worker process" 这类带状态后缀的，取冒号前的可执行名
    if ":" in p and not p.startswith(("/", "./")):
        head = p.split(":", 1)[0].strip()
        if head:
            p = head
    p = p.rstrip("/")
    base = os.path.basename(p) if "/" in p else p
    return base or None


def cgroup_of(pid):
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as f:
            for line in f:
                if line.startswith("0::"):
                    return line.strip()[3:]
    except OSError:
        pass
    return ""


# ─────────────────────────── 采集循环 ───────────────────────────
state = {
    "entities": [],          # 当前实体
    "last_nft": {},          # 上次 counter 值
    "last_ns": {},           # key -> (pid, rx, tx)，bridge 容器上次值
    "ns_ready": {},          # key -> pid，已建好 netns 计数规则的容器
    "last_ts": 0,
    "live": {},              # key -> (rx_rate, tx_rate)
    "live_lan": {},          # key -> (lan_rx_rate, lan_tx_rate)
    "iface_last": None,
    "iface_lan_last": None,  # 网卡级局域网累计 (lan_rx, lan_tx) 基线
    "iface_live": (0.0, 0.0),
    "iface_live_lan": (0.0, 0.0),
    "iface_live_map": {},    # iface -> (rx_rate, tx_rate)，每秒刷新
    "iface_prev": None,      # 上次 /proc/net/dev 全量快照
    "iface_prev_ts": 0,
    "nethogs_live": {},      # app -> (rx_rate, tx_rate)
    "nethogs_acc": {},       # app -> [rx, tx] 本轮累计增量
    "started": int(time.time()),
}
lock = threading.Lock()


def read_iface():
    try:
        with open("/proc/net/dev", encoding="utf-8") as f:
            for line in f:
                if line.strip().startswith(IFACE + ":"):
                    parts = line.split(":", 1)[1].split()
                    return int(parts[0]), int(parts[8])
    except OSError:
        pass
    return None


# ── 网口枚举（首页「选择网口」用） ─────────────────────────────
# 这些前缀是虚拟/容器网卡，不作为可选物理网口暴露
IFACE_SKIP_PREFIX = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap",
                     "wg", "zt", "tailscale", "dummy", "ifb", "kube")


def read_all_iface():
    """/proc/net/dev → {name: (rx_bytes, tx_bytes)}"""
    out = {}
    try:
        with open("/proc/net/dev", encoding="utf-8") as f:
            for line in f:
                if ":" not in line:
                    continue
                name, rest = line.split(":", 1)
                name = name.strip()
                parts = rest.split()
                if len(parts) < 9:
                    continue
                try:
                    out[name] = (int(parts[0]), int(parts[8]))
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def _read_sys(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def list_ifaces():
    """物理网口列表：[{name, up, speed}]，默认网口排在最前"""
    names = []
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return []
    out = []
    for name in names:
        if name.startswith(IFACE_SKIP_PREFIX):
            continue
        base = os.path.join("/sys/class/net", name)
        # 只暴露物理网口：有 device 链接；默认网口即便判不出来也保留
        physical = os.path.isdir(os.path.join(base, "device"))
        if not physical and name != IFACE:
            continue
        oper = _read_sys(os.path.join(base, "operstate")) or "unknown"
        speed = None
        raw = _read_sys(os.path.join(base, "speed"))
        try:
            sp = int(raw)
            if sp > 0:
                speed = sp
        except (TypeError, ValueError):
            pass
        out.append({"name": name, "up": oper == "up", "state": oper, "speed": speed})
    out.sort(key=lambda x: (x["name"] != IFACE, not x["up"], x["name"]))
    return out


def refresh_entities():
    ents = discover()
    if ents is None:
        # docker 不可达：保留旧实体与旧基线，等 watchdog 自愈
        return
    sync_nft(ents)

    # bridge 容器：确保各自 netns 内有计数规则。
    # 容器重启会换 netns，旧规则随之消失，靠 pid 变化识别。
    with lock:
        ready = dict(state["ns_ready"])
    for e in ents:
        if e.get("mode") != "ns":
            continue
        pid = e.get("pid")
        if not pid or ready.get(e["key"]) == pid:
            continue
        if ensure_ns(pid):
            with lock:
                state["ns_ready"][e["key"]] = pid
        else:
            print(f"[ns] {e['name']} 计数规则未就绪", flush=True)

    with lock:
        state["entities"] = ents
        # 容器/服务可能早已消失，清掉它们残留的基线记录，
        # 否则这两个字典会随容器迭代、长期运行无限增长
        alive = {e["key"] for e in ents}
        for name in ("ns_ready", "last_ns"):
            m = state[name]
            for k in [k for k in m if k not in alive]:
                del m[k]


SQL_SAMPLES = (
    "INSERT INTO samples(ts,kind,key,name,rx,tx,lan_rx,lan_tx) VALUES(?,?,?,?,?,?,?,?) "
    "ON CONFLICT(ts,kind,key) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx, "
    "lan_rx=lan_rx+excluded.lan_rx, lan_tx=lan_tx+excluded.lan_tx")
SQL_HOURLY = (
    "INSERT INTO hourly(hour,kind,key,name,rx,tx,lan_rx,lan_tx) VALUES(?,?,?,?,?,?,?,?) "
    "ON CONFLICT(hour,kind,key) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx, "
    "lan_rx=lan_rx+excluded.lan_rx, lan_tx=lan_tx+excluded.lan_tx")
SQL_DAILY = (
    "INSERT INTO daily(day,kind,key,name,rx,tx,lan_rx,lan_tx) VALUES(?,?,?,?,?,?,?,?) "
    "ON CONFLICT(day,kind,key) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx, "
    "lan_rx=lan_rx+excluded.lan_rx, lan_tx=lan_tx+excluded.lan_tx")


def _record(batch, ts, hour, day, kind, key, name, drx, dtx, lrx=0, ltx=0):
    """把一条增量放进批处理缓冲，等所有实体算完再统一 executemany。

    原来是逐行 conn.execute()，每个实体 3 条语句、上百个实体就是几百次
    「解析 SQL + 准备语句」；executemany 只准备一次，CPU 明显下降。
    """
    row = (ts, kind, key, name, drx, dtx, lrx, ltx)
    batch["s"].append(row)
    batch["h"].append((hour, kind, key, name, drx, dtx, lrx, ltx))
    batch["d"].append((day, kind, key, name, drx, dtx, lrx, ltx))


def sample_nft():
    """采样计数，差分写入。两条来源：宿主机 nft（host 实体）+ 容器 netns（bridge 容器）"""
    now = int(time.time())
    cur, iface_lan = read_nft()
    with lock:
        prev = state["last_nft"]
        ents = state["entities"]
        last_ts = state["last_ts"]
        prev_ns = dict(state["last_ns"])

    if not cur:
        return

    # bridge 容器：进各自 netns 读累计值
    ns_cur = {}
    for e in ents:
        if e.get("mode") != "ns":
            continue
        v = read_ns(e.get("pid"))
        if v is not None:
            ns_cur[e["key"]] = (e.get("pid"), v[0], v[1], v[2], v[3])

    iface = read_iface()

    # 首次采样只记基线：容器重启后 counter 已有历史累计，
    # 若不跳过会把“开机以来的总量”当成这一轮的增量，导致今日数据虚高。
    if not last_ts:
        with lock:
            state["last_nft"] = cur
            state["last_ts"] = now
            state["last_ns"] = ns_cur
            if iface:
                state["iface_last"] = iface
        return

    conn = db()
    hour = now // 3600 * 3600
    day = datetime.date.fromtimestamp(now).isoformat()
    dt = max(1, now - last_ts) if last_ts else INTERVAL

    rows = []
    live = {}
    live_lan = {}
    batch = {"s": [], "h": [], "d": []}

    # ① host 网络：nft socket cgroupv2
    for e in ents:
        if e.get("mode") != "host":
            continue
        h = e.get("hash")
        if not h:
            continue
        rx_now = cur.get((h, "in"), 0)
        tx_now = cur.get((h, "out"), 0)
        rx_prev = prev.get((h, "in"), 0)
        tx_prev = prev.get((h, "out"), 0)
        lrx_now = cur.get((h, "in_lan"), 0)
        ltx_now = cur.get((h, "out_lan"), 0)
        lrx_prev = prev.get((h, "in_lan"), 0)
        ltx_prev = prev.get((h, "out_lan"), 0)
        # counter 重置保护
        drx = rx_now - rx_prev if rx_now >= rx_prev else rx_now
        dtx = tx_now - tx_prev if tx_now >= tx_prev else tx_now
        dlrx = lrx_now - lrx_prev if lrx_now >= lrx_prev else lrx_now
        dltx = ltx_now - ltx_prev if ltx_now >= ltx_prev else ltx_now
        # 局域网增量不可能超过总量（兜底）
        dlrx = min(dlrx, drx)
        dltx = min(dltx, dtx)
        if drx or dtx:
            rows.append((now, e["kind"], e["key"], e["name"], drx, dtx))
            _record(batch, now, hour, day, e["kind"], e["key"], e["name"],
                    drx, dtx, dlrx, dltx)
        live[e["key"]] = (drx / dt, dtx / dt)
        live_lan[e["key"]] = (dlrx / dt, dltx / dt)

    # ② bridge 网络：容器 netns 内的计数器
    for e in ents:
        if e.get("mode") != "ns":
            continue
        cv = ns_cur.get(e["key"])
        pv = prev_ns.get(e["key"])
        if not cv:
            live[e["key"]] = (0.0, 0.0)
            live_lan[e["key"]] = (0.0, 0.0)
            continue
        pid, rx_now, tx_now, lrx_now, ltx_now = cv
        if pv and pv[0] == pid:
            drx = rx_now - pv[1] if rx_now >= pv[1] else rx_now
            dtx = tx_now - pv[2] if tx_now >= pv[2] else tx_now
            dlrx = lrx_now - pv[3] if lrx_now >= pv[3] else lrx_now
            dltx = ltx_now - pv[4] if ltx_now >= pv[4] else ltx_now
        else:
            drx = dtx = dlrx = dltx = 0   # 容器刚重启（netns 变了），这轮只记基线
        dlrx = min(dlrx, drx)
        dltx = min(dltx, dtx)
        if drx or dtx:
            rows.append((now, e["kind"], e["key"], e["name"], drx, dtx))
            _record(batch, now, hour, day, e["kind"], e["key"], e["name"],
                    drx, dtx, dlrx, dltx)
        live[e["key"]] = (drx / dt, dtx / dt)
        live_lan[e["key"]] = (dlrx / dt, dltx / dt)

    # 网卡总量 + 网卡级局域网拆分
    if iface:
        lan = iface_lan
        with lock:
            prev_if = state["iface_last"]
            prev_lan = state.get("iface_lan_last")
        if prev_if:
            irx = iface[0] - prev_if[0]
            itx = iface[1] - prev_if[1]
            if irx >= 0 and itx >= 0:
                ilrx = iltx = 0
                if prev_lan:
                    ilrx = lan[0] - prev_lan[0]
                    iltx = lan[1] - prev_lan[1]
                    if ilrx < 0:
                        ilrx = 0
                    if iltx < 0:
                        iltx = 0
                    ilrx = min(ilrx, irx)
                    iltx = min(iltx, itx)
                conn.execute("INSERT INTO iface(ts,rx,tx) VALUES(?,?,?) "
                             "ON CONFLICT(ts) DO NOTHING", (now, iface[0], iface[1]))
                conn.execute("INSERT INTO iface_daily(day,rx,tx,lan_rx,lan_tx) VALUES(?,?,?,?,?) "
                             "ON CONFLICT(day) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx, "
                             "lan_rx=lan_rx+excluded.lan_rx, lan_tx=lan_tx+excluded.lan_tx",
                             (day, irx, itx, ilrx, iltx))
                with lock:
                    state["iface_live"] = (irx / dt, itx / dt)
                    state["iface_live_lan"] = (ilrx / dt, iltx / dt)
        with lock:
            state["iface_last"] = iface
            state["iface_lan_last"] = lan

    if batch["s"]:
        conn.executemany(SQL_SAMPLES, batch["s"])
        conn.executemany(SQL_HOURLY, batch["h"])
        conn.executemany(SQL_DAILY, batch["d"])

    conn.commit()
    conn.close()

    with lock:
        state["last_nft"] = cur
        state["last_ns"] = ns_cur
        state["last_ts"] = now
        state["live"] = live
        state["live_lan"] = live_lan


_NETHOGS_ARGS = None
# nethogs 内部连接表会随「活跃连接数」膨胀（不是随时间线性涨），
# 因此不做固定周期重启，只在内存真的超过阈值时才回收；另有 6 小时兜底。
NETHOGS_MAX_RSS_MB = 40
NETHOGS_MAX_AGE = 6 * 3600


def nethogs_need_recycle(pid, t0):
    """判断 nethogs 是否需要重启回收内存（只在刷新周期边界调用，代价可忽略）。"""
    if time.time() - t0 > NETHOGS_MAX_AGE:
        return True
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) > NETHOGS_MAX_RSS_MB * 1024
    except (OSError, ValueError, IndexError):
        pass
    return False


def nethogs_args():
    """探测 nethogs 是否支持 -p（关闭混杂模式，减少无关帧捕获）。

    老版本没有该参数，硬加会让 nethogs 直接退出；探测一次后缓存。
    注意：nethogs -h 在容器重启瞬间可能超时返回 None，这不代表「不支持 -p」，
    不能把错误结论永久缓存下来，否则会一直丢失这项优化。
    """
    global _NETHOGS_ARGS
    if _NETHOGS_ARGS is None:
        r = sh(["nethogs", "-h"], timeout=10)
        txt = ((r.stdout or "") + (r.stderr or "")) if r else ""
        if not txt:
            print("[nethogs] -h 探测超时/无输出，暂用基础参数，稍后重试", flush=True)
            return ["nethogs", "-t"]
        args = ["nethogs", "-t"]
        if "-p" in txt:
            args.append("-p")
        else:
            print("[nethogs] 该版本不支持 -p，跳过混杂模式优化", flush=True)
        _NETHOGS_ARGS = args
    return _NETHOGS_ARGS


def nethogs_thread():
    """解析 nethogs tracemode：program/pid/uid  sent  recv  (KB/s)

    内存相关的三个约束：
      1) 只抓物理口并加 -p（关闭混杂模式），容器/veth 流量已由 nft 精确统计，
         少抓无关帧 = libpcap 与连接表都更小；
      2) nethogs 每轮以 "Refreshing:" 开头，用它当周期边界「整批替换」实时速率字典。
         旧写法只往字典里塞不删，进程名（含 pid:xxx）会无限累积，且早已没流量的
         应用会一直挂着旧速率；
      3) nethogs 内部连接表随活跃连接数膨胀，按需回收：每 5 分钟探一次 RSS，
         超过 40MB（或连续跑满 6 小时）才在周期边界平滑重启，平时不重启。
    """
    pattern = re.compile(r"^(.*)/(\d+)/(\d+)\t([0-9.eE+-]+)\t([0-9.eE+-]+)$")
    while True:
        proc = None
        try:
            proc = subprocess.Popen(
                nethogs_args() + ["-d", str(INTERVAL), "-v", "0", IFACE],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1)
            t0 = time.time()
            last_check = t0
            cycle = {}
            for line in proc.stdout:
                line = line.rstrip("\n")
                if line.startswith("Refreshing:"):
                    # 周期边界：上一轮数据已完整，整批发布（无流量的进程自然消失）
                    with lock:
                        state["nethogs_live"] = cycle
                    cycle = {}
                    # 每 5 分钟才探一次内存，平时不做任何额外开销
                    if time.time() - last_check > 300:
                        last_check = time.time()
                        if nethogs_need_recycle(proc.pid, t0):
                            print("[nethogs] 内存超阈值/运行过久，重启回收", flush=True)
                            break
                    continue
                if not line or line.startswith(("Adding local", "Ethernet link",
                                                "No PPP", "Unknown connection")):
                    continue
                m = pattern.match(line)
                if not m:
                    continue
                prog, pid, uid, sent, recv = m.groups()
                pid = int(pid)
                if pid == 0:
                    continue
                cg = cgroup_of(pid)
                # 容器内的流量已由 nft 精确统计，这里跳过避免重复
                if "/docker-" in cg:
                    continue
                app = app_name_from_pid(pid)
                # /proc 读不到（短连接进程已退出）时，用 nethogs 已解析出的程序名兜底，
                # 否则界面只能显示 pid:xxxxx
                if not app or app.startswith("pid:"):
                    app = prog_to_name(prog) or app
                if app in NETHOGS_SKIP:
                    continue
                try:
                    rx = float(recv) * 1024 * INTERVAL
                    tx = float(sent) * 1024 * INTERVAL
                except ValueError:
                    continue
                if rx <= 0 and tx <= 0:
                    continue
                # 同一应用可能有多个进程，本轮内累加（旧写法是覆盖，会丢掉并发进程的量）
                crx, ctx = cycle.get(app, (0.0, 0.0))
                cycle[app] = (crx + float(recv) * 1024, ctx + float(sent) * 1024)
                with lock:
                    acc = state["nethogs_acc"].setdefault(app, [0, 0])
                    acc[0] += rx
                    acc[1] += tx
        except Exception as e:
            print(f"[nethogs] {e}", flush=True)
        finally:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            proc = None
        time.sleep(3)


def flush_nethogs():
    """把 nethogs 累积的增量落库（异常不能让线程静默死亡或丢数据）"""
    while True:
        acc = {}
        try:
            time.sleep(INTERVAL)
            with lock:
                acc = state["nethogs_acc"]
                state["nethogs_acc"] = {}
            if not acc:
                continue
            now = int(time.time())
            hour = now // 3600 * 3600
            day = datetime.date.fromtimestamp(now).isoformat()
            conn = db()
            for app, (rx, tx) in acc.items():
                rx, tx = int(rx), int(tx)
                if rx <= 0 and tx <= 0:
                    continue
                key = "app:" + app
                # nethogs 拿不到按目的 IP 的拆分，lan 写 -1 表示「未知」（外网/局域网不可分）
                for sql, args in (
                    ("INSERT INTO samples(ts,kind,key,name,rx,tx,lan_rx,lan_tx) "
                     "VALUES(?,?,?,?,?,?,?,?) "
                     "ON CONFLICT(ts,kind,key) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
                     (now, "app", key, app, rx, tx, -1, -1)),
                    ("INSERT INTO hourly(hour,kind,key,name,rx,tx,lan_rx,lan_tx) "
                     "VALUES(?,?,?,?,?,?,?,?) "
                     "ON CONFLICT(hour,kind,key) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
                     (hour, "app", key, app, rx, tx, -1, -1)),
                    ("INSERT INTO daily(day,kind,key,name,rx,tx,lan_rx,lan_tx) "
                     "VALUES(?,?,?,?,?,?,?,?) "
                     "ON CONFLICT(day,kind,key) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
                     (day, "app", key, app, rx, tx, -1, -1)),
                ):
                    conn.execute(sql, args)
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[flush_nethogs] 落库失败，下轮补写: {e}", flush=True)
            if acc:
                with lock:
                    old = state["nethogs_acc"]
                    for app, (rx, tx) in acc.items():
                        a = old.setdefault(app, [0, 0])
                        a[0] += rx
                        a[1] += tx
            time.sleep(INTERVAL)


def cleanup():
    """清理过期明细。

    两张表量级差一个数量级，保留期必须分开：
    - samples：实体级，3 秒 × 几十个实体，一天几十万行，只留 3 天
    - iface_samples：网口级，3 秒一行，一天 2.9 万行（约 1MB），留 30 天，
      否则历史页点开 3 天前的日期，逐时图会是空的
    """
    while True:
        try:
            time.sleep(3600)
            now = int(time.time())
            app_cut = now - 3 * 86400
            ifc_cut = now - 30 * 86400
            conn = db()
            conn.execute("DELETE FROM samples WHERE ts < ?", (app_cut,))
            conn.execute("DELETE FROM iface_samples WHERE ts < ?", (ifc_cut,))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[cleanup] 清理失败（稍后重试）: {e}", flush=True)


def iface_loop():
    """每秒采一次 /proc/net/dev，写 iface_samples 并刷新实时速率。

    局域网字节不再单独跑 nft（每 3 秒 fork 一个 nft 子进程太贵），改为复用采样
    线程每 INTERVAL 秒更新一次的网卡级 lan 累计值；拿到的多秒增量均摊回每秒，
    曲线平滑、总量不丢。
    """
    prev = None
    prev_t = 0.0
    lan_snap = None
    lan_carry = [0, 0]
    lan_steps = 0
    next_t = time.time() + 1.0
    while True:
        try:
            now_f = time.time()
            now = int(now_f)
            cur = read_all_iface()
            # 局域网累计值由 sample_nft 顺带读回，这里只取快照、不额外发 nft 调用
            with lock:
                snap = state.get("iface_lan_last")
            if snap is not None:
                if lan_snap is None:
                    lan_snap = snap
                elif snap != lan_snap:
                    d0, d1 = snap[0] - lan_snap[0], snap[1] - lan_snap[1]
                    lan_snap = snap
                    if d0 >= 0 and d1 >= 0:      # 计数重置时丢弃本段
                        lan_carry[0] += d0
                        lan_carry[1] += d1
                        lan_steps += max(1, INTERVAL)
            # 把待摊的局域网字节均摊到当前这一秒（余数留到下一秒，总量精确）
            ilrx = iltx = 0
            if lan_steps > 0:
                ilrx = lan_carry[0] // lan_steps
                iltx = lan_carry[1] // lan_steps
                lan_carry[0] -= ilrx
                lan_carry[1] -= iltx
                lan_steps -= 1
            if prev is None:
                prev, prev_t = cur, now_f
            elif now_f - prev_t > 0.2:
                # 用浮点时长做分母：整数秒会把 1.9 秒的流量算成 1 秒，出现超线速尖峰
                dt = now_f - prev_t
                rows = []
                live = {}
                for name, (rx, tx) in cur.items():
                    if name.startswith(IFACE_SKIP_PREFIX):
                        continue
                    p = prev.get(name)
                    if not p:
                        continue
                    drx, dtx = rx - p[0], tx - p[1]
                    if drx < 0 or dtx < 0:      # 计数回绕或网卡重置，本段丢弃
                        continue
                    live[name] = (drx / dt, dtx / dt)
                    if not drx and not dtx:
                        continue
                    lrx = min(ilrx, drx) if name == IFACE else 0
                    ltx = min(iltx, dtx) if name == IFACE else 0
                    if dt < 1.6:
                        rows.append((now, name, drx, dtx, lrx, ltx))
                    else:
                        # 采样抖动跨了多秒：把增量均摊回缺失的秒，保证 1 秒网格不断档
                        n = int(round(dt))
                        brx, rrx = divmod(drx, n)
                        btx, rtx = divmod(dtx, n)
                        blrx, rlrx = divmod(lrx, n)
                        bltx, rltx = divmod(ltx, n)
                        for k in range(n):
                            rows.append((now - (n - 1 - k), name,
                                         brx + (1 if k < rrx else 0),
                                         btx + (1 if k < rtx else 0),
                                         blrx + (1 if k < rlrx else 0),
                                         bltx + (1 if k < rltx else 0)))

                if rows:
                    conn = db()
                    conn.executemany(
                        "INSERT OR REPLACE INTO iface_samples(ts,iface,rx,tx,lan_rx,lan_tx) VALUES(?,?,?,?,?,?)",
                        rows)
                    conn.commit()
                    conn.close()

                with lock:
                    state["iface_live_map"] = live
                    state["iface_live"] = live.get(IFACE, (0.0, 0.0))
                prev, prev_t = cur, now_f
        except Exception as e:
            print(f"[iface] {e}", flush=True)

        # 固定 1 秒节拍：用绝对时间推进，避免 sleep(1) 漂移累积成丢秒
        next_t += 1.0
        delay = next_t - time.time()
        if delay > 0:
            time.sleep(delay)
        else:
            next_t = time.time() + 1.0


def docker_watchdog():
    """docker.sock 失效自愈。

    宿主机重启 dockerd 会重建 socket（新 inode），但容器里的 bind mount 还指向
    被替换掉的旧文件，进程内无法重新挂载。唯一可靠的办法是退出进程，让
    restart policy 重建容器（重建 mount namespace 时路径会重新解析）。

    只在「本次启动曾经成功连上过」时才自愈：如果挂载路径本身配错，重启没用，
    退化成每分钟重启一次反而更糟。前提是进程以 restart: always/unless-stopped 运行。
    """
    bad = 0
    while True:
        try:
            time.sleep(10)
            v = docker_json("/version")
            if isinstance(v, dict) and v.get("Version"):
                bad = 0
                continue
            bad += 1
            if bad >= 6 and DOCKER_HEALTH.get("ever_ok"):
                print("[docker] socket 持续不可用 60 秒，退出容器以重建挂载后自愈", flush=True)
                sys.stdout.flush()
                time.sleep(2)
                os._exit(1)
        except Exception as e:
            print(f"[docker] watchdog 异常（继续监控）: {e}", flush=True)


def start_workers():
    refresh_entities()
    threading.Thread(target=docker_watchdog, daemon=True).start()
    threading.Thread(target=nethogs_thread, daemon=True).start()
    threading.Thread(target=flush_nethogs, daemon=True).start()
    threading.Thread(target=cleanup, daemon=True).start()
    threading.Thread(target=wal_tidy, daemon=True).start()
    threading.Thread(target=iface_loop, daemon=True).start()
    threading.Thread(target=mem_tidy, daemon=True).start()

    def loop():
        last_refresh = time.time()
        while True:
            try:
                if time.time() - last_refresh > 120:
                    refresh_entities()
                    last_refresh = time.time()
                sample_nft()
            except Exception as e:
                print(f"[sample] {e}", flush=True)
            time.sleep(INTERVAL)

    threading.Thread(target=loop, daemon=True).start()


# ─────────────────────────── Web ───────────────────────────
app = Flask(__name__, static_folder=None)


@app.route("/")
def index():
    resp = send_from_directory(STATIC_DIR, "index.html")
    # 前端改动靠覆盖文件生效，必须让浏览器每次回源校验，
    # 否则拿到缓存旧页会以为「改动没生效」
    resp.headers["Cache-Control"] = "no-cache, must-revalidate"
    return resp


@app.route("/<path:p>")
def static_files(p):
    return send_from_directory(STATIC_DIR, p)


def fmt_rows(rows):
    out = []
    for r in rows:
        d = {"kind": r[0], "key": r[1], "name": zh_name(r[2]), "raw": r[2],
             "rx": r[3], "tx": r[4]}
        if len(r) > 5:      # 带局域网列
            d["lan"] = None if r[1].startswith("app:") else {"rx": r[5] or 0, "tx": r[6] or 0}
        out.append(d)
    return out


def pk(v):
    """(rx, tx) -> {"rx": .., "tx": ..}"""
    return {"rx": v[0] or 0, "tx": v[1] or 0}


# 局域网/外网拆分：lan_rx<0 表示「未知」（nethogs 应用拿不到按 IP 的拆分）
def is_lan_known(key):
    return not key.startswith("app:")


def pkl(key, v):
    """(rx, tx, lan_rx, lan_tx) -> {"rx","tx","lan"}；未知时 lan=None（外网=rx-lan）"""
    out = {"rx": v[0] or 0, "tx": v[1] or 0}
    if is_lan_known(key):
        out["lan"] = {"rx": v[2] or 0, "tx": v[3] or 0}
    else:
        out["lan"] = None
    return out


def kind_of(key):
    """key 前缀 -> 展示用的 kind（daily 表里已存有 kind，此处用于兜底）"""
    return {"docker": "container", "svc": "service", "app": "app"}.get(
        key.split(":", 1)[0], "app")


def today_local():
    return datetime.date.today()


# ── 局域网/外网 全局口径 ─────────────────────────────────────
# 所有数据接口接受 ?scope=all|lan|wan（默认 all）。
#   all：真实总量（网卡总量 / 实体 rx+tx）
#   lan：仅局域网（实体 lan_rx/lan_tx；飞牛应用 kind='app' 无拆分，需排除）
#   wan：仅外网（rx-lan_rx / tx-lan_tx）
def scope_arg():
    s = (request.args.get("scope") or "all").strip()
    return s if s in ("all", "lan", "wan") else "all"


def scope_cols(scope):
    """返回实体表 daily/hourly/samples 在该 scope 下的 (rx 列, tx 列) SQL 表达式"""
    if scope == "lan":
        return "lan_rx", "lan_tx"
    if scope == "wan":
        return "(rx-lan_rx)", "(tx-lan_tx)"
    return "rx", "tx"


def scope_val(key, v, scope):
    """(rx, tx, lan_rx, lan_tx) -> 该 scope 下的 (rx, tx)；app 在 lan/wan 下无数据返回 (0,0)"""
    rx, tx = v[0] or 0, v[1] or 0
    if scope == "all":
        return rx, tx
    if not is_lan_known(key):
        return 0, 0
    lrx, ltx = v[2] or 0, v[3] or 0
    if scope == "lan":
        return lrx, ltx
    return rx - lrx, tx - ltx


def pks(key, v, scope):
    """(rx, tx, lan_rx, lan_tx) -> {"rx","tx","lan","full"}（rx/tx 按 scope 取值；full 为总量）"""
    rx, tx = scope_val(key, v, scope)
    out = {"rx": rx, "tx": tx, "full": {"rx": v[0] or 0, "tx": v[1] or 0}}
    if is_lan_known(key):
        out["lan"] = {"rx": v[2] or 0, "tx": v[3] or 0}
    else:
        out["lan"] = None
    return out


@app.route("/api/entities")
def api_entities():
    """全部实体一览：实时速率 + 今日 / 昨日 / 近 7 天 / 累计（支持 scope=all|lan|wan）

    实体来源三处合并：daily（历史，含已消失的）、nft 当前实体、nethogs 当前应用。
    """
    scope = scope_arg()
    t = today_local()
    d_today = t.isoformat()
    d_yest = (t - datetime.timedelta(days=1)).isoformat()
    d_week = (t - datetime.timedelta(days=6)).isoformat()
    d_wcal = (t - datetime.timedelta(days=t.weekday())).isoformat()   # 本周一
    d_mcal = t.replace(day=1).isoformat()                            # 本月 1 号

    conn = db()
    # 用 MAX(day) 取最新一行的 name（SQLite 的 bare column 语义），
    # 附带拿到最后活跃日期，避免再查一次。
    meta = {(r[0], r[1]): (r[2], r[3]) for r in conn.execute(
        "SELECT kind,key,name,MAX(day) FROM daily GROUP BY kind,key")}

    # 局域网累计：未知（lan_rx<0）按 0 计，不影响总量
    LAN_COLS = ("SUM(CASE WHEN lan_rx>=0 THEN lan_rx ELSE 0 END),"
                "SUM(CASE WHEN lan_tx>=0 THEN lan_tx ELSE 0 END)")

    def agg(sql, args=()):
        return {(r[0], r[1]): (r[2] or 0, r[3] or 0, r[4] or 0, r[5] or 0)
                for r in conn.execute(sql, args)}

    m_today = agg(f"SELECT kind,key,SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE day=? GROUP BY kind,key",
                  (d_today,))
    m_yest = agg(f"SELECT kind,key,SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE day=? GROUP BY kind,key",
                 (d_yest,))
    m_week = agg(f"SELECT kind,key,SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE day>=? GROUP BY kind,key",
                 (d_week,))
    m_wcal = agg(f"SELECT kind,key,SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE day>=? GROUP BY kind,key",
                 (d_wcal,))
    m_mcal = agg(f"SELECT kind,key,SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE day>=? GROUP BY kind,key",
                 (d_mcal,))
    m_all = agg(f"SELECT kind,key,SUM(rx),SUM(tx),{LAN_COLS} FROM daily GROUP BY kind,key")
    conn.close()

    with lock:
        live_nft = dict(state["live"])
        live_lan_nft = dict(state["live_lan"])
        live_app = dict(state["nethogs_live"])
        ents = {e["key"]: e for e in state["entities"]}

    bucket = {}

    def put(kind, key, name):
        it = bucket.get(key)
        if it is None:
            bucket[key] = {"kind": kind, "key": key, "name": name}
        elif name and len(name) >= len(it["name"]):
            it["name"] = name          # 名字以较新的为准（应用会改进程名）

    for (kind, key), (name, _last) in meta.items():
        put(kind, key, name)
    for key, e in ents.items():
        put(e["kind"], key, e["name"])
    for nm in live_app:
        put("app", "app:" + nm, nm)

    online = set(ents) | {"app:" + n for n in live_app}

    items = []
    for key, it in bucket.items():
        pair = (it["kind"], key)
        lr, lt = live_nft.get(key, (0.0, 0.0))
        if not lr and not lt and key.startswith("app:"):
            lr, lt = live_app.get(key[4:], (0.0, 0.0))
        # 实时速率按 scope 取值（飞牛应用无拆分，lan/wan 下为 0）
        if scope != "all" and not is_lan_known(key):
            lr = lt = 0.0
        elif scope == "lan":
            lr, lt = live_lan_nft.get(key, (0.0, 0.0))
        elif scope == "wan":
            llr, llt = live_lan_nft.get(key, (0.0, 0.0))
            lr, lt = lr - llr, lt - llt
        items.append({
            "kind": it["kind"], "key": key, "name": zh_name(it["name"]),
            "raw": it["name"],
            "live": {"rx": round(lr), "tx": round(lt)},
            "today": pkl(key, m_today.get(pair, (0, 0, 0, 0))),
            "yesterday": pkl(key, m_yest.get(pair, (0, 0, 0, 0))),
            "week": pkl(key, m_week.get(pair, (0, 0, 0, 0))),
            "cweek": pkl(key, m_wcal.get(pair, (0, 0, 0, 0))),
            "cmonth": pkl(key, m_mcal.get(pair, (0, 0, 0, 0))),
            "total": pkl(key, m_all.get(pair, (0, 0, 0, 0))),
            "last_day": meta.get(pair, (None, None))[1],
            "online": key in online,
        })

    items.sort(key=lambda x: (x["today"]["rx"] + x["today"]["tx"],
                              x["total"]["rx"] + x["total"]["tx"]), reverse=True)

    # ── 排行：日/周/月/总 × 口径(all/lan/wan) × 方向(下载/上传/合计)，并列同名次 ──
    dims = (("day", "today"), ("week", "cweek"), ("month", "cmonth"), ("total", "total"))
    scopes = ("all", "lan", "wan")
    metrics = ("down", "up", "total")

    def val_of(b, s, m):
        rx, tx = b["rx"], b["tx"]
        lan = b.get("lan")
        if s == "lan":
            if not lan:
                return 0
            rx, tx = lan["rx"], lan["tx"]
        elif s == "wan":
            if not lan:
                return 0
            rx, tx = rx - lan["rx"], tx - lan["tx"]
        if m == "down":
            return rx
        if m == "up":
            return tx
        return rx + tx

    # 浏览器自动化（截图测试）每跑一次就留下一个 profile 实体，历史攒了上百条，
    # 全部零流量。留着会把「实体总数」和列表都灌成噪声，这里只不展示，库里不动。
    def _negligible(it):
        t = it["total"]
        return (t["rx"] + t["tx"]) < 200 * 1024 * 1024     # 累计不到 200MB 视为残留
    items = [it for it in items
             if not (it["kind"] == "app"
                     and (it.get("raw") or "").startswith("playwright")
                     and _negligible(it))]

    rank_n = {}
    for it in items:
        it["rank"] = {}
    for dim, fld in dims:
        rank_n[dim] = {}
        for s in scopes:
            rank_n[dim][s] = {}
            for m in metrics:
                ranked = [it for it in items if val_of(it[fld], s, m) > 0]
                ranked.sort(key=lambda it: val_of(it[fld], s, m), reverse=True)
                rank_n[dim][s][m] = len(ranked)
                prev_v, prev_r = None, 0
                for i, it in enumerate(ranked, 1):
                    v = val_of(it[fld], s, m)
                    if v != prev_v:
                        prev_r, prev_v = i, v
                    it["rank"].setdefault(dim, {}).setdefault(s, {})[m] = prev_r
    for it in items:
        for dim, _ in dims:
            for s in scopes:
                for m in metrics:
                    it["rank"].setdefault(dim, {}).setdefault(s, {}).setdefault(m, 0)

    return jsonify({"ts": int(time.time()), "count": len(items),
                    "rank_n": rank_n, "items": items, "scope": scope})


@app.route("/api/entity")
def api_entity():
    """单个实体的完整画像：实时、各时间跨度合计、今日逐时、近 30 天、最近 30 分钟（支持 scope）"""
    key = (request.args.get("key") or "").strip()
    if not key:
        return jsonify({"error": "缺少 key"}), 400
    scope = scope_arg()
    known = is_lan_known(key)

    now = int(time.time())
    t = today_local()
    d_today = t.isoformat()
    d_yest = (t - datetime.timedelta(days=1)).isoformat()
    d_week = (t - datetime.timedelta(days=6)).isoformat()
    d_month = (t - datetime.timedelta(days=29)).isoformat()
    d_wcal = (t - datetime.timedelta(days=t.weekday())).isoformat()
    d_mcal = t.replace(day=1).isoformat()
    base = int(datetime.datetime.combine(t, datetime.time()).timestamp())

    def pick(rx, tx, lrx, ltx):
        """(rx,tx,lan_rx,lan_tx) -> scope 下的 (rx,tx)"""
        if scope == "all":
            return rx or 0, tx or 0
        if not known:
            return 0, 0
        lrx, ltx = lrx or 0, ltx or 0
        if scope == "lan":
            return lrx, ltx
        return (rx or 0) - lrx, (tx or 0) - ltx

    conn = db()
    row = conn.execute("SELECT name FROM daily WHERE key=? ORDER BY day DESC LIMIT 1",
                       (key,)).fetchone()
    name = row[0] if row else key.split(":", 1)[-1]

    LAN_COLS = ("SUM(CASE WHEN lan_rx>=0 THEN lan_rx ELSE 0 END),"
                "SUM(CASE WHEN lan_tx>=0 THEN lan_tx ELSE 0 END)")

    def sum4(sql, args):
        r = conn.execute(sql, args).fetchone() or (0, 0, 0, 0)
        return (r[0] or 0, r[1] or 0, r[2] or 0, r[3] or 0)

    def span(start_day):
        return pks(key, sum4(f"SELECT SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE key=? AND day>=?",
                             (key, start_day)), scope)

    m_today = pks(key, sum4(f"SELECT SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE key=? AND day=?",
                            (key, d_today)), scope)
    m_yest = pks(key, sum4(f"SELECT SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE key=? AND day=?",
                           (key, d_yest)), scope)
    m_week = span(d_week)
    m_month = span(d_month)
    m_wcal = span(d_wcal)
    m_mcal = span(d_mcal)
    m_total = pks(key, sum4(f"SELECT SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE key=?",
                            (key,)), scope)
    first = conn.execute("SELECT MIN(day) FROM daily WHERE key=?", (key,)).fetchone()
    last = conn.execute("SELECT MAX(day) FROM daily WHERE key=?", (key,)).fetchone()

    # 今日逐时（按 scope）
    hrows = conn.execute(
        f"SELECT hour,SUM(rx),SUM(tx),{LAN_COLS} FROM hourly WHERE key=? AND hour>=? AND hour<? "
        "GROUP BY hour", (key, base, base + 86400)).fetchall()
    hmap = {int((h[0] - base) // 3600): pick(h[1], h[2], h[3], h[4]) for h in hrows}
    hours = [{"h": i, "rx": hmap.get(i, (0, 0))[0], "tx": hmap.get(i, (0, 0))[1]}
             for i in range(24)]

    # 近 30 天（补零，保证前端横轴连续，按 scope）
    drows = conn.execute(
        f"SELECT day,SUM(rx),SUM(tx),{LAN_COLS} FROM daily WHERE key=? AND day>=? GROUP BY day",
        (key, d_month)).fetchall()
    dmap = {r[0]: pick(r[1], r[2], r[3], r[4]) for r in drows}
    days = []
    for i in range(29, -1, -1):
        d = (t - datetime.timedelta(days=i)).isoformat()
        v = dmap.get(d, (0, 0))
        days.append({"day": d, "rx": v[0], "tx": v[1]})

    # 最近 30 分钟，按分钟聚合（按 scope）
    since = now - 1800
    srows = conn.execute(
        f"SELECT ts/60*60 AS b, SUM(rx),SUM(tx),{LAN_COLS} FROM samples WHERE key=? AND ts>=? "
        "GROUP BY b ORDER BY b", (key, since)).fetchall()
    smap = {int(r[0]): pick(r[1], r[2], r[3], r[4]) for r in srows}
    b0 = since // 60 * 60
    recent = []
    for i in range(30):
        b = b0 + i * 60
        v = smap.get(b, (0, 0))
        recent.append({"ts": b, "rx": v[0], "tx": v[1]})

    # 峰值按当前口径挑选「最高的一天」，否则外网口径下会挑到内网总量大的那天
    peak_expr = ("rx" if scope == "all" else
                 "CASE WHEN lan_rx>=0 THEN lan_rx ELSE 0 END" if scope == "lan" else
                 "CASE WHEN lan_rx>=0 THEN rx-lan_rx ELSE rx END")
    peak = conn.execute(
        f"SELECT day,rx,tx,lan_rx,lan_tx FROM daily WHERE key=? ORDER BY {peak_expr} DESC LIMIT 1",
        (key,)).fetchone()

    # ── 排行：日/周/月/总 × 下载/上传/总/局域网/外网。一次聚合拿到全部实体的四个区间，再算名次 ──
    LAN_SUM = "(CASE WHEN kind!='app' THEN lan_rx+lan_tx ELSE 0 END)"
    WAN_SUM = "(CASE WHEN kind!='app' THEN (rx-lan_rx)+(tx-lan_tx) ELSE 0 END)"
    rr = conn.execute(
        "SELECT key,"
        " SUM(CASE WHEN day=? THEN rx ELSE 0 END),"
        " SUM(CASE WHEN day=? THEN tx ELSE 0 END),"
        f" SUM(CASE WHEN day=? THEN {LAN_SUM} ELSE 0 END),"
        f" SUM(CASE WHEN day=? THEN {WAN_SUM} ELSE 0 END),"
        " SUM(CASE WHEN day>=? THEN rx ELSE 0 END),"
        " SUM(CASE WHEN day>=? THEN tx ELSE 0 END),"
        f" SUM(CASE WHEN day>=? THEN {LAN_SUM} ELSE 0 END),"
        f" SUM(CASE WHEN day>=? THEN {WAN_SUM} ELSE 0 END),"
        " SUM(CASE WHEN day>=? THEN rx ELSE 0 END),"
        " SUM(CASE WHEN day>=? THEN tx ELSE 0 END),"
        f" SUM(CASE WHEN day>=? THEN {LAN_SUM} ELSE 0 END),"
        f" SUM(CASE WHEN day>=? THEN {WAN_SUM} ELSE 0 END),"
        " SUM(rx), SUM(tx),"
        f" SUM({LAN_SUM}), SUM({WAN_SUM})"
        " FROM daily GROUP BY key",
        (d_today, d_today, d_today, d_today,
         d_wcal, d_wcal, d_wcal, d_wcal,
         d_mcal, d_mcal, d_mcal, d_mcal)).fetchall()

    def place(vals, mine):
        # 有量才算名次；名次 = 严格大于自己的实体数 + 1（并列同名次）
        total = sum(1 for v in vals if v > 0)
        if mine <= 0:
            return 0, total
        return sum(1 for v in vals if v > mine) + 1, total

    rank = {}
    # (rx, tx, lan, wan) 列下标，按维
    dim_cols = {"day": (1, 2, 3, 4), "week": (5, 6, 7, 8),
                "month": (9, 10, 11, 12), "total": (13, 14, 15, 16)}
    for dim, (c_rx, c_tx, c_lan, c_wan) in dim_cols.items():
        my_row = next((r for r in rr if r[0] == key), None)
        mr = my_row[c_rx] if my_row else 0
        mt = my_row[c_tx] if my_row else 0
        ml = my_row[c_lan] if my_row else 0
        mw = my_row[c_wan] if my_row else 0
        d_vals = sorted((r[c_rx] or 0 for r in rr), reverse=True)
        u_vals = sorted((r[c_tx] or 0 for r in rr), reverse=True)
        t_vals = sorted(((r[c_rx] or 0) + (r[c_tx] or 0) for r in rr), reverse=True)
        l_vals = sorted((r[c_lan] or 0 for r in rr), reverse=True)
        w_vals = sorted((r[c_wan] or 0 for r in rr), reverse=True)
        rank[dim] = {
            "down":  {"n": place(d_vals, mr)[0],  "total": place(d_vals, mr)[1]},
            "up":    {"n": place(u_vals, mt)[0],  "total": place(u_vals, mt)[1]},
            "total": {"n": place(t_vals, mr + mt)[0], "total": place(t_vals, mr + mt)[1]},
            "lan":   {"n": place(l_vals, ml)[0],  "total": place(l_vals, ml)[1]},
            "wan":   {"n": place(w_vals, mw)[0],  "total": place(w_vals, mw)[1]},
        }
    conn.close()

    with lock:
        lr, lt = state["live"].get(key, (0.0, 0.0))
        if not lr and not lt and key.startswith("app:"):
            lr, lt = state["nethogs_live"].get(key[4:], (0.0, 0.0))
        # 实时速率按 scope 取值
        if scope != "all" and not known:
            lr = lt = 0.0
        elif scope == "lan":
            lr, lt = state["live_lan"].get(key, (0.0, 0.0))
        elif scope == "wan":
            llr, llt = state["live_lan"].get(key, (0.0, 0.0))
            lr, lt = lr - llr, lt - llt
        online = key in {e["key"] for e in state["entities"]} or \
                 (key.startswith("app:") and key[4:] in state["nethogs_live"])

    prx, ptx = pick(peak[1], peak[2], peak[3], peak[4]) if peak else (0, 0)

    return jsonify({
        "key": key, "kind": kind_of(key), "name": zh_name(name), "raw": name,
        "online": online,
        "live": {"rx": round(lr), "tx": round(lt)},
        "sum": {"today": m_today, "yesterday": m_yest, "week": m_week,
                "cweek": m_wcal, "cmonth": m_mcal,
                "month": m_month, "total": m_total},
        "rank": rank,
        "first_day": first[0] if first else None,
        "last_day": last[0] if last else None,
        "peak": {"day": peak[0], "rx": prx, "tx": ptx} if peak else None,
        "hours": hours,
        "days": days,
        "recent": recent,
        "ts": now,
        "scope": scope,
    })


@app.route("/api/overview")
def api_overview():
    sel = request.args.get("iface") or IFACE
    scope = scope_arg()
    t = datetime.date.today()
    today = t.isoformat()
    yest = (t - datetime.timedelta(days=1)).isoformat()
    week = (t - datetime.timedelta(days=t.weekday())).isoformat()   # 本周一
    month = t.replace(day=1).isoformat()                            # 本月 1 号

    conn = db()
    cur = conn.execute("SELECT rx,tx,lan_rx,lan_tx FROM iface_daily WHERE day=?", (today,)).fetchone() or (0, 0, 0, 0)
    yv = conn.execute("SELECT rx,tx,lan_rx,lan_tx FROM iface_daily WHERE day=?", (yest,)).fetchone() or (0, 0, 0, 0)
    tot = conn.execute("SELECT SUM(rx),SUM(tx),SUM(lan_rx),SUM(lan_tx) FROM iface_daily").fetchone() or (0, 0, 0, 0)

    def since(day):
        r = conn.execute("SELECT SUM(rx),SUM(tx),SUM(lan_rx),SUM(lan_tx) FROM iface_daily WHERE day>=?",
                         (day,)).fetchone()
        return {"rx": r[0] or 0, "tx": r[1] or 0, "lan_rx": r[2] or 0, "lan_tx": r[3] or 0}

    week_v = since(week)
    month_v = since(month)

    # 系统级 局域网/外网/未分类（按实体 daily 汇总；未分类=飞牛应用 kind='app'）
    def lan_wan(where, args=()):
        r = conn.execute(
            "SELECT "
            "SUM(CASE WHEN kind!='app' THEN lan_rx ELSE 0 END), "
            "SUM(CASE WHEN kind!='app' THEN lan_tx ELSE 0 END), "
            "SUM(CASE WHEN kind!='app' THEN (rx-lan_rx) ELSE 0 END), "
            "SUM(CASE WHEN kind!='app' THEN (tx-lan_tx) ELSE 0 END), "
            "SUM(CASE WHEN kind='app' THEN rx ELSE 0 END), "
            "SUM(CASE WHEN kind='app' THEN tx ELSE 0 END) "
            f"FROM daily {where}", args).fetchone() or (0, 0, 0, 0, 0, 0)
        return {
            "lan": {"rx": r[0] or 0, "tx": r[1] or 0},
            "wan": {"rx": r[2] or 0, "tx": r[3] or 0},
            "unknown": {"rx": r[4] or 0, "tx": r[5] or 0},
        }

    split = {
        "today": lan_wan("WHERE day=?", (today,)),
        "yesterday": lan_wan("WHERE day=?", (yest,)),
        "week": lan_wan("WHERE day>=?", (week,)),
        "month": lan_wan("WHERE day>=?", (month,)),
        "total": lan_wan("", ()),
    }

    # 统计卡口径：统一用网卡（iface_daily）口径，lan/wan 从网卡级拆分，
    # 避免实体求和把服务间接力（如 nginx→connect）重复累加。
    def _stat(rx, tx, lrx, ltx):
        if scope == "lan":
            return {"rx": lrx, "tx": ltx}
        if scope == "wan":
            return {"rx": rx - lrx, "tx": tx - ltx}
        return {"rx": rx, "tx": tx}

    stats = {
        "today": _stat(cur[0], cur[1], cur[2], cur[3]),
        "yesterday": _stat(yv[0], yv[1], yv[2], yv[3]),
        "week": _stat(week_v["rx"], week_v["tx"], week_v["lan_rx"], week_v["lan_tx"]),
        "month": _stat(month_v["rx"], month_v["tx"], month_v["lan_rx"], month_v["lan_tx"]),
        "total": _stat(tot[0] or 0, tot[1] or 0, tot[2] or 0, tot[3] or 0),
    }

    # 今日 top（按 scope）
    if scope == "all":
        tops = conn.execute(
            "SELECT kind,key,name,SUM(rx),SUM(tx) FROM daily WHERE day=? "
            "GROUP BY kind,key,name ORDER BY SUM(rx)+SUM(tx) DESC LIMIT 12", (today,)).fetchall()
    else:
        rc, tc = scope_cols(scope)
        tops = conn.execute(
            f"SELECT kind,key,name,SUM({rc}),SUM({tc}) FROM daily WHERE day=? AND kind!='app' "
            f"GROUP BY kind,key,name ORDER BY SUM({rc})+SUM({tc}) DESC LIMIT 12", (today,)).fetchall()
    conn.close()

    with lock:
        irx, itx = state["iface_live_map"].get(sel, state["iface_live"])
        live = dict(state["live"])
        live_lan = dict(state["live_lan"])
        ents = list(state["entities"])
        started = state["started"]

    # 实时速率按 scope
    if scope == "all":
        lrx, ltx = irx, itx
    elif scope == "lan":
        lrx = sum(v[0] for v in live_lan.values())
        ltx = sum(v[1] for v in live_lan.values())
    else:   # wan
        lrx = sum(live.get(k, (0.0, 0.0))[0] - live_lan.get(k, (0.0, 0.0))[0]
                  for k in live if not k.startswith("app:"))
        ltx = sum(live.get(k, (0.0, 0.0))[1] - live_lan.get(k, (0.0, 0.0))[1]
                  for k in live if not k.startswith("app:"))

    top_live = []
    for e in ents:
        key = e["key"]
        if scope == "all":
            lr, lt = live.get(key, (0, 0))
        elif scope == "lan":
            lr, lt = live_lan.get(key, (0, 0))
        else:
            lr = live.get(key, (0, 0))[0] - live_lan.get(key, (0, 0))[0]
            lt = live.get(key, (0, 0))[1] - live_lan.get(key, (0, 0))[1]
        if lr or lt:
            top_live.append({"kind": e["kind"], "key": key,
                             "name": zh_name(e["name"]), "raw": e["name"],
                             "rx": round(lr), "tx": round(lt)})
    top_live.sort(key=lambda x: x["rx"] + x["tx"], reverse=True)

    # 让「实时占用」与环形图/曲线在数学上闭合。
    # 差额来自没有被 cgroup 归因的流量：docker bridge 之间的转发、宿主机自身
    # 转发（NAT/代理）、loopback 等。过去这部分直接消失，用户只看到两边差一截，
    # 很容易判断成「统计坏了」。这里显式补一行「其他」，差额再大也解释得清。
    ent_rx = sum(x["rx"] for x in top_live)
    ent_tx = sum(x["tx"] for x in top_live)
    gap_rx = round(lrx) - ent_rx
    gap_tx = round(ltx) - ent_tx
    if gap_rx > 8192 or gap_tx > 8192:
        top_live = top_live[:11] + [{
            "kind": "other", "key": "", "name": "其他（网桥 / 转发）",
            "rx": max(0, gap_rx), "tx": max(0, gap_tx),
        }]

    nh = []
    if scope == "all":
        with lock:
            for k, (r, t) in state["nethogs_live"].items():
                if r or t:
                    nh.append({"name": zh_name(k), "raw": k, "key": "app:" + k,
                               "rx": round(r), "tx": round(t)})
        nh.sort(key=lambda x: x["rx"] + x["tx"], reverse=True)

    return jsonify({
        "today": stats["today"],
        "yesterday": stats["yesterday"],
        "week": stats["week"],
        "month": stats["month"],
        "total": stats["total"],
        "split": split,
        "live": {"rx": round(lrx), "tx": round(ltx)},
        "today_top": fmt_rows(tops),
        "live_top": top_live[:12],
        "apps_live": nh[:12],
        "uptime": int(time.time()) - started,
        "iface": sel,
        "default_iface": IFACE,
        "scope": scope,
        # 降级状态：容器发现不可用时前端要明确提示，避免数字悄悄少算
        "degraded": {
            "containers": not DOCKER_HEALTH["ok"],
            "since": DOCKER_HEALTH["since"],
        },
    })


@app.route("/api/interfaces")
def api_interfaces():
    """可选的物理网口 + 当前速率"""
    with lock:
        live = dict(state["iface_live_map"])
    items = []
    for it in list_ifaces():
        r, t = live.get(it["name"], (0.0, 0.0))
        it["live"] = {"rx": round(r), "tx": round(t)}
        it["default"] = it["name"] == IFACE
        items.append(it)
    return jsonify({"items": items, "default": IFACE})


@app.route("/api/series")
def api_series():
    """网口/全量时序：任意 [span] 秒窗口，bucket 秒聚合，返回字节/秒。

    scope=all 用网卡 iface_samples（1 秒粒度）；scope=lan/wan 用其 lan_rx/lan_tx 列拆分（同网卡口径）。
    span 最小 1 秒，最大 24 小时。
    """
    iface = request.args.get("iface") or IFACE
    scope = scope_arg()
    try:
        span = int(float(request.args.get("span", 600)))
    except ValueError:
        span = 600
    span = max(1, min(span, 86400))

    now = int(time.time())
    try:
        end = int(float(request.args.get("end") or now))
    except ValueError:
        end = now
    end = min(end, now)
    start = end - span

    # 最多返回约 700 个点，跨度越大桶越大
    bucket = max(1, span // 700)

    conn = db()
    pts = []
    if scope == "lan":
        col_rx, col_tx = "lan_rx", "lan_tx"
    elif scope == "wan":
        col_rx, col_tx = "rx-lan_rx", "tx-lan_tx"
    else:
        col_rx, col_tx = "rx", "tx"
    rows = conn.execute(
        f"SELECT CAST(ts / ? AS INTEGER) * ? AS b, SUM({col_rx}), SUM({col_tx}), COUNT(*) "
        f"FROM iface_samples WHERE iface=? AND ts>=? AND ts<=? "
        f"GROUP BY b ORDER BY b",
        (bucket, bucket, iface, start, end)).fetchall()
    for b, rx, tx, n in rows:
        d = max(1, n)
        pts.append([int(b), round((rx or 0) / d, 1), round((tx or 0) / d, 1)])
    conn.close()

    return jsonify({
        "iface": iface, "span": span, "bucket": bucket,
        "start": start, "end": end, "now": now, "points": pts, "scope": scope,
    })


@app.route("/api/days")
def api_days():
    try:
        n = min(max(1, int(request.args.get("n", 60))), 400)
    except (ValueError, TypeError):
        n = 60
    scope = scope_arg()
    conn = db()
    if scope == "lan":
        rows = conn.execute(
            "SELECT day,lan_rx,lan_tx FROM iface_daily ORDER BY day DESC LIMIT ?", (n,)).fetchall()
    elif scope == "wan":
        rows = conn.execute(
            "SELECT day,rx-lan_rx,tx-lan_tx FROM iface_daily ORDER BY day DESC LIMIT ?", (n,)).fetchall()
    else:
        rows = conn.execute(
            "SELECT day,rx,tx FROM iface_daily ORDER BY day DESC LIMIT ?", (n,)).fetchall()
    conn.close()
    return jsonify([{"day": r[0], "rx": r[1], "tx": r[2]} for r in rows])


# 每日详情缓存：历史日期的聚合结果不会再变，命中后直接返回，
# 切日期不再等数据库；今天还在长，给 20 秒过期。key=(day, scope, iface)。
_DAY_CACHE = {}
_DAY_CACHE_LOCK = threading.Lock()
_DAY_CACHE_TTL_TODAY = 20


@app.route("/api/day/<day>")
def api_day(day):
    # 校验日期，非法输入返回 400 而不是抛 500
    try:
        day_dt = datetime.datetime.fromisoformat(day)
    except (ValueError, TypeError):
        return jsonify({"error": "日期格式无效，应为 YYYY-MM-DD"}), 400
    scope = scope_arg()
    iface = (request.args.get("iface") or IFACE).strip()
    today = time.strftime("%Y-%m-%d")
    ck = (day, scope, iface)
    now = time.time()
    with _DAY_CACHE_LOCK:
        hit = _DAY_CACHE.get(ck)
        if hit is not None and (hit[1] == 0 or now < hit[1]):
            return jsonify(hit[0])
    conn = db()
    day_ts = int(day_dt.timestamp())
    if scope == "lan":
        col_rx, col_tx = "lan_rx", "lan_tx"
    elif scope == "wan":
        col_rx, col_tx = "rx-lan_rx", "tx-lan_tx"
    else:
        col_rx, col_tx = "rx", "tx"
    if iface == IFACE:
        tot = conn.execute(
            f"SELECT {col_rx},{col_tx} FROM iface_daily WHERE day=?", (day,)).fetchone() or (0, 0)
    else:
        # iface_daily 只存默认网口，切到其它网口时按 iface_samples 汇总当日
        t = conn.execute(
            f"SELECT SUM({col_rx}),SUM({col_tx}) FROM iface_samples "
            f"WHERE iface=? AND ts>=? AND ts<?", (iface, day_ts, day_ts + 86400)).fetchone()
        tot = (t[0] or 0, t[1] or 0) if t else (0, 0)
    hours = conn.execute(
        f"SELECT CAST(ts/3600 AS INTEGER)*3600 AS h, SUM({col_rx}), SUM({col_tx}) "
        f"FROM iface_samples WHERE iface=? AND ts>=? AND ts<? "
        f"GROUP BY h ORDER BY h", (iface, day_ts, day_ts + 86400)).fetchall()

    if scope == "all":
        rows = conn.execute(
            "SELECT kind,key,name,SUM(rx),SUM(tx),"
            "SUM(CASE WHEN lan_rx>=0 THEN lan_rx ELSE 0 END),"
            "SUM(CASE WHEN lan_tx>=0 THEN lan_tx ELSE 0 END) "
            "FROM daily WHERE day=? "
            "GROUP BY kind,key,name ORDER BY SUM(rx)+SUM(tx) DESC", (day,)).fetchall()
    else:
        rc, tc = scope_cols(scope)
        rows = conn.execute(
            f"SELECT kind,key,name,SUM({rc}),SUM({tc}),"
            "SUM(CASE WHEN lan_rx>=0 THEN lan_rx ELSE 0 END),"
            "SUM(CASE WHEN lan_tx>=0 THEN lan_tx ELSE 0 END) "
            "FROM daily WHERE day=? AND kind!='app' "
            f"GROUP BY kind,key,name ORDER BY SUM({rc})+SUM({tc}) DESC", (day,)).fetchall()
    conn.close()

    base = day_ts
    hmap = {int((h[0] - base) // 3600): (h[1], h[2]) for h in hours}
    series = [{"h": i, "rx": hmap.get(i, (0, 0))[0], "tx": hmap.get(i, (0, 0))[1]}
              for i in range(24)]
    payload = {"day": day, "iface": iface, "rx": tot[0], "tx": tot[1],
               "hours": series, "items": fmt_rows(rows)}
    with _DAY_CACHE_LOCK:
        if len(_DAY_CACHE) >= 400:
            _DAY_CACHE.clear()
        _DAY_CACHE[ck] = (payload, 0 if day < today else now + _DAY_CACHE_TTL_TODAY)
    return jsonify(payload)


@app.route("/api/version")
def api_version():
    # 每次现算：只覆盖静态文件（不重启容器）也会自动升一个补丁号，
    # 角标上的版本与时间始终等于「最新部署」
    ver, ts = current_version()
    with lock:
        up = int(time.time()) - state["started"]
    return jsonify({"version": ver,
                    "build": ts,
                    "build_text": time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)),
                    "uptime": up})


@app.route("/api/health")
def api_health():
    ver, ts = current_version()
    with lock:
        return jsonify({"version": ver,
                        "build": ts,
                        "entities": len(state["entities"]),
                        "last_ts": state["last_ts"],
                        "uptime": int(time.time()) - state["started"]})


# ─────────────────────────── 启动 ───────────────────────────
if __name__ == "__main__":
    tune_malloc()          # 必须先于任何线程创建，才能约束 glibc arena 数量
    init_db()
    start_workers()
    # 启动期对象（模块、常量、Flask 路由）冻结进永久代：
    # 让 GC 不必反复扫描它们，减少循环垃圾回收的 CPU 与内存抖动
    gc.collect()
    gc.freeze()
    print(f"[netflow] 启动，监听 :{PORT}，接口 {IFACE}", flush=True)
    ver, ts = current_version()
    print(f"[netflow] v{ver} 生效 {time.strftime('%Y-%m-%d %H:%M', time.localtime(ts))}", flush=True)
    app.run(host="0.0.0.0", port=PORT, threaded=True)
