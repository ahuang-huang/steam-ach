#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
steam_ach.py —— Steam 成就直通工具

通过 Steamworks 官方 ISteamUserStats 接口（steam_api64.dll 的 flat API），
在不启动游戏的情况下 解锁 / 锁定 / 重置 指定游戏的成就。

用法示例
--------
    python steam_ach.py Balatro                      # 交互模式：列出成就后按提示操作
    python steam_ach.py Balatro --list               # 只列出成就
    python steam_ach.py Balatro --unlock "反物质"     # 按显示名或 API 名解锁
    python steam_ach.py Balatro --unlock ACH_A ACH_B # 一次解锁多个
    python steam_ach.py 2379780 --unlock "#3"        # 用 AppID + 列表序号
    python steam_ach.py Balatro --unlock-all --yes   # 全成就（跳过确认）
    python steam_ach.py Balatro --lock "反物质"       # 反向：取消成就
    python steam_ach.py --games                      # 查看已安装游戏及其 AppID
    python steam_ach.py --search 只狼                 # 商店搜索游戏 → 拿 AppID

运行前提
--------
  1. Windows 10/11，64 位 Python 3.9+
  2. Steam 客户端已启动并登录
  3. 你的账号拥有该游戏，且该游戏至少启动过一次（否则 Steam 上没有成就数据）
  4. 尽量先关闭游戏本体，避免游戏自己的存档把状态覆盖回去
"""

from __future__ import annotations

import argparse
import ctypes
import difflib
import glob
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

APP_TITLE = "steam_ach"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) steam_ach/1.0"

# ----------------------------------------------------------------------------
# 控制台输出辅助
# ----------------------------------------------------------------------------

_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _ansi(code: str, text: str) -> str:
    if not _COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def green(t: str) -> str:
    return _ansi("32", t)


def red(t: str) -> str:
    return _ansi("31", t)


def yellow(t: str) -> str:
    return _ansi("33", t)


def cyan(t: str) -> str:
    return _ansi("36", t)


def bold(t: str) -> str:
    return _ansi("1", t)


def setup_console() -> None:
    """让中文在 Windows 控制台里正常显示 —— 但绝不碰代码页。

    chcp 65001 / SetConsoleCP(65001) 会让一部分中文 Windows 的键盘输入直接失灵
    （敲键盘毫无反应），这是本工具最早"无法输入"的元凶。
    实际上 Python 3.6+ 在控制台上走 WriteConsoleW，本来就是宽字符，
    控制台是 cp936 也能正常显示中文；只有输出被重定向时才需要统一成 UTF-8。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    # 顺便打开终端的 VT 转义支持；打不开就别用颜色，免得输出一堆乱码
    global _COLOR
    if _COLOR and sys.platform == "win32":
        try:
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)) \
                    or not kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                _COLOR = False
        except Exception:
            _COLOR = False


def dwidth(text: str) -> int:
    """东亚全角字符按 2 列计算，用于表格对齐。"""
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - dwidth(text))


def clip(text: str, width: int) -> str:
    if dwidth(text) <= width:
        return text
    out, used = [], 0
    for ch in text:
        w = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if used + w > width - 1:
            break
        out.append(ch)
        used += w
    return "".join(out) + "…"


def info(msg: str) -> None:
    print(f"{cyan('•')} {msg}")


def ok(msg: str) -> None:
    print(f"{green('✔')} {msg}")


def warn(msg: str) -> None:
    print(f"{yellow('!')} {msg}")


def fail(msg: str) -> None:
    print(f"{red('✘')} {msg}", file=sys.stderr)


# ----------------------------------------------------------------------------
# PE 文件小工具：判断位数、读取导出表（用于挑选可用的 steam_api64.dll）
# ----------------------------------------------------------------------------

def pe_machine_bits(path: str) -> int | None:
    """返回 64 / 32 / None。"""
    try:
        with open(path, "rb") as f:
            head = f.read(0x40)
            if len(head) < 0x40 or head[:2] != b"MZ":
                return None
            e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
            f.seek(e_lfanew)
            sig = f.read(6)
            if len(sig) < 6 or sig[:4] != b"PE\0\0":
                return None
            machine = struct.unpack_from("<H", sig, 4)[0]
    except OSError:
        return None
    return {0x8664: 64, 0x14C: 32, 0xAA64: 64}.get(machine)


def pe_exports(path: str) -> set[str]:
    """解析 PE 导出表，失败时返回空集合。"""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return set()
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return set()
        n_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        dd = opt + (112 if magic == 0x20B else 96)
        export_rva = struct.unpack_from("<I", data, dd)[0]
        if not export_rva:
            return set()

        sections = []
        sec_off = opt + opt_size
        for i in range(n_sections):
            base = sec_off + i * 40
            vsize = struct.unpack_from("<I", data, base + 8)[0]
            vaddr = struct.unpack_from("<I", data, base + 12)[0]
            raw = struct.unpack_from("<I", data, base + 20)[0]
            sections.append((vaddr, vsize, raw))

        def rva_to_off(rva: int) -> int | None:
            for vaddr, vsize, raw in sections:
                if vaddr <= rva < vaddr + max(vsize, 1):
                    return rva - vaddr + raw
            return None

        exp_off = rva_to_off(export_rva)
        if exp_off is None:
            return set()
        n_names = struct.unpack_from("<I", data, exp_off + 24)[0]
        addr_names = struct.unpack_from("<I", data, exp_off + 32)[0]
        names_off = rva_to_off(addr_names)
        if names_off is None:
            return set()
        out = set()
        for i in range(min(n_names, 20000)):
            rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
            off = rva_to_off(rva)
            if off is None:
                continue
            end = data.find(b"\0", off)
            if end < 0:
                continue
            out.add(data[off:end].decode("latin-1"))
        return out
    except Exception:
        return set()


# ----------------------------------------------------------------------------
# Steam 安装路径 / 库目录 / 本地游戏清单
# ----------------------------------------------------------------------------

def steam_path_from_registry() -> str | None:
    try:
        import winreg
    except ImportError:
        return None
    candidates = [
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
    ]
    for root, key, value in candidates:
        try:
            with winreg.OpenKey(root, key) as k:
                v, _ = winreg.QueryValueEx(k, value)
            if v and os.path.isdir(v):
                return os.path.normpath(v)
        except OSError:
            continue
    return None


def library_folders(steam_path: str | None) -> list[str]:
    """解析 libraryfolders.vdf，返回所有库根目录（大小写去重）。"""
    libs: list[str] = []
    seen: set[str] = set()

    def add(path: str) -> None:
        path = os.path.normpath(path)
        key = os.path.normcase(path)
        if key not in seen and os.path.isdir(path):
            seen.add(key)
            libs.append(path)

    if steam_path:
        add(steam_path)
        vdf = os.path.join(steam_path, "steamapps", "libraryfolders.vdf")
        try:
            with open(vdf, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            for m in re.finditer(r'"path"\s*"([^"]+)"', text):
                add(m.group(1).replace("\\\\", "\\"))
        except OSError:
            pass
    return libs


def installed_games(steam_path: str | None) -> list[dict]:
    games = []
    for lib in library_folders(steam_path):
        for acf in glob.glob(os.path.join(lib, "steamapps", "appmanifest_*.acf")):
            try:
                with open(acf, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            appid = re.search(r'"appid"\s*"(\d+)"', text)
            name = re.search(r'"name"\s*"([^"]*)"', text)
            if not appid:
                continue
            games.append({
                "appid": int(appid.group(1)),
                "name": (name.group(1) if name else os.path.basename(acf)),
                "library": lib,
            })
    games.sort(key=lambda g: g["name"].lower())
    return games


# ----------------------------------------------------------------------------
# 离线 AppID 索引：解析 Steam 客户端缓存 appcache/appinfo.vdf（v29 / Binary KV）
# ----------------------------------------------------------------------------

APPINFO_V29 = 0x07564429


def _appinfo_strings(data: bytes, offset: int) -> list[str]:
    count = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    table = []
    for _ in range(min(count, 500000)):
        end = data.index(b"\0", offset)
        table.append(data[offset:end].decode("utf-8", "replace"))
        offset = end + 1
    return table


def _appinfo_kv(data: bytes, pos: int, end: int, table: list[str]) -> tuple[dict, int]:
    node: dict = {}
    while pos < end:
        kind = data[pos]
        pos += 1
        if kind == 0x08:                     # 字典结束
            return node, pos
        key_idx = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        key = table[key_idx] if key_idx < len(table) else f"?{key_idx}"
        if kind == 0x00:                     # 嵌套字典
            value, pos = _appinfo_kv(data, pos, end, table)
        elif kind == 0x01:                   # 字符串
            stop = data.index(b"\0", pos, end)
            value = data[pos:stop].decode("utf-8", "replace")
            pos = stop + 1
        elif kind in (0x02, 0x04, 0x06):     # int32 / pointer / color
            value = struct.unpack_from("<i", data, pos)[0]
            pos += 4
        elif kind == 0x03:                   # float
            value = struct.unpack_from("<f", data, pos)[0]
            pos += 4
        elif kind == 0x07:                   # uint64
            value = struct.unpack_from("<Q", data, pos)[0]
            pos += 8
        elif kind == 0x05:                   # UTF-16 字符串
            stop = pos
            while stop + 1 < end and not (data[stop] == 0 and data[stop + 1] == 0):
                stop += 2
            value = data[pos:stop].decode("utf-16-le", "replace")
            pos = stop + 2
        else:
            raise ValueError(f"unknown kv type {kind:#x}")
        node[key] = value
    raise ValueError("unterminated kv")


def parse_appinfo(vdf_path: str) -> dict[int, dict]:
    """返回 {AppID: {"name": 英文名, "zh": 简体中文名, "zh_tw": 繁体中文名}}。"""
    try:
        with open(vdf_path, "rb") as f:
            data = f.read()
        magic, _universe = struct.unpack_from("<II", data, 0)
        if magic != APPINFO_V29:
            return {}
        table = _appinfo_strings(data, struct.unpack_from("<Q", data, 8)[0])
        apps: dict[int, dict] = {}
        pos = 0x10
        while pos + 8 <= len(data):
            appid, size = struct.unpack_from("<II", data, pos)
            if appid == 0:
                break
            payload = data[pos + 8:pos + 8 + size]
            pos += 8 + size
            if len(payload) < 32:
                continue
            root = None
            search = 16
            while search <= 80:
                marker = payload.find(b"\x00\x00\x00\x00\x00", search)
                if marker < 0 or marker > 80:
                    break
                try:
                    node, used = _appinfo_kv(payload, marker, len(payload), table)
                except Exception:
                    node, used = None, -1
                info = node.get("appinfo") if isinstance(node, dict) else None
                if used == len(payload) and isinstance(info, dict) and info.get("appid") == appid:
                    root = info
                    break
                search = marker + 1
            if not root:
                continue
            common = root.get("common") or {}
            name = common.get("name")
            if not name or not isinstance(name, str):
                continue
            loc = common.get("name_localized")
            loc = loc if isinstance(loc, dict) else {}
            apps[appid] = {
                "name": name,
                "zh": loc.get("schinese") if isinstance(loc.get("schinese"), str) else None,
                "zh_tw": loc.get("tchinese") if isinstance(loc.get("tchinese"), str) else None,
            }
        return apps
    except (OSError, struct.error, ValueError):
        return {}


def app_index(steam_path: str | None) -> dict[int, dict]:
    """带磁盘缓存的离线游戏索引（AppID → 中英文名）。"""
    if not steam_path:
        return {}
    vdf = os.path.join(steam_path, "appcache", "appinfo.vdf")
    if not os.path.isfile(vdf):
        return {}
    try:
        st = os.stat(vdf)
    except OSError:
        return {}

    cache_dir = os.path.join(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir(), "steam_ach")
    cache_path = os.path.join(cache_dir, "appinfo_index_v2.json")
    try:
        with open(cache_path, "r", encoding="utf-8") as f:
            cached = json.load(f)
        if (cached.get("v") == 2 and cached.get("size") == st.st_size
                and cached.get("mtime") == int(st.st_mtime)):
            return {int(k): v for k, v in cached.get("apps", {}).items()}
    except (OSError, ValueError, TypeError, KeyError):
        pass

    apps = parse_appinfo(vdf)
    try:
        os.makedirs(cache_dir, exist_ok=True)
        with open(cache_path, "w", encoding="utf-8") as f:
            json.dump({"v": 2, "size": st.st_size, "mtime": int(st.st_mtime),
                       "apps": {str(k): v for k, v in apps.items()}}, f, ensure_ascii=False)
    except OSError:
        pass
    return apps


_ALL_GAMES_CACHE: dict[str, list[dict]] = {}


def all_games(steam_path: str | None) -> list[dict]:
    """已安装游戏 + Steam 本地缓存里的全部游戏，按 AppID 合并，带中英文名。"""
    key = steam_path or ""
    if key in _ALL_GAMES_CACHE:
        return _ALL_GAMES_CACHE[key]
    merged: dict[int, dict] = {}
    for g in installed_games(steam_path):
        merged[g["appid"]] = {"appid": g["appid"], "name": g["name"],
                              "zh": None, "library": g["library"]}
    for appid, info in app_index(steam_path).items():
        cur = merged.setdefault(appid, {"appid": appid, "name": "", "zh": None})
        if not cur.get("name"):
            cur["name"] = info.get("name") or ""
        if not cur.get("zh"):
            cur["zh"] = info.get("zh")
    games = list(merged.values())
    games.sort(key=lambda g: (not g.get("library"),
                              (g.get("zh") or g.get("name") or "").lower()))
    _ALL_GAMES_CACHE[key] = games
    return games


# ----------------------------------------------------------------------------
# 成就中文名：解析 Steam 本地 schema 缓存 appcache/stats/UserGameStatsSchema_<appid>.bin
# ----------------------------------------------------------------------------

_SCHEMA_CACHE: dict[str, dict] = {}


def _kv_cstr(data: bytes, pos: int, end: int) -> tuple[dict, int]:
    """经典 Binary KV：键是 C 字符串。"""
    node: dict = {}
    while pos < end:
        kind = data[pos]
        pos += 1
        if kind == 0x08:
            return node, pos
        stop = data.index(b"\0", pos, end)
        key = data[pos:stop].decode("utf-8", "replace")
        pos = stop + 1
        if kind == 0x00:
            value, pos = _kv_cstr(data, pos, end)
        elif kind == 0x01:
            stop = data.index(b"\0", pos, end)
            value = data[pos:stop].decode("utf-8", "replace")
            pos = stop + 1
        elif kind in (0x02, 0x04, 0x06):
            value = struct.unpack_from("<i", data, pos)[0]
            pos += 4
        elif kind == 0x03:
            value = struct.unpack_from("<f", data, pos)[0]
            pos += 4
        elif kind == 0x07:
            value = struct.unpack_from("<Q", data, pos)[0]
            pos += 8
        elif kind == 0x05:
            stop = pos
            while stop + 1 < end and not (data[stop] == 0 and data[stop + 1] == 0):
                stop += 2
            value = data[pos:stop].decode("utf-16-le", "replace")
            pos = stop + 2
        else:
            raise ValueError(f"unknown kv type {kind:#x}")
        node[key] = value
    raise ValueError("unterminated kv")


def _collect_schema_names(node, out: dict) -> None:
    if isinstance(node, dict):
        display = node.get("display")
        api = node.get("name")
        if isinstance(display, dict) and isinstance(api, str):
            names = display.get("name") or {}
            descs = display.get("desc") or {}
            if isinstance(names, dict) and names and api not in out:
                zh = names.get("schinese")
                out[api] = {
                    "zh": zh if isinstance(zh, str) else None,
                    "zh_tw": names.get("tchinese") if isinstance(names.get("tchinese"), str) else None,
                    "en": names.get("english") if isinstance(names.get("english"), str) else None,
                    "desc_zh": (descs.get("schinese") if isinstance(descs, dict) else None),
                    "desc": (descs.get("english") if isinstance(descs, dict) else None),
                }
        for value in node.values():
            _collect_schema_names(value, out)


def schema_names(steam_path: str | None, appid: int) -> dict[str, dict]:
    """读出某个游戏成就的多语言名字；没有缓存文件就返回空字典。"""
    if not steam_path:
        return {}
    path = os.path.join(steam_path, "appcache", "stats", f"UserGameStatsSchema_{appid}.bin")
    if path in _SCHEMA_CACHE:
        return _SCHEMA_CACHE[path]
    result: dict[str, dict] = {}
    try:
        with open(path, "rb") as f:
            data = f.read()
        root = None
        for start in (0, 4, 8):
            if start >= len(data):
                break
            try:
                node, _pos = _kv_cstr(data, start, len(data))
            except (ValueError, IndexError):
                continue
            if isinstance(node, dict) and node:
                root = node
                break
        if root:
            _collect_schema_names(root, result)
    except OSError:
        result = {}
    _SCHEMA_CACHE[path] = result
    return result



DLL_CACHE_NAME = "steam_ach_dll.txt"


def dll_cache_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), DLL_CACHE_NAME)


INIT_NAMES = ("SteamAPI_Init", "SteamAPI_InitSafe")   # 新版 SDK 有 Init，部分游戏自带的是 InitSafe


def dll_symbol_problem(path: str) -> str:
    """检查这个 DLL 缺什么关键导出。返回空串表示可用。"""
    try:
        dll = ctypes.WinDLL(path)
    except OSError as e:
        return f"加载失败（{e}）"
    if not any(hasattr(dll, n) for n in INIT_NAMES):
        return "缺 SteamAPI_Init / SteamAPI_InitSafe"
    for name in ("SteamAPI_Shutdown", "SteamAPI_RunCallbacks"):
        if not hasattr(dll, name):
            return f"缺 {name}"
    accessors = getattr(SteamStats, "STATS_ACCESSORS", ())
    if accessors and not any(hasattr(dll, name) for name in accessors):
        return "缺 ISteamUserStats 访问器"
    return ""


def dll_candidates(steam_path: str | None, explicit: str | None) -> list[tuple[str, str]]:
    """按优先级给出可用 DLL 列表 [(路径, 来源)]，已过滤 32 位与缺导出的。"""
    if struct.calcsize("P") * 8 != 64:
        raise SystemExit(
            "当前 Python 是 32 位的，无法加载 steam_api64.dll。\n"
            "请安装 64 位 Python（python.org 下载的默认就是 64 位）。"
        )

    raw: list[tuple[str, str]] = []
    if explicit:
        if not os.path.isfile(explicit):
            raise SystemExit(f"指定的 DLL 不存在：{explicit}")
        raw.append((os.path.abspath(explicit), "手动指定"))

    # 上次跑通的那一份，优先复用（避免每次都从一堆坏 DLL 里试）
    cached = dll_cache_path()
    if os.path.isfile(cached):
        try:
            with open(cached, "r", encoding="utf-8") as f:
                saved = f.read().strip()
            if saved and os.path.isfile(saved):
                raw.append((saved, "上次可用"))
        except OSError:
            pass

    # 打包成 exe 后 __file__ 指向临时解包目录，改用 exe 所在目录（缓存文件要留在用户手边）
    here = (os.path.dirname(os.path.abspath(sys.executable))
            if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__)))
    for base, label in ((here, "脚本目录"), (os.getcwd(), "当前目录")):
        p = os.path.join(base, "steam_api64.dll")
        if os.path.isfile(p):
            raw.append((p, label))
    if steam_path:
        for p in (os.path.join(steam_path, "steam_api64.dll"),
                  os.path.join(steam_path, "bin", "steam_api64.dll")):
            if os.path.isfile(p):
                raw.append((p, "Steam 根目录"))

    # 从游戏目录里借用一份（Steam 官方 SDK 的 steam_api64.dll，普遍可用）
    for lib in library_folders(steam_path):
        common = os.path.join(lib, "steamapps", "common")
        if not os.path.isdir(common):
            continue
        # 递归找：不同引擎把 steam_api64.dll 放在各种深度的子目录里（有的在 www/lib，
        # 有的在 xxx_Data/Plugins），固定层级会漏，所以按深度上限遍历。
        for dirpath, dirnames, filenames in os.walk(common):
            depth = dirpath[len(common):].count(os.sep)
            if depth >= 6:
                dirnames[:] = []
                continue
            for fn in filenames:
                if fn.lower() == "steam_api64.dll":
                    raw.append((os.path.join(dirpath, fn), "游戏目录"))

    seen: set[str] = set()
    good: list[tuple[str, str]] = []
    rejected: list[str] = []
    for path, label in raw:
        key = os.path.normcase(os.path.abspath(path))
        if key in seen:
            continue
        seen.add(key)
        if pe_machine_bits(path) != 64:
            continue
        problem = dll_symbol_problem(path)
        if problem:
            rejected.append(f"{path} → {problem}")
            continue
        good.append((os.path.abspath(path), label))

    if explicit and was_rejected(explicit, good):
        raise SystemExit(
            "你指定的 DLL 用不了：\n  " + (rejected[0] if rejected else "缺导出") + "\n"
            "换一个游戏的 steam_api64.dll 试试，或者去掉 --dll 让程序自动挑。"
        )
    if not good:
        detail = "\n".join("  · " + r for r in rejected[:5])
        raise SystemExit(
            "没有找到可用的 64 位 steam_api64.dll。\n"
            + (("试过但都不行：\n" + detail + "\n") if detail else "")
            + "解决办法：任选其一\n"
            "  1) 用 --dll 指定路径，例如某个游戏的 steam_api64.dll\n"
            "  2) 从 https://partner.steamgames.com/downloads/list 下载 Steamworks SDK，\n"
            "     把 redistributable_bin/win64/steam_api64.dll 放到脚本旁边"
        )
    return good


def was_rejected(explicit: str, good: list[tuple[str, str]]) -> bool:
    target = os.path.normcase(os.path.abspath(explicit))
    return all(os.path.normcase(p) != target for p, _ in good)


def remember_dll(path: str) -> None:
    try:
        with open(dll_cache_path(), "w", encoding="utf-8") as f:
            f.write(os.path.abspath(path))
    except OSError:
        pass


def find_steam_api_dll(steam_path: str | None, explicit: str | None) -> tuple[str, str]:
    """找出一个可用的 64 位 steam_api64.dll，返回 (路径, 来源说明)。"""
    return dll_candidates(steam_path, explicit)[0]


# ----------------------------------------------------------------------------
# 游戏名 → AppID
# ----------------------------------------------------------------------------

def _http_json(url: str, timeout: float = 12.0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def search_store(term: str) -> list[dict]:
    """商店/社区搜索游戏，返回 [{appid, name}]。"""
    results: list[dict] = []
    try:
        url = "https://steamcommunity.com/actions/SearchApps/" + urllib.parse.quote(term)
        for item in _http_json(url):
            try:
                results.append({"appid": int(item["appid"]), "name": item["name"]})
            except (KeyError, ValueError, TypeError):
                continue
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        pass

    if not results:
        try:
            url = ("https://store.steampowered.com/api/storesearch/?term="
                   + urllib.parse.quote(term) + "&l=schinese&cc=CN")
            for item in _http_json(url).get("items", []):
                if item.get("type") == "app":
                    results.append({"appid": int(item["id"]), "name": item["name"]})
        except (urllib.error.URLError, ValueError, TimeoutError, OSError, KeyError):
            pass

    seen, uniq = set(), []
    for r in results:
        if r["appid"] not in seen:
            seen.add(r["appid"])
            uniq.append(r)
    return uniq


def _norm(text: str) -> str:
    text = re.sub(r"[™®©:：\-–—'’\"“”!！?？,，.。·\s]+", "", text.lower())
    return text


def _game_texts(game: dict) -> list[str]:
    return [t for t in (game.get("name"), game.get("zh"), game.get("zh_tw")) if t]


def game_label(game: dict) -> str:
    """优先中文名，没有就英文名。"""
    return game.get("zh") or game.get("name") or f"AppID {game.get('appid')}"


def local_game_match(term: str, games: list[dict]) -> list[dict]:
    q = _norm(term)
    if not q:
        return []
    exact = [g for g in games if any(_norm(t) == q for t in _game_texts(g))]
    if exact:
        return exact
    part = [g for g in games if any(q in _norm(t) for t in _game_texts(g))]
    if part:
        return part
    scored = []
    for g in games:
        ratio = max((difflib.SequenceMatcher(None, q, _norm(t)).ratio()
                     for t in _game_texts(g)), default=0.0)
        if ratio >= 0.6:
            scored.append((ratio, g))
    scored.sort(key=lambda x: -x[0])
    return [g for _, g in scored]


def stdin_note() -> str:
    """读不到输入时，给一句准确的原因。"""
    if sys.stdin is None:
        return "标准输入被关闭了"
    try:
        tty = sys.stdin.isatty()
    except Exception as exc:
        return f"标准输入句柄不可用（{exc.__class__.__name__}）"
    if not tty:
        return "标准输入不是终端（多半是在 IDE 的输出窗口里运行，或用了 < 重定向）"
    return "标准输入是终端，但没读到数据（可能被别的程序占用）"


def read_line(prompt: str) -> str | None:
    """读一行输入。终端走 input()（Windows 下是宽字符，中文没问题）；
    管道输入时按字节读，UTF-8 / GBK 自动识别，避免中文变乱码。"""
    if sys.stdin is None:
        return None
    if sys.stdin.isatty():
        try:
            return input(prompt)
        except (EOFError, KeyboardInterrupt):
            print()
            return None
    sys.stdout.write(prompt)
    sys.stdout.flush()
    try:
        raw = sys.stdin.buffer.readline()
    except (AttributeError, OSError):
        return None
    if not raw:
        return None
    text = raw.decode("utf-8-sig", errors="replace").strip()   # utf-8-sig 顺手去掉 BOM
    if "\ufffd" in text:
        for encoding in ("gbk", "big5"):
            try:
                text = raw.decode(encoding).strip()
                break
            except UnicodeDecodeError:
                continue
    return text


def make_choice(prompt: str, items: list[dict], label_key: str = "name") -> dict | None:
    print()
    for i, item in enumerate(items, 1):
        label = game_label(item) if label_key == "name" else item[label_key]
        alt = ""
        if label_key == "name" and item.get("zh") and item.get("name") and item["zh"] != item["name"]:
            alt = f"  {yellow('|')} {item['name']}"
        extra = f"  {yellow('已安装')}" if "library" in item else ""
        print(f"  {i:>2}. {label}{alt}  {cyan('[' + str(item['appid']) + ']')}{extra}")
    print()
    while True:
        raw = read_line(f"{prompt}（回车取消）: ")
        if raw is None:
            print()
            return None
        raw = raw.strip()
        if not raw:
            return None
        if raw.isdigit() and 1 <= int(raw) <= len(items):
            return items[int(raw) - 1]


# ----------------------------------------------------------------------------
# 游戏中文名 → 英文名别名表
#
# Steam 本地缓存里只有一部分游戏带中文名，所以这里内置常见游戏的中文名；
# 认不出来的中文名会让你从已安装列表里选一次，选完自动记到「游戏别名.json」。
# ----------------------------------------------------------------------------

ALIAS_FILE = "游戏别名.json"

BUILTIN_ALIASES: dict[str, str] = {
    "星露谷物语": "Stardew Valley",
    "星露谷": "Stardew Valley",
    "哈迪斯": "Hades",
    "哈迪斯2": "Hades II",
    "饥荒": "Don't Starve",
    "饥荒联机版": "Don't Starve Together",
    "泰拉瑞亚": "Terraria",
    "空洞骑士": "Hollow Knight",
    "空洞骑士丝之歌": "Hollow Knight: Silksong",
    "死亡细胞": "Dead Cells",
    "黑神话悟空": "Black Myth: Wukong",
    "艾尔登法环": "ELDEN RING",
    "只狼": "Sekiro: Shadows Die Twice",
    "黑暗之魂3": "DARK SOULS III",
    "赛博朋克2077": "Cyberpunk 2077",
    "巫师3": "The Witcher 3: Wild Hunt",
    "荒野大镖客2": "Red Dead Redemption 2",
    "侠盗猎车手5": "Grand Theft Auto V",
    "文明6": "Sid Meier's Civilization VI",
    "环世界": "RimWorld",
    "深海迷航": "Subnautica",
    "双人成行": "It Takes Two",
    "胡闹厨房2": "Overcooked! 2",
    "求生之路2": "Left 4 Dead 2",
    "传送门2": "Portal 2",
    "半条命2": "Half-Life 2",
    "我的世界": "Minecraft",
    "太吾绘卷": "The Scroll of Taiwu",
    "鬼谷八荒": "Tale of Immortal",
    "戴森球计划": "Dyson Sphere Program",
    "永劫无间": "NARAKA: BLADEPOINT",
    "暗黑破坏神4": "Diablo IV",
    "命运2": "Destiny 2",
    "绝地求生": "PUBG: BATTLEGROUNDS",
    "反恐精英2": "Counter-Strike 2",
    "刀塔2": "Dota 2",
    "彩虹六号": "Tom Clancy's Rainbow Six Siege",
    "极限竞速地平线5": "Forza Horizon 5",
    "死亡搁浅": "DEATH STRANDING",
    "战神": "God of War",
    "生化危机4": "Resident Evil 4",
    "怪物猎人世界": "Monster Hunter: World",
    "鬼泣5": "Devil May Cry 5",
    "仁王2": "Nioh 2",
    "尼尔机械纪元": "NieR:Automata",
    "女神异闻录5": "Persona 5 Royal",
    "如龙0": "Yakuza 0",
    "城市天际线": "Cities: Skylines",
    "群星": "Stellaris",
    "钢铁雄心4": "Hearts of Iron IV",
    "欧陆风云4": "Europa Universalis IV",
    "十字军之王3": "Crusader Kings III",
    "全面战争三国": "Total War: THREE KINGDOMS",
    "骑马与砍杀2": "Mount & Blade II: Bannerlord",
    "缺氧": "Oxygen Not Included",
    "异星工厂": "Factorio",
    "模拟人生4": "The Sims 4",
    "博德之门3": "Baldur's Gate 3",
    "神界原罪2": "Divinity: Original Sin 2",
    "森林": "The Forest",
    "森林之子": "Sons Of The Forest",
    "恐鬼症": "Phasmophobia",
    "致命公司": "Lethal Company",
    "幻兽帕鲁": "Palworld",
    "地狱潜者2": "HELLDIVERS 2",
    "无人深空": "No Man's Sky",
    "上古卷轴5": "The Elder Scrolls V: Skyrim",
    "辐射4": "Fallout 4",
    "以撒的结合": "The Binding of Isaac: Rebirth",
    "吸血鬼幸存者": "Vampire Survivors",
    "土豆兄弟": "Brotato",
    "小丑牌": "Balatro",
    "人类一败涂地": "Human: Fall Flat",
    "双点医院": "Two Point Hospital",
    "王国两位君主": "Kingdom Two Crowns",
    "火山女儿": "Volcano Princess",
    "逸剑风云决": "Wandering Sword",
    "奥日": "Ori and the Will of the Wisps",
    "微软飞行模拟": "Microsoft Flight Simulator",
    "微软模拟飞行": "Microsoft Flight Simulator",
}


def alias_file_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), ALIAS_FILE)


def load_aliases() -> dict[str, str]:
    data = dict(BUILTIN_ALIASES)
    try:
        with open(alias_file_path(), "r", encoding="utf-8") as f:
            user = json.load(f)
        if isinstance(user, dict):
            for k, v in user.items():
                if isinstance(k, str) and isinstance(v, str) and k.strip():
                    data[k.strip()] = v.strip()
    except (OSError, ValueError):
        pass
    return data


def save_alias(zh: str, en: str) -> None:
    path = alias_file_path()
    data: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            old = json.load(f)
        if isinstance(old, dict):
            data = {k: v for k, v in old.items()
                    if isinstance(k, str) and isinstance(v, str)}
    except (OSError, ValueError):
        pass
    data[zh.strip()] = en
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


def alias_lookup(game: str) -> str | None:
    aliases = load_aliases()
    name = game.strip()
    if name in aliases:
        return aliases[name]
    q = _norm(name)
    for key, value in aliases.items():
        if _norm(key) == q:
            return value
    partial = [v for k, v in aliases.items() if q and q in _norm(k)]
    if len({p for p in partial}) == 1:
        return partial[0]
    return None


def pick_from_library(steam_path: str | None, query: str) -> dict | None:
    """中文名认不出来时，让用户从已安装游戏里挑一个。"""
    games = [g for g in all_games(steam_path) if g.get("library")]
    if not games:
        return None
    warn(f"没认出「{query}」，从你已安装的游戏里选一个（下次直接记住）")
    return make_choice("请输入序号", games)


def _label_for(appid: int, steam_path: str | None) -> str:
    for g in all_games(steam_path):
        if g["appid"] == appid:
            return game_label(g)
    return f"AppID {appid}"


def resolve_appid(game: str | None, explicit: int | None,
                  steam_path: str | None, assume_yes: bool) -> tuple[int, str]:
    if explicit:
        return explicit, _label_for(explicit, steam_path)

    if not game:
        raise SystemExit("请指定游戏名或 AppID（见 --help）。")

    if game.isdigit():
        appid = int(game)
        return appid, _label_for(appid, steam_path)

    query = game.strip()

    # 1) 中文别名表（内置 + 学到的）
    alias = alias_lookup(query)
    if alias:
        if alias != query:
            info(f"「{query}」→ {alias}")
        game = alias
    else:
        game = query

    # 2) 本地索引（已安装 + Steam 缓存，含英/中文名）
    games = all_games(steam_path)
    matches = local_game_match(game, games)
    if len(matches) == 1:
        return matches[0]["appid"], game_label(matches[0])
    if len(matches) > 1:
        picked = matches[0] if assume_yes else make_choice(f"「{game}」匹配到多个游戏，请选择", matches)
        if not picked:
            raise SystemExit("已取消。")
        return picked["appid"], game_label(picked)

    # 3) 联网搜索
    info(f"本地索引里没有「{game}」，正在联网搜索 Steam 商店 …")
    results = search_store(game)
    if results:
        if len(results) == 1 or assume_yes:
            if alias is None and query != results[0]["name"]:
                save_alias(query, results[0]["name"])
            return results[0]["appid"], results[0]["name"]
        picked = make_choice(f"「{game}」的商店搜索结果，请选择", results)
        if not picked:
            raise SystemExit("已取消。")
        if alias is None and query != picked["name"]:
            save_alias(query, picked["name"])
        return picked["appid"], picked["name"]

    # 4) 还是认不出来：从已安装的游戏里手动选一次，然后记住
    picked = pick_from_library(steam_path, query)
    if picked:
        if query != picked["name"]:
            save_alias(query, picked["name"])
            info(f"已记住：「{query}」= {picked['name']}（写在 {ALIAS_FILE}）")
        return picked["appid"], game_label(picked)

    raise SystemExit(
        f"「{query}」不在 Steam 本地缓存里，联网也搜不到。\n"
        "  · 中文名只能匹配你库里 / Steam 缓存过的游戏（--games 可以看列表）\n"
        "  · 也可以直接给 AppID：python steam_ach.py <AppID> ..."
    )


# ----------------------------------------------------------------------------
# Steamworks 调用封装
# ----------------------------------------------------------------------------

class SteamError(RuntimeError):
    pass


class _mute_stderr:
    """临时把 fd 2 重定向到 NUL，用来盖掉 steam_api64.dll 自己的噪音日志。"""

    def __enter__(self) -> "_mute_stderr":
        self._saved = None
        try:
            sys.stdout.flush()
            sys.stderr.flush()
            self._saved = os.dup(2)
            fd = os.open(os.devnull, os.O_WRONLY)
            os.dup2(fd, 2)
            os.close(fd)
        except OSError:
            self._saved = None
        return self

    def __exit__(self, *exc) -> None:
        if self._saved is not None:
            try:
                os.dup2(self._saved, 2)
            except OSError:
                pass
            finally:
                os.close(self._saved)
                self._saved = None


class SteamStats:
    """加载 steam_api64.dll 并通过 flat API 操作 ISteamUserStats。"""

    #: 不同 SDK 版本访问器名字不同，按新→旧尝试
    STATS_ACCESSORS = (
        "SteamAPI_SteamUserStats_v013",
        "SteamAPI_SteamUserStats_v012",
        "SteamAPI_SteamUserStats_v011",
        "SteamAPI_SteamUserStats_v010",
    )

    def __init__(self, dll_path: str, appid: int):
        self.dll_path = dll_path
        self.appid = appid
        self.dll = None
        self.stats = None
        self._tmpdir: str | None = None
        self._old_cwd: str | None = None
        self._appid_path: str | None = None
        self._appid_backup: str | None = None
        self._workdir_created = False
        self._inited = False

    # -- 生命周期 ---------------------------------------------------------
    def __enter__(self) -> "SteamStats":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    def _write_appid_file(self, appid: int) -> str:
        """steam_appid.txt 必须放在工作目录里，返回值即要 chdir 过去的目录。

        依次尝试：临时目录下新建子目录 → 临时目录根 → 脚本目录 → 当前目录。
        某些受限环境（比如沙箱）不允许往新建目录里写文件，所以要逐级退让；
        写之前备份已存在的同名文件，退出时还原。
        """
        script_dir = os.path.dirname(os.path.abspath(__file__))
        attempts = [
            (tempfile.gettempdir(), True),
            (tempfile.gettempdir(), False),
            (script_dir, False),
            (os.getcwd(), False),
        ]
        last: Exception | None = None
        for base, use_subdir in attempts:
            try:
                workdir = tempfile.mkdtemp(prefix="steam_ach_", dir=base) if use_subdir else base
            except OSError as e:
                last = e
                continue
            path = os.path.join(workdir, "steam_appid.txt")
            try:
                backup = None
                if os.path.isfile(path):
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        backup = f.read()
                with open(path, "w", encoding="ascii") as f:
                    f.write(str(appid))
            except OSError as e:
                last = e
                if use_subdir:
                    shutil.rmtree(workdir, ignore_errors=True)
                continue
            self._appid_path = path
            self._appid_backup = backup
            self._workdir_created = use_subdir
            return workdir
        raise SteamError(f"无法创建工作目录来放 steam_appid.txt：{last}")

    def start(self) -> None:
        if sys.platform != "win32":
            raise SteamError("Steam 成就接口只能在 Windows 上使用。")

        # steam_api64.dll 从「当前工作目录」读 steam_appid.txt，所以切到临时目录
        self._old_cwd = os.getcwd()
        self._tmpdir = self._write_appid_file(self.appid)
        os.chdir(self._tmpdir)

        try:
            os.add_dll_directory(os.path.dirname(self.dll_path))
        except (AttributeError, OSError):
            pass
        try:
            self.dll = ctypes.WinDLL(self.dll_path)
        except OSError as e:
            raise SteamError(f"加载 {self.dll_path} 失败：{e}") from e

        self._bind_core()
        inited = False
        used = None
        for nm in INIT_NAMES:
            fn = getattr(self.dll, nm, None)
            if fn is None:
                continue
            with _mute_stderr():
                ok = bool(fn())
            if ok:
                inited, used = True, nm
                break
        self._init_used = used
        if not inited:
            self.stop()
            raise SteamError(
                "SteamAPI_Init / SteamAPI_InitSafe 都失败了。常见原因：\n"
                "  · Steam 客户端没运行 / 没登录\n"
                "  · 用了 32 位的 steam_api.dll 或 32 位 Python\n"
                "  · 被杀毒软件拦截了 DLL 注入\n"
                "请先打开 Steam 并登录，再重试。"
            )
        self._inited = True
        self._bind()

    def stop(self) -> None:
        if self.dll is not None and self._inited:
            try:
                with _mute_stderr():
                    self.dll.SteamAPI_Shutdown()
            except Exception:
                pass
            self._inited = False
        if self._old_cwd:
            try:
                os.chdir(self._old_cwd)
            except OSError:
                pass
            self._old_cwd = None
        if self._appid_path:
            try:
                if self._appid_backup is None:
                    os.remove(self._appid_path)
                else:
                    with open(self._appid_path, "w", encoding="utf-8") as f:
                        f.write(self._appid_backup)
            except OSError:
                pass
            self._appid_path = None
            self._appid_backup = None
        if self._tmpdir and self._workdir_created:
            shutil.rmtree(self._tmpdir, ignore_errors=True)
        self._tmpdir = None

    # -- 绑定 -------------------------------------------------------------
    def _bind_core(self) -> None:
        d = self.dll
        for nm in INIT_NAMES:
            fn = getattr(d, nm, None)
            if fn is not None:
                fn.restype = ctypes.c_bool
                fn.argtypes = []
        d.SteamAPI_Shutdown.restype = None
        d.SteamAPI_Shutdown.argtypes = []
        d.SteamAPI_RunCallbacks.restype = None
        d.SteamAPI_RunCallbacks.argtypes = []

    def _bind(self) -> None:
        d = self.dll
        self._bind_core()

        accessor = None
        for name in self.STATS_ACCESSORS:
            fn = getattr(d, name, None)
            if fn is not None:
                accessor = fn
                break
        if accessor is None:
            raise SteamError("这个 steam_api64.dll 里找不到 ISteamUserStats 访问器，请换一个 DLL（--dll）。")
        accessor.restype = ctypes.c_void_p
        accessor.argtypes = []

        def bind(name, restype, argtypes):
            fn = getattr(d, "SteamAPI_ISteamUserStats_" + name, None)
            if fn is None:
                return None
            fn.restype = restype
            fn.argtypes = argtypes
            return fn

        P = ctypes.c_void_p
        CH = ctypes.c_char_p
        self._request = bind("RequestCurrentStats", ctypes.c_bool, [P])
        self._num = bind("GetNumAchievements", ctypes.c_uint32, [P])
        self._name = bind("GetAchievementName", CH, [P, ctypes.c_uint32])
        self._get = bind("GetAchievementAndUnlockTime", ctypes.c_bool,
                         [P, CH, ctypes.POINTER(ctypes.c_bool), ctypes.POINTER(ctypes.c_uint32)])
        self._attr = bind("GetAchievementDisplayAttribute", CH, [P, CH, CH])
        self._set = bind("SetAchievement", ctypes.c_bool, [P, CH])
        self._clear = bind("ClearAchievement", ctypes.c_bool, [P, CH])
        self._store = bind("StoreStats", ctypes.c_bool, [P])
        self._reset = bind("ResetAllStats", ctypes.c_bool, [P, ctypes.c_bool])

        self.stats = accessor()
        if not self.stats:
            raise SteamError("拿不到 ISteamUserStats 接口指针。")

    # -- 基础操作 ---------------------------------------------------------
    def pump(self, seconds: float = 0.5) -> None:
        end = time.time() + seconds
        while time.time() < end:
            self.dll.SteamAPI_RunCallbacks()
            time.sleep(0.02)

    def request_stats(self, timeout: float = 12.0) -> bool:
        if self._request is None:
            return False
        result = bool(self._request(self.stats))
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.dll.SteamAPI_RunCallbacks()
            if self.num_achievements() > 0:
                return True
            time.sleep(0.05)
        return result and self.num_achievements() > 0

    def num_achievements(self) -> int:
        return int(self._num(self.stats)) if self._num else 0

    # 显示名 / 描述是 UTF-8 字节串
    def display_name(self, api_name: str) -> str:
        raw = self._attr(self.stats, api_name.encode("utf-8"), b"name") if self._attr else None
        return raw.decode("utf-8", "replace") if raw else ""

    def description(self, api_name: str) -> str:
        raw = self._attr(self.stats, api_name.encode("utf-8"), b"desc") if self._attr else None
        return raw.decode("utf-8", "replace") if raw else ""

    def is_hidden(self, api_name: str) -> bool:
        raw = self._attr(self.stats, api_name.encode("utf-8"), b"hidden") if self._attr else None
        return raw == b"1" if raw else False

    def state(self, api_name: str) -> tuple[bool, int]:
        if self._get is None:
            return False, 0
        achieved = ctypes.c_bool(False)
        unlock_time = ctypes.c_uint32(0)
        got = self._get(self.stats, api_name.encode("utf-8"),
                        ctypes.byref(achieved), ctypes.byref(unlock_time))
        if not got:
            return False, 0
        return bool(achieved.value), int(unlock_time.value)

    def achievements(self, names: dict[str, dict] | None = None) -> list[dict]:
        """names 来自本地 schema 缓存，可以提供中文名/描述。"""
        names = names or {}
        out = []
        total = self.num_achievements()
        for i in range(total):
            raw = self._name(self.stats, i) if self._name else None
            if not raw:
                continue
            api = raw.decode("utf-8", "replace")
            achieved, when = self.state(api)
            extra = names.get(api) or {}
            zh = extra.get("zh") or ""
            en = extra.get("en") or self.display_name(api) or ""
            out.append({
                "index": i + 1,
                "api": api,
                "name": zh or en,
                "name_en": en,
                "name_zh": zh,
                "desc": extra.get("desc_zh") or self.description(api) or extra.get("desc") or "",
                "hidden": self.is_hidden(api),
                "achieved": achieved,
                "unlock_time": when,
            })
        return out

    def set_achievement(self, api_name: str, unlock: bool) -> bool:
        fn = self._set if unlock else self._clear
        if fn is None:
            return False
        return bool(fn(self.stats, api_name.encode("utf-8")))

    def store(self) -> bool:
        if self._store is None:
            return False
        return bool(self._store(self.stats))

    def reset_all(self) -> bool:
        if self._reset is None:
            return False
        return bool(self._reset(self.stats, True))


# ----------------------------------------------------------------------------
# 成就名称匹配
# ----------------------------------------------------------------------------

def _record_texts(rec: dict) -> list[str]:
    return [t for t in (rec.get("api"), rec.get("name"), rec.get("name_en"),
                        rec.get("name_zh")) if t]


def match_achievement(query: str, records: list[dict]) -> tuple[dict | None, list[dict]]:
    """返回 (唯一匹配, 候选列表)。中文名/英文名/API 名/序号都能匹配。"""
    q = query.strip()
    low = q.lower()

    if low.startswith("#"):
        num = low[1:]
        if num.isdigit():
            idx = int(num)
            hit = next((r for r in records if r["index"] == idx), None)
            if hit:
                return hit, [hit]

    exact = [r for r in records if any(t.lower() == low for t in _record_texts(r))]
    if exact:
        return exact[0], exact

    if q.isdigit():
        hit = next((r for r in records if r["index"] == int(q)), None)
        if hit:
            return hit, [hit]

    partial = [r for r in records if any(low in t.lower() for t in _record_texts(r))]
    if len(partial) == 1:
        return partial[0], partial
    if len(partial) > 1:
        return None, partial

    scored = []
    for r in records:
        ratio = max((difflib.SequenceMatcher(None, low, t.lower()).ratio()
                     for t in _record_texts(r)), default=0.0)
        scored.append((ratio, r))
    scored.sort(key=lambda x: -x[0])
    if scored and scored[0][0] >= 0.7:
        best = scored[0][0]
        close = [r for s, r in scored if s >= best - 0.03]
        return (close[0], close) if len(close) == 1 else (None, close[:5])
    return None, []


# ----------------------------------------------------------------------------
# 展示
# ----------------------------------------------------------------------------

def print_achievements(records: list[dict], show_desc: bool = False,
                       show_english: bool = False) -> None:
    if not records:
        warn("这个游戏没有列出任何成就。")
        return
    got = sum(1 for r in records if r["achieved"])
    print()
    print(bold(f"  共 {len(records)} 个成就，已解锁 {got} 个"))
    print()
    print(bold(pad(" #", 5) + pad("状态", 8) + pad("API 名称", 34) + "成就名称"))
    print("  " + "─" * 78)
    for r in records:
        mark = green("✔ 已解") if r["achieved"] else "· 未解"
        label = r.get("name") or "—"
        if show_english and r.get("name_en") and r["name_en"] != label:
            label = f"{label} / {r['name_en']}"
        line = (pad(f" {r['index']}", 5) + pad(mark, 8)
                + pad(clip(r["api"], 32), 34) + clip(label, 40))
        print(line)
        if show_desc and r["desc"]:
            print("       " + yellow(clip(r["desc"], 68)))
    if all(not r.get("name") for r in records):
        print()
        warn("这个游戏没有可用的成就名称，请用 API 名称或序号（例如 #3）来指定。")
    print()


def format_time(ts: int) -> str:
    if not ts:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


# ----------------------------------------------------------------------------
# 主流程
# ----------------------------------------------------------------------------

def confirm(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    answer = read_line(f"{prompt} [y/N]: ")
    if answer is None:
        print()
        return False
    return answer.strip().lower() in ("y", "yes", "是")


def apply_changes(steam: SteamStats, records: list[dict], names: list[str],
                  unlock: bool, dry_run: bool) -> int:
    """对一批名字执行解锁/锁定，返回失败数量。"""
    # 命令行也支持 "1-3" 区间与 "all" 全选（与交互模式保持一致）
    expanded: list[str] = []
    for raw in names:
        t = str(raw).strip()
        if not t:
            continue
        if t.lower() in ("all", "全部", "所有", "*"):
            expanded.extend(f"#{r['index']}" for r in records)
            continue
        m = re.fullmatch(r"(\d+)\s*-\s*(\d+)", t)
        if m:
            a, b = sorted((int(m.group(1)), int(m.group(2))))
            expanded.extend(f"#{i}" for i in range(a, b + 1))
            continue
        expanded.append(t)
    names = expanded

    by_api = {r["api"]: r for r in records}
    targets: list[dict] = []
    failed = 0
    for raw in names:
        rec, cands = match_achievement(raw, records)
        if rec is None:
            if cands:
                fail(f"「{raw}」有多个候选，请写得更具体：")
                for c in cands[:12]:
                    print(f"     #{c['index']:<3} {c['api']:<30} {c['name']}")
            else:
                fail(f"找不到成就「{raw}」")
            failed += 1
            continue
        targets.append(rec)

    if not targets:
        return failed

    action = "解锁" if unlock else "锁定"
    total = len(targets)
    if total > 1:
        print()
        info(f"批量{action}：共 {total} 个")
    for idx, rec in enumerate(targets, 1):
        if dry_run:
            info(f"[演练] ({idx}/{total}) 将{action}：{rec['api']}  {rec['name']}")
            continue
        if total > 1:
            print(f"  ({idx}/{total}) {action}中：{rec['name'] or rec['api']}")
        done = steam.set_achievement(rec["api"], unlock)
        if not done:
            fail(f"{action}失败：{rec['api']}（该游戏可能启用了成就保护，或名字不属于本游戏）")
            failed += 1

    if dry_run:
        return failed

    if not steam.store():
        warn("StoreStats() 返回失败，成就可能没有写入 Steam。")
    steam.pump(0.6)

    # 回读校验
    for rec in targets:
        achieved, when = steam.state(rec["api"])
        if achieved == unlock:
            suffix = f"  {cyan(format_time(when))}" if when else ""
            ok(f"{action}成功：{rec['name'] or rec['api']}{suffix}")
        else:
            steam.pump(1.2)
            achieved, when = steam.state(rec["api"])
            if achieved == unlock:
                ok(f"{action}成功：{rec['name'] or rec['api']}")
            else:
                fail(f"已提交但未生效：{rec['api']}（游戏本体可能会覆盖，去掉了再试）")
                failed += 1
        by_api.get(rec["api"], rec)["achieved"] = achieved
        rec["unlock_time"] = when

    if total > 1:
        print()
        info(f"批量{action}结束：成功 {total - failed} 个，失败 {failed} 个")
    return failed


def interactive(steam: SteamStats, records: list[dict], show_english: bool = False,
                names: dict | None = None) -> None:
    print_achievements(records, show_english=show_english)
    print("  可一次填多个： 3,7,9  或  1-5  或  all（全部）  或  复工,梭哈")
    print("  加 ! 前缀表示锁定（取消成就），例如：!3")
    print()
    raw = read_line("  要操作的成就（回车退出）: ")
    if raw is None:
        print()
        warn(f"没读到输入：{stdin_note()}。")
        print("     在 cmd / PowerShell 窗口里运行，或双击「解锁成就.bat」；")
        print("     IDE 的「输出」窗格不接受键盘输入。也可以直接用参数：")
        print("     python steam_ach.py <游戏> --unlock \"成就名\"")
        return
    raw = raw.strip()
    if not raw:
        return

    unlock_names, lock_names = [], []
    if raw.lower() in ("all", "a", "全部", "所有", "*"):
        if not confirm(f"  确认要解锁全部 {len(records)} 个成就？", False):
            return
        unlock_names = [f"#{r['index']}" for r in records]
        raw = ""
    for token in re.split(r"[,，;；\s]+", raw) if raw else []:
        if not token:
            continue
        target = lock_names if token.startswith("!") else unlock_names
        token = token.lstrip("!")
        rng = re.fullmatch(r"(\d+)-(\d+)", token)
        if rng:
            a, b = sorted((int(rng.group(1)), int(rng.group(2))))
            target.extend(f"#{i}" for i in range(a, b + 1))
        else:
            target.append(token)

    for batch, unlock in ((unlock_names, True), (lock_names, False)):
        batch = [n for n in batch if n]
        if not batch:
            continue
        if not unlock and not confirm("  确认要取消这些成就？", False):
            continue
        apply_changes(steam, records, batch, unlock, dry_run=False)

    steam.pump(0.3)
    print()
    info("最新状态：")
    print_achievements(steam.achievements(names), show_english=show_english)


def run_self_test(steam_path: str | None, dll_path: str) -> int:
    """打印环境信息，专门用来排查"敲键盘没反应"这类问题。"""
    print()
    print(bold("  环境自检"))

    def describe(stream) -> str:
        if stream is None:
            return "不存在"
        try:
            tty = stream.isatty()
        except Exception:
            tty = False
        return (f"isatty={tty} encoding={getattr(stream, 'encoding', '?')} "
                f"closed={getattr(stream, 'closed', False)}")

    cp_in = cp_out = 0
    if sys.platform == "win32":
        try:
            cp_in = ctypes.windll.kernel32.GetConsoleCP()
            cp_out = ctypes.windll.kernel32.GetConsoleOutputCP()
        except Exception:
            pass

    print(f"  Python        : {sys.version.split()[0]}  {struct.calcsize('P') * 8} 位")
    print(f"  控制台代码页  : 输入 {cp_in} / 输出 {cp_out}（本工具不改它）")
    if cp_in == 65001:
        warn("当前控制台输入代码页是 65001，部分中文系统上会导致键盘输入失灵。")
        print("     如果敲键盘没反应，先执行 chcp 936 再运行本工具。")
    print(f"  标准输入      : {describe(sys.stdin)}")
    print(f"  标准输出      : {describe(sys.stdout)}")
    print(f"  Steam 目录    : {steam_path or '未识别'}")
    print(f"  接口 DLL      : {dll_path}")
    print()

    healthy = True
    interactive_ok = False
    if sys.stdin is not None:
        try:
            interactive_ok = sys.stdin.isatty()
        except Exception:
            interactive_ok = False
    if not interactive_ok:
        warn(f"标准输入不是终端：{stdin_note()} → 交互模式读不到键盘。")
        print('     请用 cmd / PowerShell 运行，或直接传参：python steam_ach.py <游戏> --unlock "成就名"')
        healthy = False
    else:
        ok("标准输入是终端，键盘输入可用。")

    if not steam_path:
        warn("没找到 Steam 安装目录（注册表里没有）。")
        healthy = False
    if not os.path.isfile(dll_path):
        warn("steam_api64.dll 路径不存在。")
        healthy = False
    if os.path.basename(dll_path).lower() == "steam_api.dll":
        warn("用到了 32 位的 steam_api.dll，需要 64 位版本。")
        healthy = False
    return 0 if healthy else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="steam_ach.py",
        description="输入 Steam 游戏名和成就名，直接解锁（或锁定）该成就。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例:
  python steam_ach.py Balatro
  python steam_ach.py Balatro --list
  python steam_ach.py Balatro --unlock "反物质"
  python steam_ach.py Balatro --unlock ACH_A ACH_B
  python steam_ach.py 2379780 --unlock "#3"
  python steam_ach.py Balatro --unlock-all --yes
  python steam_ach.py Balatro --lock "反物质"
  python steam_ach.py --games
  python steam_ach.py --search 只狼
""",
    )
    p.add_argument("game", nargs="?", help="游戏名（模糊匹配已安装游戏/商店搜索）或 AppID")
    p.add_argument("--appid", type=int, help="直接指定 AppID（优先级高于 game）")
    p.add_argument("--list", action="store_true", help="列出全部成就")
    p.add_argument("--desc", action="store_true", help="列表里附带成就描述")
    p.add_argument("--english", action="store_true", help="列表里同时显示英文成就名")
    p.add_argument("--unlock", nargs="+", action="append", metavar="成就", help="解锁指定成就（可重复，可用显示名/API 名/#序号）")
    p.add_argument("--unlock-all", action="store_true", help="解锁该游戏全部成就")
    p.add_argument("--lock", nargs="+", action="append", metavar="成就", help="取消指定成就")
    p.add_argument("--reset-all", action="store_true", help="清空该游戏全部成就与统计（危险）")
    p.add_argument("--dry-run", action="store_true", help="只显示匹配结果，不写入")
    p.add_argument("--yes", "-y", action="store_true", help="跳过所有确认")
    p.add_argument("--dll", help="手动指定 steam_api64.dll 路径")
    p.add_argument("--games", action="store_true", help="列出本机已安装游戏及 AppID")
    p.add_argument("--search", metavar="关键词", help="在 Steam 商店搜索游戏，返回 AppID")
    p.add_argument("--dll-info", action="store_true", help="显示将要使用的 steam_api64.dll")
    p.add_argument("--self-test", action="store_true", help="环境自检：输入/输出/编码/DLL")
    p.add_argument("--wizard", action="store_true", help="交互向导（双击 exe 时的默认行为）")
    return p


def run_wizard() -> int:
    """双击 exe / 不带参数时的交互流程：问游戏 → 列成就 → 问成就 → 执行。"""
    print()
    print(bold("  Steam 成就直通 —— 交互向导"))
    print("  回车直接退出；成就支持 3,7,9 / 1-5 / all")
    print()
    try:
        game = input("  游戏名或 AppID：").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return 0
    if not game:
        return 0
    rc = main([game, "--list"])
    if rc != 0:
        return rc
    print()
    try:
        ach = input("  要解锁哪些成就（回车退出）：").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return 0
    if not ach:
        return 0
    if ach.lower() in ("all", "a", "全部", "*"):
        return main([game, "--unlock-all"])
    return main([game, "--unlock", ach])


def main(argv: list[str] | None = None) -> int:
    setup_console()
    if argv is None and len(sys.argv) == 1 and sys.stdin and sys.stdin.isatty():
        return run_wizard()
    args = build_parser().parse_args(argv)
    if args.wizard:
        return run_wizard()
    steam_path = steam_path_from_registry()

    if args.games:
        every = all_games(steam_path)
        games = [g for g in every if g.get("library")]
        if not games:
            warn("没找到已安装的游戏（Steam 路径识别失败？）。")
            return 1
        print()
        for g in games:
            label = game_label(g)
            alt = ""
            if g.get("zh") and g.get("name") and g["zh"] != g["name"]:
                alt = f"  {yellow('|')} {g['name']}"
            print(f"  {pad(str(g['appid']), 10)} {label}{alt}")
        print()
        info(f"共 {len(games)} 个已安装游戏，库目录：{', '.join(library_folders(steam_path))}")
        if len(every) > len(games):
            info(f"另有 {len(every) - len(games)} 个游戏在 Steam 本地缓存里，可以直接用名字指定。")
        return 0

    if args.search:
        results = search_store(args.search)
        if not results:
            local = local_game_match(args.search, all_games(steam_path))
            if not local:
                alias = alias_lookup(args.search)
                if alias:
                    local = local_game_match(alias, all_games(steam_path))
            if local:
                warn("联网搜索失败（无网络/被墙），下面是从 Steam 本地缓存里找到的：")
                print()
                for r in local[:15]:
                    label = game_label(r)
                    alt = f"  {yellow('|')} {r['name']}" if r.get("zh") and r["name"] and r["zh"] != r["name"] else ""
                    print(f"  {pad(str(r['appid']), 10)} {label}{alt}")
                print()
                return 0
            fail("没搜到。检查网络，或直接给出 AppID。")
            return 1
        print()
        for r in results[:15]:
            print(f"  {pad(str(r['appid']), 10)} {game_label(r)}")
        print()
        return 0

    try:
        candidates = dll_candidates(steam_path, args.dll)
    except SystemExit as e:
        fail(str(e))
        return 1
    dll_path, dll_source = candidates[0]
    if args.dll_info:
        info(f"DLL: {dll_path}（{dll_source}）")
        info(f"Steam: {steam_path or '未识别'}")
        for p, lb in candidates[1:4]:
            info(f"备选: {p}（{lb}）")
        return 0

    if args.self_test:
        return run_self_test(steam_path, dll_path)

    appid, game_name = resolve_appid(args.game, args.appid, steam_path, args.yes)
    title = game_name
    if args.game and not args.game.isdigit() and args.game.strip() != game_name:
        title = f"{game_name}（{args.game.strip()}）"
    print()
    print(bold(f"  游戏：{title}") + f"  {cyan('AppID ' + str(appid))}")
    print(f"  Steam 库：{steam_path or '未识别'}")

    # 逐个试：有的游戏自带的是精简版 DLL，初始化不了就自动换下一个
    steam = None
    dll_errors: list[str] = []
    for path, label in candidates[:10]:
        try:
            probe = SteamStats(path, appid)
            probe.start()
        except (SteamError, AttributeError, OSError) as e:
            dll_errors.append(f"{path}：{e}")
            continue
        steam = probe
        if path != dll_path:
            info(f"改用 {path}（{label}）")
        dll_path, dll_source = path, label
        break
    if steam is None:
        fail(
            "这些 DLL 都初始化不了（试过 %d 个）：\n" % len(dll_errors) + "\n".join("  · " + e for e in dll_errors[:6])
            + "\n  用 --dll 手动指一个能用的（别的游戏的 steam_api64.dll 通常可以）"
        )
        return 1
    remember_dll(dll_path)
    print(f"  接口 DLL：{dll_path}（{dll_source}）")

    try:
        if not steam.request_stats():
            fail(
                "没能读到该游戏的成就数据（RequestCurrentStats 失败 / 成就数为 0）。\n"
                "  可能原因：\n"
                "   · 这个 AppID 不属于你的账号（没买 / 家庭共享限制）\n"
                "   · 游戏从未启动过，Steam 上还没有它的成就档案 → 先启动一次游戏到主菜单再退出\n"
                "   · 该游戏没有成就，或者成就完全由厂商服务器管理（如部分网游）"
            )
            return 2

        names = schema_names(steam_path, appid)
        records = steam.achievements(names)
        zh_count = sum(1 for r in records if r.get("name_zh"))
        info(f"读到 {len(records)} 个成就" + (f"（{zh_count} 个有中文名）" if zh_count else ""))

        acted = False
        problems = 0
        if args.list or not any([args.unlock, args.unlock_all, args.lock, args.reset_all]):
            print_achievements(records, show_desc=args.desc, show_english=args.english)
            acted = args.list

        if args.unlock:
            names = [n for group in args.unlock for n in group]
            names = [x.strip() for n in names for x in re.split(r"[,，;；]+", n) if x.strip()]
            failed = apply_changes(steam, records, names, True, args.dry_run)
            acted = True
            problems += failed
            if failed:
                warn(f"{failed} 个成就处理失败")
        if args.lock:
            names = [n for group in args.lock for n in group]
            names = [x.strip() for n in names for x in re.split(r"[,，;；]+", n) if x.strip()]
            if not args.dry_run and not confirm(f"确认取消 {len(names)} 个成就？", args.yes):
                return 0
            failed = apply_changes(steam, records, names, False, args.dry_run)
            acted = True
            problems += failed
            if failed:
                warn(f"{failed} 个成就处理失败")

        if args.unlock_all:
            todo = [r["api"] for r in records if not r["achieved"]]
            if not todo:
                ok("这个游戏的成就已经全解锁了。")
                acted = True
            else:
                info(f"准备解锁剩余 {len(todo)} 个成就")
                if not args.dry_run and not confirm("确认全部解锁？", args.yes):
                    return 0
                failed = apply_changes(steam, records, todo, True, args.dry_run)
                acted = True
                problems += failed
                if failed:
                    warn(f"{failed} 个成就处理失败")

        if args.reset_all:
            warn("这会清空该游戏的全部成就和统计（部分游戏无法恢复）。")
            if not args.dry_run and not confirm(f"确认清空 {game_name} 的所有成就？", args.yes):
                return 0
            if args.dry_run:
                info("[演练] 将调用 ResetAllStats")
            else:
                steam.reset_all()
                steam.store()
                steam.pump(1.0)
                ok("已重置（重新进游戏才会看到效果）")
            acted = True

        if not acted and not args.dry_run:
            interactive(steam, records, args.english, names)

        if not args.dry_run:
            steam.pump(0.3)
        return 1 if problems else 0
    finally:
        steam.stop()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断。")
        sys.exit(130)
