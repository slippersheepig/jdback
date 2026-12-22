#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jdback script_runner — Isolated Python runner for whitelisted WeChat MiniProgram scripts
sourced from lcmovie/YYB-GO-Script-i.

Features:
  - Strict 10-script whitelist (no arbitrary file execution).
  - Per-account isolated working directory & state cache directories (WorkBuddy, Xiaomi, txbbs, lxxf, etc.),
    staging both the executable script and notify.py shim inside the account's writable cwd so __file__-relative
    cache writes never touch read-only /app/scripts or leak across users.
  - Qinglong notify.py capture shim (captures structured summaries without external spam).
  - Strips ambient proxy & third-party push env vars so callbacks to yyb_server stay direct
    and notifications stay strictly inside YYB's per-user WxPusher digest.
  - Safe GitHub upstream script sync with UTF-8 + Python syntax validation before atomic swap.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BUNDLED_SCRIPTS_DIR = os.path.join(BASE_DIR, "scripts")
SHIM_DIR = os.path.join(BASE_DIR, "scripts_shim")

DEFAULT_GITHUB_RAW_BASE = (
    os.getenv("SCRIPT_GITHUB_RAW_BASE")
    or "https://raw.githubusercontent.com/lcmovie/YYB-GO-Script-i/main/wx-script"
).strip().rstrip("/")


def _pick_writable_dir(env_name: str, preferred: str, fallback: str) -> str:
    candidates = []
    from_env = str(os.getenv(env_name) or "").strip()
    if from_env:
        candidates.append(from_env)
    candidates.extend([preferred, fallback])
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, ".write_test")
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("ok")
            os.remove(probe)
            return path
        except Exception:
            continue
    return fallback


RUNTIME_SCRIPTS_DIR = _pick_writable_dir(
    "SCRIPT_RUNTIME_DIR",
    os.path.join(BASE_DIR, "data", "scripts"),
    os.path.join(tempfile.gettempdir(), "yyb_scripts_runtime"),
)
STATE_ROOT_DIR = _pick_writable_dir(
    "SCRIPT_STATE_DIR",
    os.path.join(BASE_DIR, "data", "state"),
    os.path.join(tempfile.gettempdir(), "yyb_scripts_state"),
)

try:
    MAX_CONCURRENCY = max(1, min(int(os.getenv("SCRIPT_MAX_CONCURRENCY") or "3"), 8))
except ValueError:
    MAX_CONCURRENCY = 3

_RUN_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENCY)
_SYNC_LOCK = threading.Lock()
_LXXF_BANK_LOCK = threading.Lock()

# Strict whitelist matching yyb_go/internal/httpapi/scripts.go 1:1
SCRIPT_CATALOG: Dict[str, Dict[str, Any]] = {
    "fzqd": {
        "key": "fzqd",
        "filename": "fzqd.py",
        "name": "飞猪签到",
        "app_id": "wx6a96c49f29850eb5",
        "timeout": 180,
        "deps": ["requests"],
        "requires_phone": False,
    },
    "txbbs": {
        "key": "txbbs",
        "filename": "txbbs.py",
        "name": "微信支付提现笔笔省",
        "app_id": "wxdb3c0e388702f785",
        "timeout": 180,
        "deps": ["requests"],
        "requires_phone": False,
    },
    "xiaomi": {
        "key": "xiaomi",
        "filename": "xiaomi.py",
        "name": "小米社区任务",
        "app_id": "wx240a4a764023c444",
        "timeout": 240,
        "deps": ["requests", "cryptography"],
        "requires_phone": False,
    },
    "qqmusic": {
        "key": "qqmusic",
        "filename": "qqmusic.py",
        "name": "QQ音乐签到",
        "app_id": "wxada7aab80ba27074",
        "timeout": 300,
        "deps": ["requests"],
        "requires_phone": False,
    },
    "yd10086": {
        "key": "yd10086",
        "filename": "yd10086.py",
        "name": "中国移动10086+签到",
        "app_id": "wx43aab19a93a3a6f2",
        "timeout": 240,
        "deps": ["requests", "Crypto"],
        "requires_phone": False,
    },
    "nfhk": {
        "key": "nfhk",
        "filename": "nfhk.py",
        "name": "南方航空签到",
        "app_id": "wx729238547ac7a14c",
        "timeout": 180,
        "deps": ["requests"],
        "requires_phone": False,
    },
    "hlcx": {
        "key": "hlcx",
        "filename": "hlcx.py",
        "name": "哈啰出行",
        "app_id": "wxb937e3d0b3ca117e",
        "timeout": 180,
        "deps": ["requests"],
        "requires_phone": False,
    },
    "workbuddy": {
        "key": "workbuddy",
        "filename": "WorkBuddy_yyb.py",
        "name": "WorkBuddy签到",
        "app_id": "wx907c65e5e107ddcf",
        "timeout": 420,
        "deps": ["requests", "websocket"],
        "requires_phone": True,
    },
    "sfsy": {
        "key": "sfsy",
        "filename": "sfsy.py",
        "name": "顺丰速运自动任务",
        "app_id": "wxd4185d00bf7e08ac",
        "timeout": 300,
        "deps": ["requests"],
        "requires_phone": False,
    },
    "lxxf": {
        "key": "lxxf",
        "filename": "lxxf.py",
        "name": "乐学先锋领鸡蛋",
        "app_id": "wx6a227859dbec4a88",
        "timeout": 2100,
        "deps": [],
        "requires_phone": False,
    },
}

_STRIPPED_ENV_KEYS = {
    # Prevent ambient host proxies from intercepting internal YYB callbacks
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    # Prevent scripts from firing rogue external push notifications
    "BARK_PUSH",
    "BARK_URL",
    "PUSH_PLUS_TOKEN",
    "PLUSPLUS_TOKEN",
    "PUSH_KEY",
    "SERVERPUSHKEY",
    "SERVERCHAN_SCKEY",
    "QYWX_KEY",
    "QYWX_TOKEN",
    "QYWX_AM",
    "QYWX_WEBHOOK_URL",
    "WEWORK_WEBHOOK_URL",
    "TG_BOT_TOKEN",
    "TG_USER_ID",
    "DD_BOT_TOKEN",
    "FSKEY",
    "GOBOT_URL",
    "IGOT_PUSH_KEY",
    "DEER_KEY",
    "CHAT_URL",
    "WXPUSHER_APP_TOKEN",
    # Prevent unrelated JD / host secrets from leaking into script subprocesses
    "AUTORPOST_TOKEN",
    "YYB_API_TOKEN",
}

_SENSITIVE_PATTERNS = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE), r"\1***"),
    (re.compile(r"(pt_key=)[^;,\s\"']+", re.IGNORECASE), r"\1***"),
    (re.compile(r"((?:access_?token|refresh_?token|session_?key|authorization)\s*[=:]\s*[\"']?)[^;,\s\"']{8,}", re.IGNORECASE), r"\1***"),
    (re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)"), r"\1****\2"),
)


def sanitize_output(text: str) -> str:
    out = str(text or "")
    for pat, repl in _SENSITIVE_PATTERNS:
        out = pat.sub(repl, out)
    return out


def resolve_script_path(script_key: str) -> Tuple[str, str]:
    """Return (path, source) preferring runtime synced scripts over bundled scripts."""
    item = SCRIPT_CATALOG.get(script_key)
    if not item:
        raise ValueError(f"unsupported script key: {script_key}")
    filename = item["filename"]
    runtime_path = os.path.join(RUNTIME_SCRIPTS_DIR, filename)
    if os.path.isfile(runtime_path):
        return runtime_path, "runtime"
    bundled_path = os.path.join(BUNDLED_SCRIPTS_DIR, filename)
    if os.path.isfile(bundled_path):
        return bundled_path, "bundled"
    return "", "missing"


def _module_available(mod_name: str) -> bool:
    if mod_name == "Crypto":
        return (
            importlib.util.find_spec("Crypto") is not None
            or importlib.util.find_spec("Cryptodome") is not None
        )
    return importlib.util.find_spec(mod_name) is not None


def get_catalog_status() -> Dict[str, Any]:
    items: List[Dict[str, Any]] = []
    for key, meta in SCRIPT_CATALOG.items():
        path, source = resolve_script_path(key)
        sha_prefix = ""
        size = 0
        mtime = 0
        if path and os.path.isfile(path):
            try:
                raw = open(path, "rb").read()
                size = len(raw)
                sha_prefix = hashlib.sha256(raw).hexdigest()[:12]
                mtime = int(os.path.getmtime(path))
            except Exception:
                pass
        missing_deps = [d for d in meta["deps"] if not _module_available(d)]
        items.append(
            {
                "key": key,
                "name": meta["name"],
                "filename": meta["filename"],
                "app_id": meta["app_id"],
                "source": source,
                "available": bool(path) and not missing_deps,
                "missing_deps": missing_deps,
                "size": size,
                "sha256": sha_prefix,
                "updated_at": mtime,
                "timeout": meta["timeout"],
                "requires_phone": meta["requires_phone"],
            }
        )
    return {
        "ok": True,
        "max_concurrency": MAX_CONCURRENCY,
        "runtime_dir": RUNTIME_SCRIPTS_DIR,
        "scripts": items,
    }


def _account_state_dirs(yyb_server: str, ref: str) -> Dict[str, str]:
    digest = hashlib.sha256(f"{yyb_server}|{ref}".encode("utf-8")).hexdigest()[:16]
    root = os.path.join(STATE_ROOT_DIR, digest)
    dirs = {
        "root": root,
        "cwd": os.path.join(root, "cwd"),
        "wb_cache": os.path.join(root, "workbuddy_cache"),
        "wb_state": os.path.join(root, "workbuddy_state"),
        "mi_cache": os.path.join(root, "mi_community_sessions.json"),
        "txbbs_cache": os.path.join(root, "wxzftxbbs_account_info.json"),
        "lxxf_tokens": os.path.join(root, "lxxf_tokens.json"),
    }
    for k in ("root", "cwd", "wb_cache", "wb_state"):
        os.makedirs(dirs[k], exist_ok=True)
    return dirs


def _sync_file_if_changed(src_path: str, dst_path: str) -> str:
    """Atomically stage src_path into writable dst_path whenever missing or bytes differ."""
    with open(src_path, "rb") as fh:
        src_bytes = fh.read()
    if os.path.isfile(dst_path):
        try:
            with open(dst_path, "rb") as fh:
                if fh.read() == src_bytes:
                    return dst_path
        except Exception:
            pass
    tmp_dst = f"{dst_path}.tmp.{os.getpid()}.{threading.get_ident()}"
    with open(tmp_dst, "wb") as fh:
        fh.write(src_bytes)
    os.replace(tmp_dst, dst_path)
    return dst_path


def _read_answer_bank_days(path: str) -> Dict[str, Dict[str, Any]]:
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    days = raw.get("days")
    if isinstance(days, dict):
        for day, entries in days.items():
            if isinstance(entries, dict):
                clean_entries: Dict[str, Any] = {}
                for qid, val in entries.items():
                    if isinstance(val, dict) and val.get("a"):
                        clean_entries[str(qid)] = dict(val)
                if clean_entries:
                    out[str(day)] = clean_entries
    legacy = {str(k): {"a": v, "t": "", "ts": 0} for k, v in raw.items() if k != "days" and isinstance(v, str) and v}
    if legacy:
        lg_bucket = out.setdefault("legacy", {})
        for k, v in legacy.items():
            lg_bucket.setdefault(k, v)
    return out


def _seed_lxxf_local_answer_bank(shared_bank_path: str, local_bank_path: str) -> None:
    """Copy shared daily quiz answer bank into the account's cwd before lxxf.py starts."""
    with _LXXF_BANK_LOCK:
        if os.path.isfile(shared_bank_path):
            _sync_file_if_changed(shared_bank_path, local_bank_path)


def _merge_lxxf_local_answer_bank(shared_bank_path: str, local_bank_path: str) -> None:
    """Atomically merge newly discovered quiz answers from account cwd back into shared bank."""
    if not os.path.isfile(local_bank_path):
        return
    with _LXXF_BANK_LOCK:
        merged_days = _read_answer_bank_days(shared_bank_path)
        local_days = _read_answer_bank_days(local_bank_path)
        if not local_days:
            return
        changed = False
        for day, entries in local_days.items():
            bucket = merged_days.setdefault(day, {})
            for qid, ent in entries.items():
                prev = bucket.get(qid)
                prev_ts = int(prev.get("ts") or 0) if isinstance(prev, dict) else -1
                new_ts = int(ent.get("ts") or 0)
                if prev is None or new_ts >= prev_ts and prev != ent:
                    bucket[qid] = ent
                    changed = True
        if not changed and os.path.isfile(shared_bank_path):
            return
        os.makedirs(os.path.dirname(shared_bank_path), exist_ok=True)
        tmp_path = f"{shared_bank_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump({"days": merged_days}, fh, ensure_ascii=False, indent=1)
        os.replace(tmp_path, shared_bank_path)


def _read_captured_notifications(capture_path: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if not capture_path or not os.path.isfile(capture_path):
        return out
    try:
        with open(capture_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        out.append(
                            {
                                "title": str(obj.get("title") or "").strip(),
                                "content": str(obj.get("content") or "").strip(),
                            }
                        )
                except json.JSONDecodeError:
                    pass
    except Exception:
        pass
    return out


_SUMMARY_KEYWORDS = (
    "签到",
    "已签",
    "打卡",
    "成功",
    "失败",
    "错误",
    "异常",
    "过期",
    "里程",
    "积分",
    "金币",
    "成长值",
    "奖励",
    "余额",
    "红包",
    "提现",
    "立减金",
    "免费额度",
    "鸡蛋",
    "喂食",
    "答题",
    "通关",
    "抽奖",
    "领取",
    "任务",
    "汇总",
    "总计",
    "完成",
    "✅",
    "❌",
    "⚠️",
    "🎉",
)

_HARD_FAILURE_PATTERNS = (
    "login_buffer expired",
    "登录缓存已过期",
    "请打开 /scan 重新扫码",
    "取码失败",
    "获取 code 失败",
    "获取code失败",
    "未捕获到在线",
    "未配置 yyb_server",
    "http 401",
    "http 403",
    "http 409",
    "http 429",
    "burst limit exceeded",
    "traceback (most recent call last)",
    "modulenotfounderror",
)

_SUCCESS_HINT_PATTERNS = (
    "签到成功",
    "已签到",
    "今日已签",
    "重复签到",
    "打卡成功",
    "任务完成",
    "领奖成功",
    "领取成功",
    "获得",
    "里程",
    "积分",
    "奖励金",
    "成长值",
    "金币",
    "余额",
    "提现免费额度",
    "提现免费券",
    "鸡蛋",
    "答题通关",
    "喂食",
    "✅",
)


def _extract_summary_and_status(
    script_name: str,
    exit_code: int,
    timed_out: bool,
    notifications: List[Dict[str, str]],
    stdout_text: str,
) -> Tuple[str, str, str]:
    """Return (status, concise_summary, detail_tail)."""
    clean_stdout = sanitize_output(stdout_text)
    clean_lines = [ln.strip() for ln in clean_stdout.splitlines() if ln.strip()]

    if timed_out:
        tail = "\n".join(clean_lines[-20:])
        return "error", f"{script_name} 执行超时", tail[:2000]

    notify_chunks: List[str] = []
    for n in notifications:
        c = sanitize_output(n.get("content") or "")
        t = sanitize_output(n.get("title") or "")
        if c:
            notify_chunks.append(c)
        elif t:
            notify_chunks.append(t)

    combined_notify = "\n".join(notify_chunks).strip()
    combined_for_check = (combined_notify + "\n" + "\n".join(clean_lines[-40:])).lower()

    has_hard_fail = any(p in combined_for_check for p in _HARD_FAILURE_PATTERNS)
    has_success = any(p in combined_for_check for p in _SUCCESS_HINT_PATTERNS)

    # Pick concise summary lines
    summary_lines: List[str] = []
    if combined_notify:
        raw_notify_lines = [ln.strip() for ln in combined_notify.splitlines() if ln.strip()]
        has_single_egg_line = any(ln.startswith("鸡蛋：") for ln in raw_notify_lines)
        for ln in raw_notify_lines:
            if set(ln) <= set("=-─═*_· "):
                continue
            if ln.startswith(("作者：", "—— 账号", "账号统计：")):
                continue
            if has_single_egg_line and ln.startswith("合计鸡蛋："):
                continue
            summary_lines.append(ln)
    else:
        for ln in clean_lines:
            if set(ln) <= set("=-─═*_· "):
                continue
            if any(kw in ln for kw in _SUMMARY_KEYWORDS):
                summary_lines.append(ln)
        if not summary_lines and clean_lines:
            summary_lines = clean_lines[-4:]

    # Deduplicate adjacent/identical lines and cap length for crisp WxPusher digest rows
    deduped: List[str] = []
    seen = set()
    for ln in summary_lines:
        short_ln = ln[:160]
        if short_ln not in seen:
            seen.add(short_ln)
            deduped.append(short_ln)
    if len(deduped) > 6:
        # Keep the last 6 summary lines (most scripts print final totals at the end)
        deduped = deduped[-6:]

    summary = "；".join(deduped).strip()
    if len(summary) > 360:
        summary = summary[:357] + "..."

    if exit_code != 0:
        status = "error"
        if not summary:
            summary = f"脚本退出异常 (exit={exit_code})"
    elif has_hard_fail and not has_success:
        status = "error"
        if not summary:
            summary = "脚本执行报错或应用宝授权已失效"
    else:
        status = "ok"
        if not summary:
            summary = "定时任务执行完成"

    detail_tail = "\n".join(clean_lines[-30:])
    if len(detail_tail) > 2500:
        detail_tail = detail_tail[-2500:]
    return status, summary, detail_tail


def run_script(
    script_key: str,
    yyb_server: str,
    ref: str,
    api_token: str = "",
    timeout_override: Optional[int] = None,
) -> Dict[str, Any]:
    meta = SCRIPT_CATALOG.get(script_key)
    if not meta:
        raise ValueError(f"不支持的脚本标识：{script_key}")

    script_path, source = resolve_script_path(script_key)
    if not script_path:
        raise RuntimeError(f"脚本文件 {meta['filename']} 未找到，请先同步脚本或检查镜像部署")

    missing_deps = [d for d in meta["deps"] if not _module_available(d)]
    if missing_deps:
        raise RuntimeError(f"缺少 Python 依赖：{', '.join(missing_deps)}")

    timeout_sec = int(meta["timeout"])
    if timeout_override and timeout_override > 0:
        timeout_sec = max(30, min(int(timeout_override), 2400))

    dirs = _account_state_dirs(yyb_server, ref)
    # Stage executable script + notify.py shim inside account's writable cwd so any script
    # using os.path.dirname(__file__) (including upstream GitHub synced scripts) writes into
    # per-account writable storage instead of read-only /app/scripts, and finds local notify.py.
    staged_script_path = _sync_file_if_changed(
        script_path,
        os.path.join(dirs["cwd"], os.path.basename(script_path)),
    )
    shim_notify_src = os.path.join(SHIM_DIR, "notify.py")
    if os.path.isfile(shim_notify_src):
        _sync_file_if_changed(shim_notify_src, os.path.join(dirs["cwd"], "notify.py"))

    started_at = int(time.time())
    t0 = time.monotonic()

    capture_fd, capture_path = tempfile.mkstemp(prefix="yyb_notify_", suffix=".jsonl", dir=dirs["root"])
    os.close(capture_fd)

    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV_KEYS}
    existing_py_path = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = SHIM_DIR + (os.pathsep + existing_py_path if existing_py_path else "")
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    env["YYB_SERVER"] = f"{yyb_server.rstrip('/')}@{ref}"
    if api_token:
        env["YYB_PROTOCOL_TOKEN"] = api_token
        env["YYB_API_KEY"] = api_token
    else:
        env.pop("YYB_PROTOCOL_TOKEN", None)
        env.pop("YYB_API_KEY", None)

    # Isolate per-account state files & disable external script notifications
    env["YYB_NOTIFY_CAPTURE_FILE"] = capture_path
    env["WB_CACHE_DIR"] = dirs["wb_cache"]
    env["WORKBUDDY_STATE_DIR"] = dirs["wb_state"]
    env["WORKBUDDY_NOTIFY"] = "0"
    env["WB_NO_NOTIFY"] = "1"
    env["MI_COMMUNITY_CACHE"] = dirs["mi_cache"]
    env["MI_COMMUNITY_NOTIFY"] = "1"
    env["LY_NOTIFY"] = "1"
    env["TXBBS_ACCOUNT_FILE"] = dirs["txbbs_cache"]
    env["LXXF_TOKEN_CACHE"] = dirs["lxxf_tokens"]
    shared_lxxf_bank = os.path.join(STATE_ROOT_DIR, "shared_lxxf_answer_bank.json")
    local_lxxf_bank = os.path.join(dirs["cwd"], ".lxxf_answer_bank.json")
    env["LXXF_ANSWER_BANK"] = local_lxxf_bank
    lxxf_main_env = (os.getenv("YYB_LXXF_MAIN_REF") or os.getenv("LXXF_MAIN_REF") or "").strip()
    if lxxf_main_env:
        env["LXXF_MAIN_REF"] = lxxf_main_env
    if script_key == "lxxf":
        _seed_lxxf_local_answer_bank(shared_lxxf_bank, local_lxxf_bank)

    stdout_text = ""
    exit_code = -1
    timed_out = False

    try:
        with _RUN_SEMAPHORE:
            proc = subprocess.run(
                [sys.executable, staged_script_path],
                cwd=dirs["cwd"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout_sec,
                check=False,
            )
            exit_code = int(proc.returncode)
            stdout_text = (proc.stdout or b"").decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = 124
        raw_out = exc.stdout or b""
        stdout_text = (
            raw_out.decode("utf-8", errors="replace")
            if isinstance(raw_out, (bytes, bytearray))
            else str(raw_out)
        )
    finally:
        if script_key == "lxxf":
            try:
                _merge_lxxf_local_answer_bank(shared_lxxf_bank, local_lxxf_bank)
            except Exception:
                pass
        notifications = _read_captured_notifications(capture_path)
        try:
            os.remove(capture_path)
        except Exception:
            pass

    finished_at = int(time.time())
    duration_ms = int((time.monotonic() - t0) * 1000)
    status, summary, detail = _extract_summary_and_status(
        meta["name"], exit_code, timed_out, notifications, stdout_text
    )
    return {
        "script_key": script_key,
        "script_name": meta["name"],
        "source": source,
        "status": status,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "summary": summary,
        "detail": detail,
        "duration_ms": duration_ms,
        "started_at": started_at,
        "finished_at": finished_at,
    }


def sync_scripts_from_github(keys: Optional[List[str]] = None) -> Dict[str, Any]:
    """Safely download and syntax-verify whitelisted scripts from lcmovie/YYB-GO-Script-i."""
    target_keys = [k for k in (keys or list(SCRIPT_CATALOG.keys())) if k in SCRIPT_CATALOG]
    if not target_keys:
        raise ValueError("没有可同步的白名单脚本")

    opener = urllib.request.build_opener()
    results: List[Dict[str, Any]] = []
    updated_count = 0
    failed_count = 0

    with _SYNC_LOCK:
        os.makedirs(RUNTIME_SCRIPTS_DIR, exist_ok=True)
        for key in target_keys:
            meta = SCRIPT_CATALOG[key]
            filename = meta["filename"]
            url = f"{DEFAULT_GITHUB_RAW_BASE}/{filename}"
            try:
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "yyb-jdback-script-sync/1.0"},
                    method="GET",
                )
                with opener.open(req, timeout=25) as resp:
                    if int(getattr(resp, "status", 200)) != 200:
                        raise RuntimeError(f"HTTP {getattr(resp, 'status', 0)}")
                    raw = resp.read()
                if len(raw) < 200 or len(raw) > 2_000_000:
                    raise RuntimeError(f"异常脚本大小: {len(raw)} bytes")
                text = raw.decode("utf-8-sig").replace("\r\n", "\n")
                # Syntax check before touching disk
                compile(text, filename, "exec")
                clean_bytes = text.encode("utf-8")
                new_sha = hashlib.sha256(clean_bytes).hexdigest()[:12]

                target_path = os.path.join(RUNTIME_SCRIPTS_DIR, filename)
                old_sha = ""
                if os.path.isfile(target_path):
                    old_sha = hashlib.sha256(open(target_path, "rb").read()).hexdigest()[:12]
                if old_sha == new_sha:
                    results.append({"key": key, "filename": filename, "status": "unchanged", "sha256": new_sha})
                    continue

                tmp_path = target_path + ".tmp"
                with open(tmp_path, "wb") as fh:
                    fh.write(clean_bytes)
                os.replace(tmp_path, target_path)
                updated_count += 1
                results.append({"key": key, "filename": filename, "status": "updated", "sha256": new_sha})
            except Exception as exc:
                failed_count += 1
                results.append({"key": key, "filename": filename, "status": "error", "error": str(exc)[:200]})

    return {
        "ok": failed_count == 0,
        "updated": updated_count,
        "failed": failed_count,
        "results": results,
    }


def purge_account_state(yyb_server: str, ref: str) -> bool:
    """Remove the isolated per-account script state/cache directory on disk."""
    yyb_clean = str(yyb_server or "").strip().rstrip("/")
    ref_clean = str(ref or "").strip()
    if not yyb_clean or not ref_clean:
        return False
    digest = hashlib.sha256(f"{yyb_clean}|{ref_clean}".encode("utf-8")).hexdigest()[:16]
    target = os.path.abspath(os.path.join(STATE_ROOT_DIR, digest))
    root_abs = os.path.abspath(STATE_ROOT_DIR)
    # Guard against path traversal outside STATE_ROOT_DIR
    if not target.startswith(root_abs + os.sep):
        return False
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)
        return True
    return False
