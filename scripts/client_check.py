#!/usr/bin/env python3
"""
CloudMirror (云镜) - Local Read-Only Environment Observer & Snapshot Diff Tool.

Zero external dependencies (Python 3 stdlib only).
Default --scan is strictly read-only with 0 network calls and writes no files.
Explicit --snapshot writes a local 0600 JSON snapshot (refuses to overwrite unless --force).
Explicit --network sends up to 2 fallback HTTP requests to public IP lookup endpoints.
All locally computed identifier digests use truncated SHA-256 (for local diffing only, NOT anonymization).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import locale
import os
import platform
import re
import socket
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

# --- Reference pattern tables grounded in public teardowns (clearly separated from local extensions) ---

HOSTS_SENSITIVE_GROUPS = {
    "ours": ["claude.ai", "claude.com", "anthropic.com"],
    "captcha": ["hcaptcha.com", "challenges.cloudflare.com"],
    "telemetry": ["sentry.io", "datadoghq.com", "datadog.com", "statsig.com", "statsigapi.net"],
    "payments": ["stripe.com"],
}

# Separated by semantics per official Claude Code env var docs
TELEMETRY_ENV_SPECS = {
    "DISABLE_TELEMETRY": {"category": "usage_metrics", "non_empty_enables": True},
    "DISABLE_ERROR_REPORTING": {"category": "error_reporting", "non_empty_enables": True},
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": {"category": "nonessential_master_switch", "non_empty_enables": True},
    "DISABLE_NON_ESSENTIAL_MODEL_CALLS": {"category": "nonessential_model_calls", "non_empty_enables": True},
    "DO_NOT_TRACK": {"category": "do_not_track", "truthy_values": {"1", "true", "yes"}},
}

# Subset of publicly identified process name patterns from Symbolic Software teardown (matched on comm/basename ONLY)
PROCESS_CATEGORIES = {
    "api_relay_and_switcher": [
        "one-api", "new-api", "clewd", "cli-proxy-api", "sub2api",
        "cc-switch", "claude-relay", "litellm", "veloera",
    ],
    "proxy_and_vpn": [
        "clash", "mihomo", "v2ray", "xray", "sing-box", "surge",
        "shadowsocks", "ss-local", "hysteria", "trojan", "nekoray",
        "flclash", "v2rayn", "clash-verge",
    ],
    "remote_desktop": [
        "todesk", "sunlogin", "oray", "anydesk", "teamviewer", "rustdesk",
    ],
    "anti_detect_browser": [
        "adspower", "bitbrowser", "multilogin", "dolphin-anty", "hubstudio",
    ],
    "reverse_and_mitm": [
        "charles", "mitmproxy", "mitmdump", "fiddler", "proxyman",
        "wireshark", "frida", "ghidra", "ida64", "x64dbg",
    ],
}

# Explicitly separate Symbolic 27-port subset vs local low-specificity reference ports
REVERSED_SAMPLE_PORTS = {
    7890: "Clash / Mihomo default mixed/HTTP proxy (sample subset)",
    7891: "Clash SOCKS proxy (sample subset)",
    7897: "Clash Verge mixed proxy (sample subset)",
    1080: "Common SOCKS proxy (sample subset)",
    10808: "v2rayN / Xray SOCKS proxy (sample subset)",
    10809: "v2rayN / Xray HTTP proxy (sample subset)",
    8317: "CLIProxyAPI / relay default port (sample subset)",
    19198: "Known relay/proxy pool port (sample subset)",
    47810: "Known local proxy/bridge port (sample subset)",
}

LOCAL_EXTENSION_PORTS = {
    20170: "v2rayA proxy (local extension)",
    3000: "Common dev server / One-API (low specificity, local extension)",
    8080: "Common dev server / HTTP proxy (low specificity, local extension)",
    8888: "Jupyter / Charles / Fiddler (low specificity, local extension)",
}

CLOUD_OR_VIRT_HINTS = [
    "kvm", "qemu", "vmware", "virtualbox", "vbox", "xen", "hyper-v",
    "amazon", "ec2", "google compute", "microsoft corporation",
    "alibaba", "aliyun", "tencent", "digitalocean", "hetzner", "linode", "vultr",
    "macstadium", "scaleway", "tart", "parallels",
]


def sha256_short(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return "sha256:" + hashlib.sha256(cleaned.encode("utf-8", errors="ignore")).hexdigest()[:16]


def run_cmd(cmd: list[str], timeout: float = 3.0) -> tuple[bool, str]:
    try:
        out = subprocess.check_output(
            cmd, stderr=subprocess.DEVNULL, timeout=timeout, text=True
        )
        return True, out.strip()
    except Exception:
        return False, ""


def get_timezone_info() -> dict[str, Any]:
    now_local = datetime.datetime.now().astimezone()
    offset = now_local.utcoffset()
    offset_hours = round(offset.total_seconds() / 3600, 2) if offset else 0.0
    tz_abbr = str(now_local.tzinfo)
    iana_tz = os.environ.get("TZ", "")
    if not iana_tz and Path("/etc/localtime").is_symlink():
        try:
            target = str(Path("/etc/localtime").resolve())
            if "zoneinfo/" in target:
                iana_tz = target.split("zoneinfo/", 1)[1]
        except Exception:
            pass
    if not iana_tz and Path("/etc/timezone").exists():
        try:
            iana_tz = Path("/etc/timezone").read_text(encoding="utf-8").strip()
        except Exception:
            pass
    return {
        "tz_abbr": tz_abbr,
        "iana_tz": iana_tz or "unknown",
        "utc_offset_hours": offset_hours,
    }


def get_locale_info() -> dict[str, Any]:
    lang = os.environ.get("LANG", "") or os.environ.get("LC_ALL", "")
    try:
        sys_loc = locale.getlocale()
    except Exception:
        sys_loc = (None, None)
    install_lang = "unavailable"
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        ok, val = run_cmd(["defaults", "read", "-g", "AppleLocale"])
        install_lang = val if ok and val else "unavailable"
    elif sys_name == "windows":
        ok, val = run_cmd([
            "reg", "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language",
            "/v", "InstallLanguage",
        ])
        if ok and val:
            m = re.search(r"InstallLanguage\s+REG_SZ\s+(\S+)", val)
            install_lang = m.group(1) if m else "readable_unparsed"
    return {
        "env_lang": lang or "unset",
        "python_locale": sys_loc[0] or "unknown",
        "os_install_or_apple_locale": install_lang,
    }


def detect_virtualization_and_cloud() -> dict[str, Any]:
    hints: list[str] = []
    sys_name = platform.system().lower()
    is_docker = Path("/.dockerenv").exists()
    is_wsl = False

    if is_docker:
        hints.append("docker_container")

    if sys_name == "linux":
        for p in [
            "/sys/class/dmi/id/product_name",
            "/sys/class/dmi/id/sys_vendor",
            "/sys/class/dmi/id/bios_vendor",
            "/proc/version",
        ]:
            fp = Path(p)
            if fp.exists():
                try:
                    txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
                    if "microsoft" in txt and "wsl" in txt:
                        is_wsl = True
                        hints.append("wsl")
                    for kw in CLOUD_OR_VIRT_HINTS:
                        if kw in txt and kw not in hints:
                            hints.append(kw)
                except Exception:
                    pass
        ok, virt = run_cmd(["systemd-detect-virt"])
        if ok and virt and virt != "none" and virt not in hints:
            hints.append(f"systemd_virt:{virt}")
    elif sys_name == "darwin":
        ok_m, model = run_cmd(["sysctl", "-n", "hw.model"])
        ok_h, hv = run_cmd(["sysctl", "-n", "kern.hv_vmm_present"])
        if ok_h and hv == "1":
            hints.append("macos_vm_hypervisor")
        if ok_m:
            ml = model.lower()
            for kw in ["virtualmac", "vmware", "parallels", "tart"]:
                if kw in ml:
                    hints.append(kw)
        for daemon in ["/Library/LaunchDaemons/com.amazon.ec2", "/Library/LaunchDaemons/com.macstadium"]:
            if Path(daemon).exists():
                hints.append(f"cloud_mac_daemon:{Path(daemon).name}")
    elif sys_name == "windows":
        ok_cs, cs = run_cmd(["wmic", "computersystem", "get", "manufacturer,model"])
        if ok_cs:
            csl = cs.lower()
            for kw in CLOUD_OR_VIRT_HINTS:
                if kw in csl and kw not in hints:
                    hints.append(kw)

    return {
        "os": platform.system(),
        "no_gui_display_env": (sys_name == "linux" and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY")),
        "is_docker": is_docker,
        "is_wsl": is_wsl,
        "virtualization_or_cloud_hints": sorted(set(hints)),
    }


def domain_label_match(hostname: str, target_domain: str) -> bool:
    """Strict label-boundary domain match (prevents notanthropic.com matching anthropic.com)."""
    h = hostname.rstrip(".").lower()
    t = target_domain.rstrip(".").lower()
    return h == t or h.endswith("." + t)


def classify_hosts_target_ip(ip_str: str) -> str:
    ip = ip_str.strip().lower()
    if ip in ("0.0.0.0", "::", "::0", "127.0.0.1", "::1") or ip.startswith("127."):
        return "loopback_or_sinkhole"
    return "custom_ip_mapping"


def check_hosts_overrides() -> dict[str, Any]:
    sys_name = platform.system().lower()
    hosts_path = Path(r"C:\Windows\System32\drivers\etc\hosts") if sys_name == "windows" else Path("/etc/hosts")
    hits: dict[str, list[dict[str, str]]] = {k: [] for k in HOSTS_SENSITIVE_GROUPS}
    if not hosts_path.exists():
        return {"state": "absent", "readable": False, "hits": hits, "any_hit": False}
    try:
        content = hosts_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return {"state": "read_error", "readable": False, "hits": hits, "any_hit": False}

    seen: set[tuple[str, str, str]] = set()
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        target_type = classify_hosts_target_ip(parts[0])
        hosts_in_line = parts[1:]
        for group, domains in HOSTS_SENSITIVE_GROUPS.items():
            for d in domains:
                for h in hosts_in_line:
                    if domain_label_match(h, d):
                        key = (group, d, target_type)
                        if key not in seen:
                            seen.add(key)
                            hits[group].append({"matched_domain": d, "mapping_type": target_type})
    any_hit = any(bool(v) for v in hits.values())
    return {"state": "readable", "readable": True, "hits": hits, "any_hit": any_hit}


def eval_telemetry_flag(name: str, raw_val: Any) -> bool:
    if raw_val is None:
        return False
    s = str(raw_val).strip()
    spec = TELEMETRY_ENV_SPECS[name]
    if spec.get("non_empty_enables"):
        return len(s) > 0
    return s.lower() in spec.get("truthy_values", set())


def check_telemetry_env_flags() -> dict[str, Any]:
    shell_flags: dict[str, dict[str, Any]] = {}
    for k, spec in TELEMETRY_ENV_SPECS.items():
        if k in os.environ:
            val = os.environ.get(k)
            active = eval_telemetry_flag(k, val)
            if active:
                shell_flags[k] = {"category": spec["category"], "state": "SET(redacted)"}

    home = Path.home()
    config_dir = Path(os.environ["CLAUDE_CONFIG_DIR"]).expanduser() if os.environ.get("CLAUDE_CONFIG_DIR") else (home / ".claude")
    settings_flags: dict[str, dict[str, Any]] = {}
    settings_path = config_dir / "settings.json"
    settings_state = "absent"
    if settings_path.exists():
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8"))
            settings_state = "readable"
            env_obj = data.get("env", {}) if isinstance(data, dict) else {}
            if isinstance(env_obj, dict):
                for k, spec in TELEMETRY_ENV_SPECS.items():
                    if k in env_obj and eval_telemetry_flag(k, env_obj.get(k)):
                        settings_flags[k] = {"category": spec["category"], "state": "SET(redacted)"}
        except Exception:
            settings_state = "read_error"

    return {
        "scope_note": "仅检查当前进程环境变量与用户级 settings.json（不包含项目级/托管级配置覆盖）",
        "settings_file_state": settings_state,
        "shell_env_active": shell_flags,
        "settings_env_active": settings_flags,
        "any_opt_out_active": bool(shell_flags or settings_flags),
    }


def check_claude_clients_and_artifacts() -> dict[str, Any]:
    home = Path.home()
    sys_name = platform.system().lower()
    config_dir = Path(os.environ["CLAUDE_CONFIG_DIR"]).expanduser() if os.environ.get("CLAUDE_CONFIG_DIR") else (home / ".claude")

    desktop_candidates: list[Path] = []
    if sys_name == "darwin":
        desktop_candidates = [
            Path("/Applications/Claude.app"),
            home / "Applications" / "Claude.app",
            home / "Library" / "Application Support" / "Claude",
        ]
    elif sys_name == "windows":
        appdata = Path(os.environ.get("APPDATA", ""))
        localappdata = Path(os.environ.get("LOCALAPPDATA", ""))
        desktop_candidates = [
            appdata / "Claude",
            localappdata / "AnthropicClaude",
            localappdata / "Programs" / "Claude",
        ]
    else:
        desktop_candidates = [
            home / ".config" / "Claude",
            home / ".local" / "share" / "Claude",
        ]

    desktop_found = [p.name for p in desktop_candidates if str(p) and p.exists()]
    desktop_data_dirs = [p for p in desktop_candidates if p.is_dir() and "Claude" in p.name]
    desktop_state_files_found: list[str] = []
    for d in desktop_data_dirs:
        for fname in ("Local State", "Cookies", "Network"):
            if (d / fname).exists() and fname not in desktop_state_files_found:
                desktop_state_files_found.append(fname)

    claude_json = home / ".claude.json"
    if not claude_json.exists() and (config_dir / ".claude.json").exists():
        claude_json = config_dir / ".claude.json"

    claude_json_info: dict[str, Any] = {
        "state": "absent",
        "size_kb": 0.0,
        "has_user_id": False,
        "user_id_digest": None,
        "has_growthbook_cache": False,
    }
    if claude_json.exists():
        try:
            st = claude_json.stat()
            claude_json_info["state"] = "readable"
            claude_json_info["size_kb"] = round(st.st_size / 1024.0, 1)
            raw = json.loads(claude_json.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw, dict):
                uid = raw.get("userID")
                claude_json_info["has_user_id"] = bool(uid)
                claude_json_info["user_id_digest"] = sha256_short(str(uid)) if uid else None
                claude_json_info["has_growthbook_cache"] = bool(raw.get("cachedGrowthBookFeatures"))
        except Exception:
            claude_json_info["state"] = "read_error"

    ok_cli, cli_path = run_cmd(["which", "claude"]) if sys_name != "windows" else run_cmd(["where", "claude"])

    return {
        "claude_desktop_present": bool(desktop_found),
        "claude_desktop_markers": desktop_found,
        "claude_desktop_state_files": sorted(desktop_state_files_found),
        "claude_cli_installed": bool(ok_cli and cli_path),
        "claude_json": claude_json_info,
        "claude_projects_dir_exists": (config_dir / "projects").is_dir(),
    }


def check_processes_and_ports() -> dict[str, Any]:
    """Match process executable names ONLY (never full argv/log paths) and separate sample vs extension ports."""
    sys_name = platform.system().lower()
    proc_names: list[str] = []
    proc_state = "readable"

    if sys_name == "windows":
        ok, out = run_cmd(["tasklist", "/FO", "CSV", "/NH"])
        if not ok:
            proc_state = "read_error"
        else:
            for ln in out.splitlines():
                m = re.match(r'^"([^"]+)"', ln.strip())
                if m:
                    name = m.group(1).lower()
                    if name.endswith(".exe"):
                        name = name[:-4]
                    proc_names.append(name)
    else:
        ok, out = run_cmd(["ps", "-eo", "comm="])
        if not ok:
            proc_state = "read_error"
        else:
            for ln in out.splitlines():
                base = os.path.basename(ln.strip()).lower()
                if base:
                    proc_names.append(base)

    proc_hits: dict[str, list[str]] = {}
    unique_procs = set(proc_names)
    for cat, keywords in PROCESS_CATEGORIES.items():
        matched: list[str] = []
        for kw in keywords:
            pat = re.compile(r"^" + re.escape(kw) + r"($|[-_.])")
            if any(pat.search(p) for p in unique_procs):
                matched.append(kw)
        if matched:
            proc_hits[cat] = sorted(set(matched))

    # Listening TCP ports (read-only)
    listening_ports: set[int] = set()
    port_state = "readable"
    if sys_name == "linux":
        ok, out = run_cmd(["ss", "-tlnH"])
        if not ok:
            ok, out = run_cmd(["netstat", "-tln"])
        if not ok:
            port_state = "read_error"
        else:
            for m in re.finditer(r":(\d+)\s", out):
                listening_ports.add(int(m.group(1)))
    elif sys_name == "darwin":
        ok, out = run_cmd(["lsof", "-iTCP", "-sTCP:LISTEN", "-nP"])
        if not ok:
            ok, out = run_cmd(["netstat", "-an", "-p", "tcp"])
        if not ok:
            port_state = "read_error"
        else:
            for m in re.finditer(r"[:.](\d+)\s", out):
                listening_ports.add(int(m.group(1)))
    elif sys_name == "windows":
        ok, out = run_cmd(["netstat", "-ano", "-p", "TCP"])
        if not ok:
            port_state = "read_error"
        else:
            for ln in out.splitlines():
                if "LISTENING" in ln:
                    m = re.search(r":(\d+)\s", ln)
                    if m:
                        listening_ports.add(int(m.group(1)))

    sample_port_hits = [
        {"port": p, "source": "reversed_sample_subset", "note": REVERSED_SAMPLE_PORTS[p]}
        for p in sorted(listening_ports)
        if p in REVERSED_SAMPLE_PORTS
    ]
    extension_port_hits = [
        {"port": p, "source": "local_extension", "note": LOCAL_EXTENSION_PORTS[p]}
        for p in sorted(listening_ports)
        if p in LOCAL_EXTENSION_PORTS
    ]

    proxy_envs = {
        k: "SET(redacted)"
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]
        if os.environ.get(k)
    }

    return {
        "process_scan_state": proc_state,
        "process_hits": proc_hits,
        "port_scan_state": port_state,
        "sample_port_hits": sample_port_hits,
        "extension_port_hits": extension_port_hits,
        "proxy_env_vars": proxy_envs,
    }


def check_network_egress() -> dict[str, Any]:
    """Explicit --network only: tries up to 2 public IP endpoints (endpoints observe egress IP)."""
    endpoints = [
        ("https://ipinfo.io/json", "ipinfo.io"),
        ("https://ipapi.co/json/", "ipapi.co"),
    ]
    attempted: list[str] = []
    for url, src in endpoints:
        attempted.append(src)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "CloudMirror/1.1"})
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            country = data.get("country") or data.get("country_code") or "unknown"
            tz = data.get("timezone") or "unknown"
            org = data.get("org") or data.get("asn") or "unknown"
            ip_val = data.get("ip") or ""
            return {
                "checked": True,
                "attempted_endpoints": attempted,
                "source": src,
                "privacy_note": f"已向第三方 {src} 发起查询，对端可见本次出口 IP",
                "egress_country": country,
                "egress_timezone": tz,
                "egress_asn_org": org,
                "egress_ip_digest": sha256_short(ip_val),
            }
        except Exception:
            continue
    return {
        "checked": False,
        "attempted_endpoints": attempted,
        "error": "egress_lookup_failed",
    }


def make_anchor(value: str | None, state: str, source: str) -> dict[str, Any]:
    return {"state": state, "digest": value, "source": source}


def collect_device_anchors() -> dict[str, Any]:
    """Collect structured local identifier digests with explicit state & source for reliable --diff."""
    sys_name = platform.system().lower()
    anchors: dict[str, dict[str, Any]] = {}

    # 1. OS Machine ID
    if sys_name == "linux":
        mid_val, mid_state, mid_src = None, "absent", "/etc/machine-id"
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
            fp = Path(p)
            if fp.exists():
                mid_src = p
                try:
                    raw = fp.read_text(encoding="utf-8", errors="ignore").strip()
                    if raw:
                        mid_val, mid_state = sha256_short(raw), "present"
                        break
                except Exception:
                    mid_state = "read_error"
        anchors["os_machine_id"] = make_anchor(mid_val, mid_state, mid_src)
    elif sys_name == "darwin":
        ok, out = run_cmd(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out) if ok else None
        if m:
            anchors["os_machine_id"] = make_anchor(sha256_short(m.group(1)), "present", "ioreg:IOPlatformUUID")
        else:
            anchors["os_machine_id"] = make_anchor(None, "read_error", "ioreg:IOPlatformUUID")
    elif sys_name == "windows":
        ok, out = run_cmd(["reg", "query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
        m = re.search(r"MachineGuid\s+REG_SZ\s+(\S+)", out) if ok else None
        if m:
            anchors["os_machine_id"] = make_anchor(sha256_short(m.group(1)), "present", "registry:MachineGuid")
        else:
            anchors["os_machine_id"] = make_anchor(None, "read_error", "registry:MachineGuid")
    else:
        anchors["os_machine_id"] = make_anchor(None, "unsupported", sys_name)

    # 2. Separate DMI/Hardware serial vs disk/fs UUIDs (avoid conflating permission or mount changes)
    if sys_name == "linux":
        dmi_parts: list[str] = []
        dmi_sources: list[str] = []
        dmi_read_errors = 0
        for p in ["/sys/class/dmi/id/product_uuid", "/sys/class/dmi/id/board_serial", "/sys/class/dmi/id/product_serial"]:
            fp = Path(p)
            if fp.exists():
                try:
                    v = fp.read_text(encoding="utf-8", errors="ignore").strip()
                    if v:
                        dmi_parts.append(f"{fp.name}={v}")
                        dmi_sources.append(fp.name)
                except Exception:
                    dmi_read_errors += 1
        if dmi_parts:
            anchors["hardware_dmi_serial"] = make_anchor(sha256_short("|".join(dmi_parts)), "present", "dmi:" + ",".join(dmi_sources))
        elif dmi_read_errors > 0:
            anchors["hardware_dmi_serial"] = make_anchor(None, "read_error", "dmi:permission_denied")
        else:
            anchors["hardware_dmi_serial"] = make_anchor(None, "absent", "dmi:none")

        disk_dir = Path("/dev/disk/by-uuid")
        if disk_dir.is_dir():
            try:
                uuids = sorted(x.name for x in disk_dir.iterdir())
                if uuids:
                    anchors["filesystem_uuids"] = make_anchor(sha256_short(",".join(uuids)), "present", f"/dev/disk/by-uuid({len(uuids)})")
                else:
                    anchors["filesystem_uuids"] = make_anchor(None, "absent", "/dev/disk/by-uuid")
            except Exception:
                anchors["filesystem_uuids"] = make_anchor(None, "read_error", "/dev/disk/by-uuid")
        else:
            anchors["filesystem_uuids"] = make_anchor(None, "absent", "/dev/disk/by-uuid")
    elif sys_name == "darwin":
        ok, out = run_cmd(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        m = re.search(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', out) if ok else None
        anchors["hardware_dmi_serial"] = make_anchor(
            sha256_short(m.group(1)) if m else None,
            "present" if m else "read_error",
            "ioreg:IOPlatformSerialNumber",
        )
        anchors["filesystem_uuids"] = make_anchor(None, "unsupported", "darwin")
    elif sys_name == "windows":
        ok_b, bios = run_cmd(["wmic", "bios", "get", "serialnumber"])
        ok_c, csprod = run_cmd(["wmic", "csproduct", "get", "uuid"])
        parts = [x for ok_x, x in [(ok_b, bios), (ok_c, csprod)] if ok_x and x]
        anchors["hardware_dmi_serial"] = make_anchor(
            sha256_short("|".join(parts)) if parts else None,
            "present" if parts else "read_error",
            "wmic:bios+csproduct",
        )
        anchors["filesystem_uuids"] = make_anchor(None, "unsupported", "windows")
    else:
        anchors["hardware_dmi_serial"] = make_anchor(None, "unsupported", sys_name)
        anchors["filesystem_uuids"] = make_anchor(None, "unsupported", sys_name)

    # 3. Default gateway router MAC (explicit route -> exact neighbor IP lookup; never pick first arp entry!)
    if sys_name == "linux":
        ok_r, route_out = run_cmd(["ip", "route", "show", "default"])
        m = re.search(r"default via (\S+)", route_out) if ok_r else None
        if not ok_r:
            anchors["default_gateway_router_mac"] = make_anchor(None, "read_error", "ip-route")
        elif not m:
            anchors["default_gateway_router_mac"] = make_anchor(None, "absent", "ip-route:no-default-gw")
        else:
            gw_ip = m.group(1)
            gw_mac = ""
            arp_file = Path("/proc/net/arp")
            if arp_file.exists():
                try:
                    for ln in arp_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        cols = ln.split()
                        if len(cols) >= 4 and cols[0] == gw_ip and cols[3] != "00:00:00:00:00:00":
                            gw_mac = cols[3].lower()
                            break
                except Exception:
                    pass
            anchors["default_gateway_router_mac"] = make_anchor(
                sha256_short(gw_mac) if gw_mac else None,
                "present" if gw_mac else "absent",
                "linux:/proc/net/arp(default-gw)",
            )
    elif sys_name == "darwin":
        ok_r, gw_out = run_cmd(["route", "-n", "get", "default"])
        m = re.search(r"gateway:\s*(\S+)", gw_out) if ok_r else None
        if not ok_r or not m:
            anchors["default_gateway_router_mac"] = make_anchor(None, "absent" if ok_r else "read_error", "darwin:route")
        else:
            ok_a, arp_out = run_cmd(["arp", "-n", m.group(1)])
            mm = re.search(r"at\s+([0-9a-f:]+)", arp_out, re.I) if ok_a else None
            anchors["default_gateway_router_mac"] = make_anchor(
                sha256_short(mm.group(1).lower()) if mm else None,
                "present" if mm else "absent",
                "darwin:arp(default-gw)",
            )
    elif sys_name == "windows":
        ok_r, r_out = run_cmd(["route", "print", "0.0.0.0"])
        gw_ip = ""
        if ok_r:
            for ln in r_out.splitlines():
                cols = ln.split()
                if len(cols) >= 3 and cols[0] == "0.0.0.0" and cols[1] == "0.0.0.0":
                    gw_ip = cols[2]
                    break
        if not gw_ip:
            anchors["default_gateway_router_mac"] = make_anchor(None, "absent" if ok_r else "read_error", "windows:route")
        else:
            ok_a, arp_out = run_cmd(["arp", "-a", gw_ip])
            mm = re.search(re.escape(gw_ip) + r"\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})", arp_out, re.I) if ok_a else None
            anchors["default_gateway_router_mac"] = make_anchor(
                sha256_short(mm.group(1).lower().replace("-", ":")) if mm else None,
                "present" if mm else "absent",
                "windows:arp(default-gw)",
            )
    else:
        anchors["default_gateway_router_mac"] = make_anchor(None, "unsupported", sys_name)

    # 4. Primary NIC MAC (only via default-route interface; avoid unreliable uuid.getnode() fallback)
    if sys_name == "linux":
        ok_r, route_out = run_cmd(["ip", "route", "show", "default"])
        m = re.search(r"dev\s+(\S+)", route_out) if ok_r else None
        if m:
            addr_file = Path(f"/sys/class/net/{m.group(1)}/address")
            if addr_file.exists():
                try:
                    nic_mac = addr_file.read_text(encoding="utf-8").strip().lower()
                    anchors["default_route_nic_mac"] = make_anchor(sha256_short(nic_mac), "present", "linux:sysfs-default-nic")
                except Exception:
                    anchors["default_route_nic_mac"] = make_anchor(None, "read_error", "linux:sysfs-default-nic")
            else:
                anchors["default_route_nic_mac"] = make_anchor(None, "absent", "linux:sysfs-default-nic")
        else:
            anchors["default_route_nic_mac"] = make_anchor(None, "absent" if ok_r else "read_error", "linux:default-route")
    elif sys_name == "darwin":
        ok_r, gw_out = run_cmd(["route", "-n", "get", "default"])
        m = re.search(r"interface:\s*(\S+)", gw_out) if ok_r else None
        if m:
            ok_i, if_out = run_cmd(["ifconfig", m.group(1)])
            mm = re.search(r"ether\s+([0-9a-f:]+)", if_out, re.I) if ok_i else None
            anchors["default_route_nic_mac"] = make_anchor(
                sha256_short(mm.group(1).lower()) if mm else None,
                "present" if mm else "read_error",
                "darwin:ifconfig-default-nic",
            )
        else:
            anchors["default_route_nic_mac"] = make_anchor(None, "absent" if ok_r else "read_error", "darwin:default-route")
    else:
        anchors["default_route_nic_mac"] = make_anchor(None, "unsupported", sys_name)

    # 5. Hostname & Local Claude state anchors
    anchors["hostname"] = make_anchor(sha256_short(socket.gethostname()), "present", "socket.gethostname")
    clients = check_claude_clients_and_artifacts()
    cj = clients["claude_json"]
    if cj["state"] == "readable" and cj["user_id_digest"]:
        anchors["claude_json_user_id"] = make_anchor(cj["user_id_digest"], "present", "claude.json:userID")
    elif cj["state"] == "read_error":
        anchors["claude_json_user_id"] = make_anchor(None, "read_error", "claude.json:userID")
    else:
        anchors["claude_json_user_id"] = make_anchor(None, "absent", "claude.json:userID")

    desktop_files = clients["claude_desktop_state_files"]
    anchors["claude_desktop_state_dir"] = make_anchor(
        sha256_short(",".join(desktop_files)) if desktop_files else None,
        "present" if desktop_files else "absent",
        "desktop:state-file-presence-only",
    )

    tz = get_timezone_info()
    loc = get_locale_info()
    anchors["timezone_and_locale"] = make_anchor(
        sha256_short(f"{tz['iana_tz']}|{tz['utc_offset_hours']}|{loc['os_install_or_apple_locale']}"),
        "present",
        "os:tz+locale",
    )

    return {
        "schema": "cloud-mirror.snapshot.v2",
        "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "os": platform.system(),
        "digest_note": "所有 digest 均为云镜本地截断 SHA-256，仅用于两次本地快照对比，不构成匿名化。",
        "anchors": anchors,
    }


def build_scan_report(include_network: bool = False) -> dict[str, Any]:
    tz = get_timezone_info()
    loc = get_locale_info()
    virt = detect_virtualization_and_cloud()
    hosts = check_hosts_overrides()
    tel = check_telemetry_env_flags()
    clients = check_claude_clients_and_artifacts()
    proc_ports = check_processes_and_ports()
    net = check_network_egress() if include_network else {"checked": False, "note": "offline_default"}

    observations: list[dict[str, str]] = []

    if not hosts["readable"]:
        observations.append({
            "status": "UNKNOWN",
            "category": "hosts_file",
            "evidence_level": "B 样本静态能力",
            "summary": f"无法读取系统 hosts 文件（状态：{hosts['state']}），本项结果未知。",
        })
    elif hosts["any_hit"]:
        observations.append({
            "status": "OBSERVED",
            "category": "hosts_override",
            "evidence_level": "B 样本静态能力 (Umber Finch 四类域名模式)",
            "summary": f"在 hosts 文件中观察到相关域名解析覆盖（{[k for k, v in hosts['hits'].items() if v]}）。说明：仅表示存在本地解析记录，不自动推断意图或平台处罚权重。",
        })

    if tel["any_opt_out_active"]:
        observations.append({
            "status": "OBSERVED",
            "category": "telemetry_opt_out",
            "evidence_level": "A 官方环境变量选项",
            "summary": f"检测到已启用的官方遥测/错误报告/非必要流量退出开关（键名：{sorted(set(tel['shell_env_active']) | set(tel['settings_env_active']))}）。说明：现有证据不能证明启用官方开关会扣分，但关闭使用统计后连接 IP、账号与请求上下文仍会发往服务端。",
        })

    if clients["claude_desktop_present"]:
        observations.append({
            "status": "OBSERVED",
            "category": "claude_desktop_installed",
            "evidence_level": "A 官方公告 + B 样本逆向",
            "summary": "本机存在 Claude Desktop 安装或本地状态目录。桌面端具备完整用户态系统权限，此前曾涉及 Umber Finch 测试与 Sift 标题误传，建议保持版本更新并留意官方公告。",
        })

    if proc_ports["process_hits"] or proc_ports["sample_port_hits"]:
        ctx = "本机存在 Desktop 目录" if clients["claude_desktop_present"] else "当前未检出 Desktop 目录（CLI 样本目前未见 Umber Finch，但具备本地进程权限）"
        observations.append({
            "status": "OBSERVED",
            "category": "process_or_sample_port_match",
            "evidence_level": "B 样本静态能力 (进程名/端口子集)",
            "summary": f"本机观察到与逆向样本模式匹配的进程或监听端口（进程类：{list(proc_ports['process_hits'].keys())}，样本端口：{[p['port'] for p in proc_ports['sample_port_hits']]}）。环境说明：{ctx}；进程/端口本身存在多种正当用途。",
        })

    if proc_ports["extension_port_hits"]:
        observations.append({
            "status": "NOTE",
            "category": "low_specificity_port",
            "evidence_level": "本地扩展提示（非逆向样本端口表）",
            "summary": f"检测到常见开发/代理扩展端口监听（{[p['port'] for p in proc_ports['extension_port_hits']]}），常见于本地开发服务，特异性低。",
        })

    if virt["virtualization_or_cloud_hints"]:
        observations.append({
            "status": "NOTE",
            "category": "virtualization_or_cloud",
            "evidence_level": "B 样本静态能力",
            "summary": f"观察到虚拟化/容器特征（{virt['virtualization_or_cloud_hints']}）；大量合规开发者在虚拟机或容器中运行工具，单点无定性结论。",
        })

    if net.get("checked") and net.get("egress_timezone") not in ("unknown", "") and tz["iana_tz"] != "unknown":
        if net["egress_timezone"] != tz["iana_tz"]:
            observations.append({
                "status": "OBSERVED",
                "category": "timezone_difference",
                "evidence_level": "本地观察（网络出口 vs 系统时区）",
                "summary": f"系统时区 ({tz['iana_tz']}) 与出口查询返回时区 ({net['egress_timezone']} / {net['egress_country']}) 字符不同；旅行、时区别名或远程服务器均可能造成该差异。",
            })

    if clients["claude_json"]["state"] == "readable":
        observations.append({
            "status": "NOTE",
            "category": "claude_json_state",
            "evidence_level": "B/C CLI 本地状态文件",
            "summary": f"检测到 ~/.claude.json（大小 {clients['claude_json']['size_kb']} KB，含本地随机 userID={clients['claude_json']['has_user_id']}）。",
        })

    return {
        "tool": "CloudMirror (云镜)",
        "schema": "cloud-mirror.scan.v2",
        "scanned_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "disclaimer": "仅报告本机可观察项与公开资料对照结果；无法判断服务端是否关联账号或预测封禁。分享前请优先使用 --card 脱敏卡片。",
        "local_environment_baseline": {
            "timezone": tz,
            "locale": loc,
            "environment": virt,
            "network_egress": net,
        },
        "client_surface_observations": {
            "hosts_overrides": hosts,
            "telemetry_opt_out": tel,
            "claude_clients": clients,
            "processes_and_ports": proc_ports,
        },
        "unobservable_server_boundary": [
            "出口 IP/网络段在服务端侧的历史信誉与共享状况",
            "手机号、支付方式与账号历史记录",
            "服务端多请求关联、分类器与审核/申诉处置",
            "平台覆盖率、灰度发布与延迟执行时序",
        ],
        "observations": observations,
    }


def render_redacted_card(report: dict[str, Any]) -> str:
    obs = report["observations"]
    observed_n = sum(1 for x in obs if x["status"] == "OBSERVED")
    note_n = sum(1 for x in obs if x["status"] == "NOTE")
    unknown_n = sum(1 for x in obs if x["status"] == "UNKNOWN")

    env = report["local_environment_baseline"]["environment"]
    tz = report["local_environment_baseline"]["timezone"]
    clients = report["client_surface_observations"]["claude_clients"]
    tel = report["client_surface_observations"]["telemetry_opt_out"]
    hosts = report["client_surface_observations"]["hosts_overrides"]

    surface = []
    if clients["claude_desktop_present"]:
        surface.append("Desktop")
    if clients["claude_cli_installed"]:
        surface.append("CLI")
    surface_str = " + ".join(surface) if surface else "未检出本地客户端"

    if not hosts["readable"]:
        hosts_str = "未知(不可读)"
    else:
        hosts_str = "有覆盖" if hosts["any_hit"] else "无敏感覆盖"

    tel_str = "已启用退出开关" if tel["any_opt_out_active"] else "默认未设退出"

    lines = [
        "┌──────────────────────────────────────────────────────────┐",
        "│  CloudMirror（云镜）· 本地环境脱敏观察卡                  │",
        "├──────────────────────────────────────────────────────────┤",
        f"│  系统形态 : {env['os']} ({'无图形显示变量' if env['no_gui_display_env'] else '常规'}) | UTC{tz['utc_offset_hours']:+.1f}",
        f"│  本地端面 : {surface_str}",
        f"│  关键项   : hosts={hosts_str} | 遥测={tel_str}",
        f"│  观察统计 : 已观察 {observed_n} 项 | 提示 {note_n} 项 | 未知 {unknown_n} 项",
        "├──────────────────────────────────────────────────────────┤",
        "│  边界说明 : 仅复核本机已观察项，无法判断服务端关联或预测  │",
        "│            封禁。完整 JSON 含本地细节，请勿直接对外转发。 │",
        "└──────────────────────────────────────────────────────────┘",
    ]
    return "\n".join(lines)


def diff_snapshots(before_path: Path) -> dict[str, Any]:
    try:
        before = json.loads(before_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"error": f"failed_to_parse_snapshot: {exc}"}

    if not isinstance(before, dict) or before.get("schema") != "cloud-mirror.snapshot.v2":
        return {
            "error": "invalid_snapshot_schema",
            "detail": "快照文件缺少有效的 cloud-mirror.snapshot.v2 结构，拒绝给出对比结论。",
        }

    b_anchors = before.get("anchors")
    if not isinstance(b_anchors, dict) or not b_anchors:
        return {
            "error": "empty_snapshot_anchors",
            "detail": "旧快照中无有效锚点记录，无法对比。",
        }

    after = collect_device_anchors()
    a_anchors = after["anchors"]

    details: list[dict[str, Any]] = []
    counts = {"UNCHANGED": 0, "CHANGED": 0, "CONFIRMED_REMOVED": 0, "ADDED": 0, "INCOMPARABLE": 0}
    unchanged_keys: list[str] = []

    for key in sorted(set(b_anchors.keys()) | set(a_anchors.keys())):
        b_item = b_anchors.get(key) if isinstance(b_anchors.get(key), dict) else None
        a_item = a_anchors.get(key) if isinstance(a_anchors.get(key), dict) else None
        b_state = b_item.get("state") if b_item else "missing"
        a_state = a_item.get("state") if a_item else "missing"
        b_dig = b_item.get("digest") if b_item else None
        a_dig = a_item.get("digest") if a_item else None
        b_src = b_item.get("source") if b_item else None
        a_src = a_item.get("source") if a_item else None

        if b_state in ("read_error", "unsupported", "missing") or a_state in ("read_error", "unsupported", "missing"):
            status = "INCOMPARABLE"
            note = f"状态不可直接对比 (before={b_state}, after={a_state})"
        elif b_state == "absent" and a_state == "absent":
            status = "INCOMPARABLE"
            note = "两次均确认不存在"
        elif b_state == "present" and a_state == "absent":
            status = "CONFIRMED_REMOVED"
            note = "旧快照存在，本次确认已不存在"
        elif b_state == "absent" and a_state == "present":
            status = "ADDED"
            note = "旧快照不存在，本次新增存在"
        elif b_src != a_src:
            status = "INCOMPARABLE"
            note = f"采集来源发生变化 ({b_src} -> {a_src})，不能直接判定硬件变更"
        elif b_dig == a_dig:
            status = "UNCHANGED"
            unchanged_keys.append(key)
            note = "两次采集来源与摘要完全一致"
        else:
            status = "CHANGED"
            note = "两次采集来源一致且摘要已变化"

        counts[status] += 1
        details.append({
            "anchor": key,
            "status": status,
            "note": note,
            "before": b_item,
            "after": a_item,
        })

    if before.get("os") != after.get("os"):
        summary = f"跨操作系统对比 ({before.get('os')} -> {after.get('os')})：请逐项核对同类字段状态。"
    elif unchanged_keys:
        summary = (
            f"本次对比中，有 {len(unchanged_keys)} 项本地可观察标识保持不变 ({', '.join(unchanged_keys)})，"
            f"{counts['CHANGED']} 项已变化，{counts['CONFIRMED_REMOVED']} 项确认清除，{counts['INCOMPARABLE']} 项不可比。"
            "说明：结果仅反映本机标识变化，无法判断服务端是否关联账号；本工具仅用于隐私清理与环境迁移自查，不可也不应用于规避封禁。"
        )
    elif counts["CHANGED"] + counts["CONFIRMED_REMOVED"] > 0:
        summary = (
            f"本次对比中，可比较的旧标识未发现相同项（{counts['CHANGED']} 项已变化，{counts['CONFIRMED_REMOVED']} 项确认清除，{counts['INCOMPARABLE']} 项不可比）。"
            "说明：服务端是否关联取决于网络、账号、支付等多层服务端记录，本地不可判定。"
        )
    else:
        summary = "两次快照中缺乏有效可比项，无法得出变化结论。"

    return {
        "tool": "CloudMirror (云镜)",
        "schema": "cloud-mirror.diff.v2",
        "before_captured_at": before.get("captured_at_utc"),
        "after_captured_at": after.get("captured_at_utc"),
        "summary_counts": counts,
        "unchanged_anchors": unchanged_keys,
        "summary": summary,
        "details": details,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CloudMirror (云镜) - 本地只读环境观察与隐私清理/迁移快照对比工具"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--scan", action="store_true", help="执行本地只读环境观察（默认 0 联网、不写文件）")
    group.add_argument("--snapshot", metavar="FILE", help="写入本地设备标识哈希快照（默认不覆盖已有文件）")
    group.add_argument("--diff", metavar="FILE", help="对比当前环境与指定本地快照")

    parser.add_argument("--network", action="store_true", help="仅配合 --scan：额外向第三方查询出口 IP/时区（对端将看到本次出口 IP）")
    parser.add_argument("--card", action="store_true", help="仅配合 --scan：仅输出可安全分享的脱敏观察卡（不打印完整 JSON）")
    parser.add_argument("--force", action="store_true", help="仅配合 --snapshot：允许覆盖已存在的快照文件")
    args = parser.parse_args()

    if args.scan:
        report = build_scan_report(include_network=args.network)
        if args.card:
            print(render_redacted_card(report))
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.snapshot:
        out_path = Path(args.snapshot).expanduser()
        if out_path.exists() and not args.force:
            print(f"Error: snapshot file already exists: {out_path} (pass --force to overwrite)", file=sys.stderr)
            return 2
        snap = collect_device_anchors()
        fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False, indent=2)
        present_n = sum(1 for v in snap["anchors"].values() if v.get("state") == "present")
        print(json.dumps({
            "saved_to": out_path.name,
            "mode": "0600",
            "present_anchor_count": present_n,
            "note": "快照仅写入指定本地文件，含本地截断哈希（用于后续 --diff 对比），请勿公开分享。",
        }, ensure_ascii=False, indent=2))
        return 0

    if args.diff:
        before_path = Path(args.diff).expanduser()
        if not before_path.exists():
            print(f"Error: snapshot file not found: {before_path}", file=sys.stderr)
            return 1
        diff_res = diff_snapshots(before_path)
        print(json.dumps(diff_res, ensure_ascii=False, indent=2))
        return 1 if "error" in diff_res else 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
