"""On-demand single-file HTTP preview server for local CloudMirror HTML reports."""

import errno
import http.server
import ipaddress
import os
import secrets
import socketserver
import stat
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import delivery

SERVE_HTML_ERROR = 'SERVE-HTML-ERROR'
MAX_HTML_BYTES = 10 * 1024 * 1024
_TAILSCALE_CGNAT = ipaddress.IPv4Network('100.64.0.0/10')
_LOOPBACK_V4 = ipaddress.IPv4Address('127.0.0.1')
_LOOPBACK_V6 = ipaddress.IPv6Address('::1')
_REPORT_PREFIX = 'cloudmirror-'
_REPORT_SUFFIX = '.html'
_POLL_TIMEOUT_SECONDS = 0.25


def _is_reparse_point(info):
    return bool(getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0))


def validate_bind_host(host: str) -> str:
    """Allow only explicit loopback (127.0.0.1 / ::1) or Tailscale CGNAT (100.64.0.0/10)."""
    if not isinstance(host, str):
        raise ValueError('refusing unsafe bind host')
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError('refusing unsafe bind host') from exc
    if isinstance(addr, ipaddress.IPv4Address):
        if addr == _LOOPBACK_V4 or addr in _TAILSCALE_CGNAT:
            return str(addr)
    elif isinstance(addr, ipaddress.IPv6Address):
        if addr == _LOOPBACK_V6:
            return str(addr)
    raise ValueError('refusing unsafe bind host')


def detect_tailscale_ipv4() -> str:
    """Resolve the local Tailscale IPv4 address strictly within 100.64.0.0/10."""
    try:
        proc = subprocess.run(
            ['tailscale', 'ip', '-4'],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding='utf-8',
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(
            '无法调用 tailscale 获取本机 Tailscale IPv4 地址，请确认已安装并登录 Tailscale（不会回退到 0.0.0.0）'
        ) from exc
    if proc.returncode != 0:
        raise RuntimeError('tailscale ip -4 执行失败，请确认 Tailscale 已连接（不会回退到 0.0.0.0）')
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError('tailscale ip -4 未返回 IPv4 地址（不会回退到 0.0.0.0）')
    candidate = lines[0]
    try:
        validated = validate_bind_host(candidate)
        addr = ipaddress.IPv4Address(validated)
    except (ValueError, ipaddress.AddressValueError) as exc:
        raise RuntimeError(f'tailscale 返回的地址不属于 100.64.0.0/10：{candidate}（不会回退到 0.0.0.0）') from exc
    if addr not in _TAILSCALE_CGNAT:
        raise RuntimeError(f'tailscale 返回的地址不属于 100.64.0.0/10：{candidate}（不会回退到 0.0.0.0）')
    return validated


def resolve_latest_report_html() -> Path:
    """Return the newest regular non-symlink cloudmirror-*.html across auto cache roots."""
    best = None
    for root, _strict_root in delivery._auto_root_candidates():
        reports_dir = root / 'reports'
        try:
            root_info = root.lstat()
            reports_info = reports_dir.lstat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        if (not stat.S_ISDIR(root_info.st_mode) or _is_reparse_point(root_info)
                or not stat.S_ISDIR(reports_info.st_mode) or _is_reparse_point(reports_info)):
            continue
        for entry in reports_dir.iterdir():
            if not (entry.name.startswith(_REPORT_PREFIX) and entry.name.endswith(_REPORT_SUFFIX)):
                continue
            try:
                info = entry.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or _is_reparse_point(info):
                continue
            key = (info.st_mtime_ns, entry.name)
            if best is None or key > best[0]:
                best = (key, entry)
    if best is None:
        raise FileNotFoundError('未找到可预览的 CloudMirror 报告 HTML 文件（cloudmirror-*.html）')
    return best[1].resolve()


def load_safe_html_file(path: Path) -> bytes:
    """Validate via lstat/O_NOFOLLOW that path is a regular file <= 10 MB and return its bytes."""
    target = Path(path)
    info = target.lstat()
    if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
        raise ValueError('拒绝预览软链 HTML 文件')
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('拒绝预览非常规 HTML 文件')
    if info.st_size > MAX_HTML_BYTES:
        raise ValueError(f'HTML 文件超过 {MAX_HTML_BYTES} 字节上限')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError('拒绝预览软链 HTML 文件') from exc
        raise
    try:
        finfo = os.fstat(fd)
        if not stat.S_ISREG(finfo.st_mode):
            raise ValueError('拒绝预览非常规 HTML 文件')
        if finfo.st_size > MAX_HTML_BYTES:
            raise ValueError(f'HTML 文件超过 {MAX_HTML_BYTES} 字节上限')
        with os.fdopen(fd, 'rb') as handle:
            fd = -1
            data = handle.read(MAX_HTML_BYTES + 1)
    finally:
        if fd != -1:
            os.close(fd)
    if len(data) > MAX_HTML_BYTES:
        raise ValueError(f'HTML 文件超过 {MAX_HTML_BYTES} 字节上限')
    return data


class _SingleHtmlServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # Skip http.server.HTTPServer's socket.getfqdn(host) reverse DNS lookup.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def _is_valid_token_path(raw_path: str, token_bytes: bytes) -> bool:
    if raw_path.startswith('/') and raw_path.endswith('/'):
        candidate = raw_path[1:-1]
    elif raw_path.startswith('/'):
        candidate = raw_path[1:]
    else:
        return False
    return secrets.compare_digest(candidate.encode('utf-8'), token_bytes)


def serve_single_html(
    html_path: Path,
    *,
    use_tailscale: bool = False,
    port: int = 0,
    idle_timeout: int = 600,
    on_ready=None,
) -> int:
    """Serve exactly one validated HTML file under a 128-bit random token path until idle exit."""
    if isinstance(idle_timeout, bool) or not isinstance(idle_timeout, int) or not (1 <= idle_timeout <= 3600):
        raise ValueError('idle timeout must be between 1 and 3600 seconds')
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        raise ValueError('port must be between 0 and 65535')

    host = validate_bind_host(detect_tailscale_ipv4() if use_tailscale else '127.0.0.1')
    payload = load_safe_html_file(html_path)
    token = secrets.token_urlsafe(16)
    token_bytes = token.encode('utf-8')
    state_lock = threading.Lock()
    last_active = time.monotonic()

    class _SingleFileHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            # Suppress access logs so the secret token URL path is never printed unexpectedly.
            return

        def _send_security_headers(self):
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')

        def _handle(self, *, send_body: bool):
            nonlocal last_active
            raw_path = urlsplit(self.path).path
            if _is_valid_token_path(raw_path, token_bytes):
                with state_lock:
                    last_active = time.monotonic()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(payload)))
                self._send_security_headers()
                self.end_headers()
                if send_body:
                    self.wfile.write(payload)
                return
            body = b'Not Found\n'
            self.send_response(404)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self._send_security_headers()
            self.end_headers()
            if send_body:
                self.wfile.write(body)

        def do_GET(self):
            self._handle(send_body=True)

        def do_HEAD(self):
            self._handle(send_body=False)

    server = _SingleHtmlServer((host, port), _SingleFileHandler)
    server.timeout = _POLL_TIMEOUT_SECONDS
    try:
        bound_host, bound_port = server.server_address[:2]
        url = f'http://{bound_host}:{bound_port}/{token}/'
        with state_lock:
            last_active = time.monotonic()
        if on_ready is not None:
            on_ready(url, bound_host, bound_port, token)
        while True:
            with state_lock:
                elapsed = time.monotonic() - last_active
            if elapsed >= idle_timeout:
                return 0
            server.handle_request()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
