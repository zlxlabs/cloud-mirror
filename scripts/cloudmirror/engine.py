"""Validate rules, collect local evidence, and compare identifier snapshots."""

import base64
import csv
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import locale
import os
import platform
import plistlib
import re
import socket
import ssl
import stat
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import Future
from contextlib import closing
from pathlib import Path
from xml.parsers.expat import ExpatError
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import behavior_check
from sync_docs_data import (MODEL_FAMILIES, NETWORK_DIAGNOSTIC, PROFILES, SEMANTIC_DIAGNOSTIC,
                            TOKEN_BILL_DIAGNOSTIC, load_rules as load_bundle)

SNAPSHOT_V2 = 'cloud-mirror.snapshot.v2'
SNAPSHOT_V3 = 'cloud-mirror.snapshot.v3'
STATES = ('present', 'absent', 'read_error', 'unsupported', 'missing')
ERRORS = ('permission_denied', 'command_missing', 'timeout', 'io_error', 'parse_error')
TIERS = ('app_soft', 'os_hard', 'hw_hard', 'lan_anchor')
SYSTEMS = ('linux', 'darwin', 'windows')
ARP = 'default_gateway_router_mac'
NIC = 'default_route_nic_mac'
MACHINE = 'os_machine_id'
HARDWARE = 'hardware_dmi_serial'
FILESYSTEM = 'filesystem_uuids'
USER_ID = 'claude_json_user_id'
DESKTOP = 'claude_desktop_state_dir'
# The privacy-friendly profile observes only these two collectors; everything else stays untouched.
FRIENDLY_ANCHORS = frozenset({'timezone_and_locale'})
FRIENDLY_PROBES = frozenset({'telemetry_flags'})
CJK = re.compile('[\u4e00-\u9fff]')


class InputError(ValueError):
    """A safe, fixed error code for the CLI."""


class CollectorError(Exception):
    """An error class safe to pass to a report."""


def load_rules(rules_dir):
    try:
        bundle = load_bundle(rules_dir)
    except SystemExit as exc:
        # The sync command and probe use the exact same schema validator.
        code = str(exc).split(': ')[1:2]
        allowed = ('RULES-INVALID', 'RULES-JSON', 'RULES-PATH', 'RULES-MISSING')
        raise InputError(code[0] if code and code[0] in allowed else 'RULES-INVALID') from None
    except PermissionError:
        raise InputError('RULES-PERMISSION') from None
    except (OSError, RuntimeError):
        raise InputError('RULES-IO') from None
    return bundle


def _definitions(rules):
    return {item['id']: item for item in rules['vendors']['anthropic']['anchors']}


def _now():
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _versions(rules):
    manifest = rules['manifest']
    return dict(tool_version=manifest['tool_min_version'], rules_version=manifest['rules_version'])


def _text(path):
    return Path(path).read_text(encoding='utf-8').strip()


def _optional(read, *args):
    try:
        return read(*args)
    except FileNotFoundError:
        return None


def _command(argv, *, encoding=None, permission_status=None, timeout=3.0, preserve_newlines=False):
    try:
        output = subprocess.check_output(argv, stderr=subprocess.DEVNULL, timeout=timeout,
                                         encoding=None if preserve_newlines else encoding, text=not preserve_newlines)
        if preserve_newlines:
            output = output.decode(encoding or locale.getpreferredencoding(False))
        return output.strip()
    except FileNotFoundError:
        raise CollectorError('command_missing') from None
    except subprocess.TimeoutExpired:
        raise CollectorError('timeout') from None
    except subprocess.CalledProcessError as exc:
        raise CollectorError('permission_denied' if exc.returncode == permission_status else 'io_error') from None


def _ps(script, *, permission_status=None):
    return _command(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                     "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
                    encoding='utf-8-sig', permission_status=permission_status, timeout=8.0)


def _diag(id_, state='ok', error=None):
    return dict(collector_id=id_, state=state, error_class=error)


def _observe(diagnostics, id_, collector, *args):
    try:
        value = collector(*args)
    except CollectorError as exc:
        error = exc.args[0]
    except PermissionError:
        error = 'permission_denied'
    except TimeoutError:
        error = 'timeout'
    except OSError:
        error = 'io_error'
    except (ValueError, OverflowError, RecursionError, plistlib.InvalidFileException, ExpatError):
        error = 'parse_error'
    else:
        diagnostics.append(_diag(id_))
        return {'state': 'present' if value is not None else 'absent', 'value': value}
    diagnostics.append(_diag(id_, 'read_error', error))
    return {'state': 'read_error', 'value': None}


def _unsupported(diagnostics, id_):
    diagnostics.append(_diag(id_, 'unsupported'))
    return {'state': 'unsupported', 'value': None}


def _anchor(observation, source):
    value = observation['value']
    return dict(state=observation['state'], source_id=source,
                digest=None if value is None else 'sha256:' + hashlib.sha256(value.encode()).hexdigest()[:16])


def _items(path):
    with os.scandir(path) as entries:
        return sorted(entry.name for entry in entries)


def _dmi_linux():
    files = ('product_uuid', 'board_serial', 'product_serial')
    parts = [f'{file}={value}' for file in files if (value := _optional(_text, '/sys/class/dmi/id/' + file))]
    return '|'.join(parts) or None


def _ipv4(value):
    return str(ipaddress.IPv4Address(value))


def _mac(value):
    if not value or value in ('(incomplete)', 'Unreachable'):
        return None
    parts = value.replace('-', ':').split(':')
    if len(parts) != 6 or not all(re.fullmatch('[0-9a-fA-F]{1,2}', part) for part in parts):
        raise ValueError('invalid MAC')
    result = ':'.join(p.lower().zfill(2) for p in parts)
    return result if result != '00:00:00:00:00:00' else None


def _capture(pattern, value):
    match = re.search(pattern, value, re.MULTILINE)
    return match[1] if match else None


def _route_linux():
    output = _command(['ip', '-4', 'route', 'show', 'default'])
    if not output:
        return None, None
    rows = []
    for line in output.splitlines():
        if not line.startswith('default '):
            raise ValueError('invalid route')
        metric = _capture(r'\bmetric (\d+)', line)
        iface = _capture(r'\bdev (\S+)', line)
        gateway = _capture(r'\bvia (\S+)', line)
        if not iface or not re.fullmatch(r'[\w.-]+', iface) or iface in ('.', '..'):
            raise ValueError('invalid interface')
        rows.append((int(metric or 0), _ipv4(gateway) if gateway else None, iface))
    _, gateway, iface = min(rows, key=lambda row: row[0])
    return gateway, iface


def _arp_linux(gateway, iface):
    if gateway is None:
        return None
    # An unavailable /proc/net/arp is not proof that a neighbor is absent.
    lines = _text('/proc/net/arp').splitlines()
    if not lines or not lines[0].startswith('IP address'):
        raise ValueError('invalid ARP table')
    for line in lines[1:]:
        fields = line.split()
        if len(fields) != 6:
            raise ValueError('invalid ARP entry')
        if fields[0] == gateway and fields[5] == iface and int(fields[2], 16) & 2:
            return _mac(fields[3])
    return None


def _machine_linux():
    primary = '/etc/machine-id'
    for path in (primary, '/var/lib/dbus/machine-id'):
        if value := _optional(_text, path):
            return value, 'linux:' + path
    return None, 'linux:' + primary


def _anchors_linux(diagnostics, collect, wanted):
    collect(MACHINE, 'linux:/etc/machine-id', _machine_linux, source_selected=True)
    collect(HARDWARE, 'linux:dmi', _dmi_linux)
    collect(FILESYSTEM, 'linux:/dev/disk/by-uuid', lambda: ','.join(_optional(_items, '/dev/disk/by-uuid') or []) or None)
    _route_anchors(diagnostics, collect, _route_linux, _arp_linux,
                   lambda iface: _mac(_text(f'/sys/class/net/{iface}/address')) if iface else None,
                   'linux:default_gateway_arp', 'linux:sysfs-default-nic', wanted)


def _route_anchors(diagnostics, collect, route, arp, nic, arp_source, nic_source, wanted):
    if not any(wanted(id_) for id_ in (ARP, NIC)):
        return  # no routed anchor is requested: do not even look up the default route
    result = _observe(diagnostics, 'default_route', route)
    if result['state'] == 'read_error':
        error = diagnostics[-1]['error_class']

        def unavailable(*_):
            raise CollectorError(error)

        arp = nic = unavailable
    gateway, interface = result['value'] or (None, None)
    collect(ARP, arp_source, arp, gateway, interface)
    collect(NIC, nic_source, nic, interface)


def _route_darwin():
    # netstat -n never looks up network names; link# indicates an on-link route.
    for line in _command(['netstat', '-rn', '-f', 'inet']).splitlines():
        fields = line.split()
        if fields and fields[0] == 'default':
            if len(fields) < 4:
                raise ValueError('invalid route')
            gateway = None if fields[1].startswith('link#') else _ipv4(fields[1])
            return gateway, fields[3]
    return None, None


def _arp_darwin(gateway, iface):
    if gateway:
        output = _command(['arp', '-an'])
        value = _capture(r'\(' + re.escape(gateway) + r'\) at (\S+) on ' + re.escape(iface) + r'\b', output)
        return _mac(value)
    return None


def _anchors_darwin(diagnostics, collect, ioreg, wanted):
    for id_, prop in ((MACHINE, 'IOPlatformUUID'), (HARDWARE, 'IOPlatformSerialNumber')):
        def property_value():
            if ioreg['state'] == 'read_error':
                raise CollectorError(next(d['error_class'] for d in diagnostics if d['collector_id'] == 'platform_ioreg'))
            return _ioreg_property(ioreg['value'], prop)
        collect(id_, 'ioreg:' + prop, property_value)
    collect(FILESYSTEM, None)
    _route_anchors(diagnostics, collect, _route_darwin, _arp_darwin,
                   lambda iface: _mac(_capture(r'\bether\s+(\S+)', _command(['ifconfig', iface]))) if iface else None,
                   'darwin:default_gateway_arp', 'darwin:ifconfig-default-nic', wanted)


def _ioreg_property(output, prop):
    return _capture(r'"' + re.escape(prop) + r'"\s*=\s*"([^"\r\n]+)"', output)


def _wmic(kind, field):
    value = _capture(r'^' + re.escape(field) + r'=([^\r\n]+)',
                     _command(['wmic', *kind, 'get', field, '/value']))
    return value.strip() if value else None


def _hardware_windows():
    try:
        output = _ps("(Get-CimInstance -ClassName Win32_BIOS).SerialNumber; "
                     "(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID")
        parts = output.splitlines()
        if len(parts) != 2 or not all(part.strip() for part in parts):
            raise CollectorError('parse_error')
        return '|'.join(part.strip() for part in parts), 'windows:cim:bios+csproduct'
    except (CollectorError, OSError, UnicodeError):
        bios = _wmic(['bios'], 'SerialNumber')
        uuid = _wmic(['csproduct'], 'UUID')
        if not bios or not uuid:
            raise CollectorError('parse_error') from None
        return bios + '|' + uuid, 'windows:wmic:bios+csproduct'


def _route_cim_windows():
    output = _ps("$r=Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '0.0.0.0/0' | "
                 "Sort-Object @{Expression={$_.RouteMetric + $_.InterfaceMetric}} | Select-Object -First 1; "
                 "if ($r) { $r.NextHop; $r.InterfaceIndex }")
    if not output:
        return None, None
    fields = output.splitlines()
    if len(fields) != 2:
        raise ValueError('invalid route')
    gateway, iface = fields
    return (None if gateway == '0.0.0.0' else _ipv4(gateway)), int(iface)


def _route_legacy_windows():
    output = _command(['wmic', 'path', 'Win32_IP4RouteTable', 'where', "Destination='0.0.0.0' and Mask='0.0.0.0'",
                       'get', 'InterfaceIndex,Metric1,NextHop', '/value'], preserve_newlines=True)
    # Universal newline conversion splits WMIC's CRCRLF into two newlines.
    output = re.sub(r'\r+\n', '\n', output).strip()
    if not output or output == 'No Instance(s) Available.':
        return None, None
    routes = []
    for block in re.split(r'\n\s*\n', output):
        fields = dict(line.split('=', 1) for line in block.splitlines())
        if not {'Metric1', 'NextHop', 'InterfaceIndex'} <= fields.keys():
            raise ValueError('invalid legacy route')
        routes.append((int(fields['Metric1']), _ipv4(fields['NextHop']), int(fields['InterfaceIndex'])))
    _, gateway, iface = min(routes)
    return (None if gateway == '0.0.0.0' else gateway), iface


def _arp_legacy_windows(gateway, iface):
    in_interface = False
    for line in _command(['arp', '-a']).splitlines():
        interface = _capture(r'---\s+(0x[0-9a-fA-F]+)', line)
        if interface:
            in_interface = int(interface, 16) == iface
        fields = line.split()
        if in_interface and len(fields) >= 2 and fields[0] == gateway:
            return _mac(fields[1])
    return None


def _with_legacy_windows(modern, legacy):
    try:
        return modern()
    except (CollectorError, OSError, ValueError):
        return legacy()


def _windows_mac(id_, gateway, iface):
    if id_ == NIC:
        return _mac(_ps(f'Get-NetAdapter -InterfaceIndex {iface:d} | Select-Object -ExpandProperty MacAddress'))
    if gateway:
        output = _ps(f"Get-NetNeighbor -InterfaceIndex {iface:d} -AddressFamily IPv4 | "
                     f"Where-Object {{ $_.IPAddress -eq '{gateway}' -and $_.State -notin 'Incomplete','Unreachable' }} | "
                     'Select-Object -First 1 -ExpandProperty LinkLayerAddress')
        return _mac(output)
    return None


def _anchors_windows(collect, diagnostics, wanted):
    def machine():
        value = _capture(r'MachineGuid\s+REG_SZ\s+(\S+)', _command([
            'reg', 'query', r'HKLM\SOFTWARE\Microsoft\Cryptography', '/v', 'MachineGuid']))
        if not value:
            raise ValueError('missing MachineGuid')
        return value

    collect(MACHINE, 'registry:MachineGuid', machine)
    collect(HARDWARE, 'windows:cim:bios+csproduct', _hardware_windows, source_selected=True)
    collect(FILESYSTEM, None)
    route, error = {'value': None}, None
    if any(wanted(id_) for id_ in (ARP, NIC)):
        route = _observe(diagnostics, 'default_route', _with_legacy_windows, _route_cim_windows, _route_legacy_windows)
        error = diagnostics[-1]['error_class']
    gateway, iface = route['value'] or (None, None)
    for id_, source in ((NIC, 'windows:default-route-nic'), (ARP, 'windows:default_gateway_arp')):
        def legacy():
            if id_ == NIC:
                return _mac(_wmic(['path', 'Win32_NetworkAdapter', 'where', f'InterfaceIndex={iface:d}'], 'MACAddress'))
            return _arp_legacy_windows(gateway, iface) if gateway else None

        def mac():
            if error:
                raise CollectorError(error)
            if iface is None:
                return None
            return _with_legacy_windows(lambda: _windows_mac(id_, gateway, iface), legacy)

        collect(id_, source, mac)


def _config_dir(home):
    custom = os.environ.get('CLAUDE_CONFIG_DIR')
    return Path(custom).expanduser() if custom else home / '.claude'


def _user_id(home, config):
    source = 'claude_json:home'
    raw = _optional(_text, home / '.claude.json')
    if raw is None and config != home:
        alternative = _optional(_text, config / '.claude.json')
        if alternative is not None:
            raw, source = alternative, 'claude_json:config_dir'
    if raw is None:
        return None, source
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get('userID'), (str, type(None))):
        raise ValueError('invalid user ID record')
    return (data.get('userID') or '').strip() or None, source


def _desktop_state(system, home):
    if system == 'darwin':
        paths = [home / 'Library/Application Support/Claude']
    elif system == 'windows':
        paths = [Path(os.environ[name]) / folder for name, folder in
                 (('APPDATA', 'Claude'), ('LOCALAPPDATA', 'AnthropicClaude')) if os.environ.get(name)]
    else:
        paths = [home / '.config/Claude', home / '.local/share/Claude']
    found = {name for path in paths for name in ('Local State', 'Cookies', 'Network') if _optional((path / name).stat)}
    return ','.join(sorted(found)) or None


def _local_timezone(system):
    timezone = os.environ.get('TZ')
    if not timezone and system != 'windows':
        link = _optional(os.readlink, '/etc/localtime') if Path('/etc/localtime').is_symlink() else None
        if link and 'zoneinfo/' in link:
            timezone = link.split('zoneinfo/', 1)[1]
    return timezone or (_optional(_text, '/etc/timezone') if system == 'linux' else None)


def _timezone_locale(system):
    now = dt.datetime.now().astimezone()
    timezone = _local_timezone(system)
    install_lang = 'unavailable'
    if system == 'linux':
        install_lang = (os.environ.get('LC_ALL') or os.environ.get('LC_MESSAGES') or os.environ.get('LANG')
                        or locale.getlocale()[0] or 'unknown')
    elif system == 'darwin':
        install_lang = _command(['defaults', 'read', '-g', 'AppleLocale']) or 'unavailable'
    elif system == 'windows':
        install_lang = _capture(r'InstallLanguage\s+REG_SZ\s+(\S+)', _command([
            'reg', 'query', r'HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language', '/v', 'InstallLanguage',
        ])) or 'readable_unparsed'
    offset = now.utcoffset().total_seconds()
    hours = round(offset / 3600, 2) if offset else 0.0
    return f'{timezone or "unknown"}|{hours}|{install_lang}'


def _platform_ioreg(diagnostics):
    return _observe(diagnostics, 'platform_ioreg', _command, ['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'])


def _collect_anchors(rules, system, diagnostics, ioreg, home, config, ids=None):
    definitions = _definitions(rules)
    anchors = {}

    def collect(id_, source, collector=None, *args, source_selected=False):
        if ids is not None and id_ not in ids:
            return
        obs = _observe(diagnostics, id_, collector, *args) if collector else _unsupported(diagnostics, id_)
        if source_selected and obs['state'] == 'present':
            obs['value'], source = obs['value']
            if obs['value'] is None:
                obs['state'] = 'absent'
        spec = definitions[id_]
        record = _anchor(obs, source)
        anchors[id_] = dict(record, tier=spec['tier'], volatility=spec['volatility'])

    wanted = (lambda id_: True) if ids is None else ids.__contains__
    if system == 'linux':
        _anchors_linux(diagnostics, collect, wanted)
    elif system == 'darwin':
        _anchors_darwin(diagnostics, collect, ioreg, wanted)
    elif system == 'windows':
        _anchors_windows(collect, diagnostics, wanted)
    collect('hostname', 'socket.gethostname', lambda: socket.gethostname() or None)
    collect('timezone_and_locale', 'os:tz+locale', _timezone_locale, system)
    collect(USER_ID, 'claude_json:home', _user_id, home, config, source_selected=True)
    collect(DESKTOP, 'desktop:state-file-presence-only', _desktop_state, system, home)
    for id_ in definitions.keys() - anchors.keys():
        collect(id_, None)
    return dict(schema=SNAPSHOT_V3, captured_at_utc=_now(), **_versions(rules), anchors=anchors,
                collector_diagnostics=diagnostics)


def collect_device_anchors(rules):
    system, home, diagnostics = platform.system().lower(), Path.home(), []
    ioreg = _platform_ioreg(diagnostics) if system == 'darwin' else None
    return _collect_anchors(rules, system, diagnostics, ioreg, home, _config_dir(home))


def _tasklist_names():
    rows = list(csv.reader(_command(['tasklist', '/FO', 'CSV', '/NH']).splitlines()))
    if not rows or any(len(row) != 5 or not row[0] or not row[1].isdigit() for row in rows):
        raise ValueError('invalid tasklist CSV')
    return [row[0] for row in rows]


def _processes(system, tables):
    if system == 'windows':
        lines = _with_legacy_windows(_tasklist_names, lambda: _ps(
            'Get-Process | Select-Object -ExpandProperty ProcessName').splitlines())
    else:
        lines = _command(['ps', '-eo', 'comm=']).splitlines()
    names = {os.path.basename(line.strip()).lower().removesuffix('.exe') for line in lines}
    groups = {}
    for origin, categories in tables.items():
        groups[origin] = {}
        for category, patterns in categories.items():
            # Some sample entries are explicit prefixes, e.g. frida- and remoting_.
            count = sum(any(name == pattern or name.startswith(pattern if pattern.endswith(('-', '_')) else
                        (pattern + '-', pattern + '_', pattern + '.', pattern + ' ')) for pattern in patterns)
                        for name in names)
            if count:
                groups[origin][category] = count
    return groups


def _ports(system, spec):
    if system == 'linux':
        tables = (_text('/proc/net/tcp'), _optional(_text, '/proc/net/tcp6') or '')
        ports = set()
        for table in tables:
            for row in table.splitlines()[1:]:
                fields = row.split()
                if len(fields) < 4 or ':' not in fields[1]:
                    raise ValueError('invalid TCP table')
                if fields[3] == '0A':
                    ports.add(int(fields[1].rsplit(':', 1)[1], 16))
    elif system == 'darwin':
        output = _command(['netstat', '-an', '-p', 'tcp'])
        ports = set()
        for row in output.splitlines():
            fields = row.split()
            if fields and fields[-1] == 'LISTEN':
                if len(fields) < 6 or '.' not in fields[3]:
                    raise ValueError('invalid TCP table')
                ports.add(int(fields[3].rsplit('.', 1)[1]))
    else:
        ports = {int(port) for port in _ps('Get-NetTCPConnection | Where-Object State -eq Listen | '
                                          'Select-Object -ExpandProperty LocalPort').splitlines()}
    return {origin: {category: sorted(ports.intersection(numbers)) for category, numbers in spec[origin].items()}
            for origin in ('reversed_sample', 'local_extension')}


def _hosts(system, spec):
    path = (Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/drivers/etc/hosts'
            if system == 'windows' else '/etc/hosts')
    content = _optional(_text, path)
    if content is None:
        return None
    matches = {key: set() for key in spec}
    for line in content.splitlines():
        fields = line.partition('#')[0].lower().split()
        if len(fields) < 2:
            continue
        address = ipaddress.ip_address(fields[0])
        kind = 'loopback_or_sinkhole' if address.is_loopback or address.is_unspecified else 'custom_ip_mapping'
        for group, domains in spec.items():
            for domain in domains:
                if any(h == domain or h.endswith('.' + domain) for h in (f.rstrip('.') for f in fields[1:])):
                    matches[group].add((domain, kind))
    return {group: len(hits) for group, hits in matches.items()}


def _telemetry(config, spec):
    def flags(environment):
        result = {}
        for key, record in spec.items():
            raw = environment.get(key)
            if raw is None:
                continue
            value = str(raw).strip()
            result[key] = bool(value) if record.get('non_empty_enables') else value.lower() in record['truthy_values']
        return result

    raw = _optional(_text, config / 'settings.json')
    settings = json.loads(raw) if raw is not None else {}
    if not isinstance(settings, dict) or not isinstance(settings.get('env', {}), dict):
        raise ValueError('invalid settings')
    return {'shell': flags(os.environ), 'settings': flags(settings.get('env', {}))}


def _virtualization(system, spec):
    fields, containers, daemon_hits, kms = [], [], [], None
    hypervisor_present = None
    if system == 'linux':
        fields = [_optional(_text, '/sys/class/dmi/id/' + field) or ''
                  for field in ('product_name', 'sys_vendor', 'bios_vendor')]
        proc = [_optional(_text, p) or '' for p in ('/proc/version', '/proc/1/cgroup', '/run/systemd/container')]
        if _optional(Path('/.dockerenv').stat):
            proc.append('docker')
        if _optional(Path('/run/.containerenv').stat):
            proc.append('podman')
        proc.extend(k for k in ('FLATPAK_ID', 'SNAP') if k in os.environ)
        containers = [c for c in spec['container_categories'] if c.lower() in ' '.join(proc).lower()]
    elif system == 'darwin':
        fields = [_command(['sysctl', '-n', 'hw.model'])]
        hv = _command(['sysctl', '-i', '-n', 'kern.hv_vmm_present'])
        hypervisor_present = hv == '1' if hv else None
        names = _optional(_items, '/Library/LaunchDaemons') or []
        daemon_hits = [k for k, patterns in spec['macos_launch_daemon_patterns'].items()
                       if any(pattern in name.lower() for pattern in patterns for name in names)]
    else:
        computer = json.loads(_ps('Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,HypervisorPresent | '
                                  'ConvertTo-Json -Compress'))
        if not isinstance(computer, dict):
            raise ValueError('invalid computer system')
        fields = [str(computer.get(key) or '') for key in ('Manufacturer', 'Model')]
        vmm = computer.get('HypervisorPresent')
        hypervisor_present = vmm if isinstance(vmm, bool) else None
        kms = _ps('(Get-CimInstance SoftwareLicensingService).KeyManagementServiceMachine')
    text = ' '.join(fields).lower()
    return {'hypervisor_vendors': [v for v in spec['hypervisor_vendors'] if v.lower() in text],
            'local_hints': [h for h in spec['local_cloud_or_virt_hints'] if h in text],
            'containers': containers, 'managed_mac': daemon_hits, 'hypervisor_present': hypervisor_present,
            'kms_configured': bool(kms),
            'kms_provider_labels': [p for p in spec['windows_kms_provider_labels'] if kms and p.lower() in kms.lower()]}


def _dns(system, spec):
    if system == 'linux':
        addresses = re.findall(r'^\s*nameserver\s+(\S+)', _text('/etc/resolv.conf'), re.MULTILINE)
    elif system == 'darwin':
        addresses = re.findall(r'^\s*nameserver\[\d+\]\s*:\s*(\S+)', _command(['scutil', '--dns']), re.MULTILINE)
    else:
        addresses = _ps('Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses }').splitlines()
    known = {ipaddress.ip_address(a): cat for cat, values in spec['known_addresses'].items() for a in values}
    result = {}
    for addr in set(addresses):
        ip = ipaddress.ip_address(addr.split('%', 1)[0])
        category = known.get(ip) or ('loopback_stub' if ip.is_loopback else 'private_network' if ip.is_private
                                     else 'other_public' if ip.is_global else 'unknown')
        result[category] = result.get(category, 0) + 1
    return result


def _region_darwin(spec, ioreg):
    def extract(output):
        prop = spec['property']
        value = _ioreg_property(output, prop)
        if value is not None:
            return value
        key = r'"' + re.escape(prop) + r'"\s*=\s*'
        text_value = _capture(key + r'<"([^"\r\n]+)">', output)
        if text_value is not None:
            return text_value
        hex_value = _capture(key + r'<([0-9a-fA-F]+)>', output)
        return bytes.fromhex(hex_value).decode('ascii').strip('\0') if hex_value else None

    value = extract(ioreg['value'] or '')
    if value is None:
        # Some models expose region-info on the product node of the device tree.
        value = extract(_command(['ioreg', '-p', 'IODeviceTree', '-l', '-w', '0']))
    return value or None


def _number(value):
    if value is None:
        return None
    if isinstance(value, bool) or not re.fullmatch(r'\d+', str(value)):
        raise ValueError('invalid hardware counter')
    return int(value)


def _battery_record(on_battery, cycle, design, capacity):
    cycles, design, capacity = map(_number, (cycle, design, capacity))
    loss = round(max(0, 1 - capacity / design) * 100, 1) if design and capacity is not None else None
    return dict(present=True, on_battery=on_battery, cycle_count=cycles, design_capacity=design,
                full_charge_capacity=capacity, capacity_loss_percent=loss)


def _battery_linux():
    base = Path('/sys/class/power_supply')
    result = []
    for name in _optional(_items, base) or []:
        unit = base / name
        if _text(unit / 'type') != 'Battery':
            continue
        get = lambda key: _optional(_text, unit / key)
        if get('present') == '0':
            continue
        design = get('energy_full_design')
        capacity = get('energy_full')
        if design is None and capacity is None:
            design, capacity = get('charge_full_design'), get('charge_full')
        status = get('status')
        result.append(_battery_record(None if status in (None, 'Unknown') else status == 'Discharging',
                                      get('cycle_count'), design, capacity))
    return result or None


def _battery_darwin():
    output = _command(['ioreg', '-a', '-r', '-c', 'AppleSmartBattery'])
    entries = plistlib.loads(output.encode()) if output else []
    if not isinstance(entries, list) or any(not isinstance(b, dict) for b in entries):
        raise ValueError('invalid battery catalog')
    return [_battery_record(not b['ExternalConnected'] if isinstance(b.get('ExternalConnected'), bool) else None,
                            b.get('CycleCount'), b.get('DesignCapacity'), b.get('AppleRawMaxCapacity', b.get('NominalChargeCapacity')))
            for b in entries if b.get('BatteryInstalled', True)] or None


def _battery_windows():
    output = _ps(r"$b=@(Get-CimInstance Win32_Battery); if (!$b.Count) { return }; "
                 r"$data=@{}; $classes=Get-CimClass -Namespace root/wmi -ClassName 'Battery*'; "
                 r"$fields=@{BatteryCycleCount='CycleCount';BatteryStaticData='DesignedCapacity';BatteryFullChargedCapacity='FullChargedCapacity'}; "
                 r"foreach ($c in $classes.CimClassName) { if ($fields.ContainsKey($c)) "
                 r"{ $data[$c]=@(Get-CimInstance -Namespace root/wmi -ClassName $c | Select-Object -Property $fields[$c]) } }; "
                 r"$data['Win32_Battery']=$b | Select-Object BatteryStatus; "
                 r"$data | ConvertTo-Json -Depth 3 -Compress")
    if not output:
        return None
    data = json.loads(output)
    if not isinstance(data, dict) or not isinstance(data.get('Win32_Battery'), (dict, list)):
        raise ValueError('invalid battery catalog')
    entries = data['Win32_Battery']
    if isinstance(entries, dict):
        entries = [entries]
    if any(not isinstance(entry, dict) for entry in entries):
        raise ValueError('invalid battery entry')
    if len(entries) != 1:
        # Do not pair capacities from unrelated WMI instances on multi-battery systems.
        return [_battery_record(None, None, None, None) for _ in entries] or None

    def field(class_name, key):
        rows = data.get(class_name, [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError('invalid battery data')
        return rows[0].get(key) if len(rows) == 1 else None

    status = entries[0].get('BatteryStatus')
    return [_battery_record(status == 1 if status not in (None, 2) else None,
                            field('BatteryCycleCount', 'CycleCount'), field('BatteryStaticData', 'DesignedCapacity'),
                            field('BatteryFullChargedCapacity', 'FullChargedCapacity'))]


def _trusted_roots_darwin(scope):
    argv = ['security', 'dump-trust-settings', *scope]
    try:
        result = subprocess.run(argv, capture_output=True, timeout=3.0, encoding='utf-8')
    except FileNotFoundError:
        raise CollectorError('command_missing') from None
    except subprocess.TimeoutExpired:
        raise CollectorError('timeout') from None
    if result.returncode:
        if 'No Trust Settings were found' in result.stderr:
            return 0
        error = 'permission_denied' if 'permission' in result.stderr.lower() else 'io_error'
        raise CollectorError(error)
    # Count trust-root entries, not all certificates installed in a keychain.
    blocks = re.split(r'(?m)^\s*Cert \d+: ', result.stdout)[1:]
    return sum(bool(re.search(r'kSecTrustSettingsResultTrust(?:As)?Root|Number of trust settings\s*:\s*0\b', block))
               for block in blocks)


def _roots(system):
    # Count only selected locally managed stores and do not export certificate data.
    if system == 'linux':
        count = 0
        for root in ('/usr/local/share/ca-certificates', '/etc/pki/ca-trust/source/anchors'):
            for _, _, files in os.walk(root, onerror=_ignore_missing_dir):
                count += sum(name.lower().endswith(('.crt', '.pem', '.cer')) for name in files)
    elif system == 'darwin':
        count = _trusted_roots_darwin(()) + _trusted_roots_darwin(('-d',))
    else:
        count = _number(_ps(r"@(Get-ChildItem 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates', "
                            r"'HKCU:\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates' -ErrorAction Continue "
                            r"-ErrorVariable errors).Count; "
                            r"if (@($errors | Where-Object {$_.CategoryInfo.Category -ne 'ObjectNotFound'}).Count) "
                            r"{ if ($errors.CategoryInfo.Category -contains 'PermissionDenied') { exit 13 }; throw 'store read error' }",
                            permission_status=13))
    return {'custom_trusted_root_count': count}


def _ignore_missing_dir(error):
    if not isinstance(error, FileNotFoundError):
        raise error


def _network_request(host, path, proxy=None, family=socket.AF_UNSPEC, *, body=True):
    """One HTTPS request, no redirects; only explicit HTTP CONNECT proxies are supported."""
    try:
        if proxy:
            address = urllib.parse.urlsplit(proxy if '://' in proxy else 'http://' + proxy)
            if address.scheme != 'http' or not address.hostname or address.path not in ('', '/') or address.query or address.fragment:
                return 'network_error', b''
            conn = http.client.HTTPSConnection(address.hostname, address.port or 80, timeout=4)
            headers = {}
            if address.username is not None:
                creds = ':'.join(map(urllib.parse.unquote, (address.username, address.password or '')))
                headers['Proxy-Authorization'] = 'Basic ' + base64.b64encode(creds.encode()).decode('ascii')
            conn.set_tunnel(host, 443, headers)
        else:
            conn = http.client.HTTPSConnection(host, timeout=4)
        with closing(conn):
            if family != socket.AF_UNSPEC:
                _, kind, proto, _, dest = socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)[0]
                conn.sock = socket.socket(family, kind, proto)
                conn.sock.settimeout(4)
                conn.sock.connect(dest)
                conn.sock = ssl.create_default_context().wrap_socket(conn.sock, server_hostname=host)
            conn.request('GET', path, headers={'User-Agent': 'CloudMirror', 'Accept-Encoding': 'identity'})
            with conn.getresponse() as response:
                return response.status, response.read(16_384) if body and response.status == 200 else b''
    except TimeoutError:
        return 'timeout', b''
    except (OSError, ValueError, http.client.HTTPException):
        return 'network_error', b''


def _edge_trace(host, proxy=None, family=socket.AF_UNSPEC):
    status, body = _network_request(host, '/cdn-cgi/trace', proxy, family)
    country = re.findall(rb'^loc=([A-Z]{2})\r?$', body, re.M)
    colos = re.findall(rb'^colo=([A-Z]{3})\r?$', body, re.M)
    country = country[0].decode() if len(country) == 1 and country[0] != b'XX' else None
    return (status if isinstance(status, str) else 'observed' if country else 'no_country',
            country, colos[0].decode() if len(colos) == 1 else None)


def _http_state(status):
    if not isinstance(status, int):
        return status
    if 200 <= status < 400:
        return 'ok_2xx_3xx'
    if 500 <= status < 600:
        return 'server_5xx'
    return {401: 'auth_401', 403: 'blocked_403', 429: 'rate_limited_429'}.get(status, 'other_http')


def _metadata_reply(host, path, proxy):
    # A socket timeout alone does not bound DNS resolution or a slow trickle of bytes.
    reply = Future()

    def request():
        try:
            reply.set_result(_network_request(host, path, proxy))
        except Exception as exc:
            reply.set_exception(exc)

    threading.Thread(target=request, daemon=True).start()
    try:
        return reply.result(timeout=4)
    except TimeoutError:
        return 'timeout', b''


def _network_metadata(proxy_for, country, spec):
    for host, path in (('ipinfo.io', '/json'), ('ipwho.is', '/')):
        status, body = _metadata_reply(host, path, proxy_for(host))
        if status != 200:
            continue
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            continue
        if not isinstance(data, dict) or data.get('success') is False:
            continue
        code = data.get('country_code' if host == 'ipwho.is' else 'country')
        if not isinstance(code, str) or not re.fullmatch(r'[A-Z]{2}', code) or code == 'XX' or (country and code != country):
            continue
        connection = data.get('connection')
        connection = connection if isinstance(connection, dict) else {}
        org = ' '.join(value for value in (data.get('org'), connection.get('org'), connection.get('isp')) if isinstance(value, str))
        asn = f"AS{connection['asn']}" if type(connection.get('asn')) is int else org.split(' ', 1)[0]
        if not org and not asn:
            continue
        timezone = data.get('timezone')
        timezone = timezone.get('id') if isinstance(timezone, dict) else timezone
        for kind in ('cdn_or_tunnel', 'hosting_datacenter'):
            if asn in spec['asn'][kind] or any(re.search(r'(?<!\w)' + re.escape(word) + r'(?!\w)', org.casefold())
                                               for word in spec['keywords'][kind]):
                return code, timezone, kind, False
        return code, timezone, 'isp_or_residential_unverified', False
    return None, None, 'unknown', True


def _timezone_alignment(system, timezone):
    if not isinstance(timezone, str) or not re.fullmatch(r'[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*', timezone):
        return 'unknown'
    try:
        now = dt.datetime.now(dt.timezone.utc)
        offset = now.astimezone(ZoneInfo(timezone)).utcoffset()
        local = _local_timezone(system)
    except (OSError, UnicodeError, ZoneInfoNotFoundError, ValueError):
        return 'unknown'
    if local and '/' in local and '/' in timezone:
        local_region, remote_region = local.split('/')[0], timezone.split('/')[0]
        if local_region != remote_region and 'Etc' not in (local_region, remote_region):
            return 'cross_region_diff'
    return 'aligned' if now.astimezone().utcoffset() == offset else 'offset_diff'


def _network(spec, system, diagnostics):
    proxies = urllib.request.getproxies_environment()
    proxy = proxies.get('https') or proxies.get('all')
    proxy_env_set = any(name.lower() in ('https_proxy', 'http_proxy', 'all_proxy', 'no_proxy') for name in os.environ)

    def proxy_for(host):
        return None if urllib.request.proxy_bypass_environment(host, proxies) else proxy

    domains, degraded, domain_failures = {}, [], []
    for host in spec['domains']:
        start = time.monotonic()
        status, _ = _network_request(host, '/', proxy_for(host), body=False)
        elapsed = time.monotonic() - start
        trace, country, colo = _edge_trace(host, proxy_for(host))
        domains[host] = dict(http_state=_http_state(status), country=country, colo=colo,
                             latency='lt_500ms' if elapsed < .5 else '500ms_to_2s' if elapsed < 2 else 'gte_2s')
        domain_failures.append([state for state in (status, trace) if isinstance(state, str) and state != 'observed'])
    if all(domain_failures):
        degraded.extend(state for failures in domain_failures for state in failures)
    countries = [item['country'] for item in domains.values() if item['country']]
    mismatch = len(set(countries)) > 1
    edge_country = countries[0] if countries and not mismatch else None
    route = ('country_mismatch' if mismatch else 'consistent' if len(countries) == len(domains)
             else 'partial' if countries else 'unavailable')

    # Forced-family and proxy-bypass probes go to a neutral edge, never to a Claude sign-in domain.
    host = spec['neutral_edge']
    v4, c4, _ = _edge_trace(host, family=socket.AF_INET)
    v6, c6, _ = _edge_trace(host, family=socket.AF_INET6)
    proxied_state, proxied_country, _ = _edge_trace(host, proxy_for(host))
    if v4 != 'observed' and v6 != 'observed':
        degraded.extend((v4, v6))
    dual = ('country_mismatch' if c6 and (c4 not in (None, c6) or proxied_country not in (None, c6))
            else 'consistent' if c4 and c6 else 'ipv4_only' if c4 else 'ipv6_only' if c6 else 'unknown')
    split, direct = 'direct_only', None
    if proxy_for(host):
        if proxied_state != 'observed':
            degraded.append(proxied_state)
        state, direct, _ = _edge_trace(host)
        if state != 'observed':
            degraded.append(state)
        split = ('direct_unreachable' if state in ('timeout', 'network_error') else 'unknown' if not direct or not proxied_country
                 else 'proxied_same_country' if direct == proxied_country else 'proxied_split_country')
    elif any(proxy_for(name) for name in (*domains, host)):
        split = 'unknown'

    meta_country, timezone, network_type, meta_degraded = _network_metadata(proxy_for, edge_country, spec['network_types'])
    country = None if mismatch else edge_country or meta_country
    policy = spec['region_policy']
    region = ('supported' if country in policy['supported'] else 'unsupported' if country in policy['unsupported'] else 'unknown')
    if degraded or meta_degraded:
        diagnostics.append(_diag(NETWORK_DIAGNOSTIC, 'read_error', 'timeout' if 'timeout' in degraded else 'io_error'))
    return dict(checked=True, domains=domains, domain_route_consistent=route, egress_country=country,
                region_support=region, timezone_alignment=_timezone_alignment(system, timezone) if country else 'unknown',
                ipv4_state=v4, ipv6_state=v6, ipv4_country=c4, ipv6_country=c6, dual_stack_consistency=dual,
                proxy_env_set=proxy_env_set, direct_country=direct, proxy_route_consistency=split, network_type_hint=network_type)


def _user_texts(record):
    """Yield one merged logical user message per transcript record; exclude assistant, tool_result, and isMeta."""
    if not isinstance(record, dict) or record.get('type') != 'user' or record.get('isMeta'):
        return
    message = record.get('message')
    if not isinstance(message, dict) or message.get('role') != 'user':
        return
    content = message.get('content')
    if isinstance(content, str):
        yield content
    elif isinstance(content, list):
        parts = [
            block['text']
            for block in content
            if isinstance(block, dict) and block.get('type') == 'text' and isinstance(block.get('text'), str)
        ]
        if parts:
            yield '\n'.join(parts)


def _recent_transcripts(projects_dir, cutoff):
    """Return (mtime, path) of recent top-level .jsonl files plus unreadable entries; symlinks are skipped."""
    recent, unreadable = [], 0
    with os.scandir(projects_dir) as projects:
        for project in projects:
            if not project.is_dir(follow_symlinks=False):
                continue
            try:
                with os.scandir(project.path) as items:
                    for item in items:
                        if not item.name.endswith('.jsonl') or not item.is_file(follow_symlinks=False):
                            continue
                        mtime = item.stat(follow_symlinks=False).st_mtime
                        if mtime >= cutoff:
                            recent.append((mtime, item.path))
            except OSError:
                unreadable += 1
    return sorted(recent, reverse=True), unreadable


def semantic_exposure(projects_dir, spec, diagnostics):
    """Count whitelisted category hits over sampled user messages. No transcript text leaves this function."""
    categories = [(c['id'], [t.casefold() for t in c['terms']], [re.compile(p) for p in c['patterns']])
                  for c in spec['categories']]
    hits = dict.fromkeys((c[0] for c in categories), 0)
    result = dict(checked=True, window_days=spec['window_days'], sampled_files=0, sampled_user_messages=0,
                  skipped_files=0, read_errors=0, category_hits=hits)
    cutoff = (dt.datetime.now().astimezone() - dt.timedelta(days=spec['window_days'])).timestamp()
    try:
        recent, unreadable = _recent_transcripts(projects_dir, cutoff)
    except OSError:
        recent, unreadable = [], 0  # no readable projects directory means no samples, not an exposure claim
    selected = recent[:spec['max_files']]
    result['skipped_files'] = max(len(recent) - len(selected), 0) + unreadable
    cjk = 0
    for _, path in selected:
        if result['sampled_user_messages'] >= spec['max_messages']:
            result['skipped_files'] += 1
            continue
        result['sampled_files'] += 1
        try:
            with open(path, 'rb') as stream:
                raw = stream.read(spec['max_file_bytes'] + 1)
        except OSError:
            result['read_errors'] += 1
            continue
        if len(raw) > spec['max_file_bytes']:
            raw = raw[:spec['max_file_bytes']]
            last_nl = raw.rfind(b'\n')
            raw = raw[:last_nl] if last_nl != -1 else b''
        text = raw.decode('utf-8', errors='replace')
        broken = False
        for line in text.splitlines():
            if not line.strip() or result['sampled_user_messages'] >= spec['max_messages']:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                broken = True
                continue
            for block in _user_texts(record):
                if result['sampled_user_messages'] >= spec['max_messages']:
                    break
                result['sampled_user_messages'] += 1
                folded = block.casefold()
                cjk += bool(CJK.search(block))
                for id_, terms, patterns in categories:
                    hits[id_] += any(term in folded for term in terms) or any(p.search(block) for p in patterns)
        result['read_errors'] += broken
    messages = result['sampled_user_messages']
    ratio = result['cjk_message_ratio'] = round(cjk / messages, 2) if messages else 0.0
    thresholds = spec['cjk_band_thresholds']
    result['cjk_ratio_band'] = ('none' if not cjk else 'low' if ratio < thresholds['medium_from']
                                else 'medium' if ratio < thresholds['high_from'] else 'high')
    touched = sum(1 for count in hits.values() if count)
    result['exposure_level_hint'] = ('no_samples' if not messages else 'minimal' if not touched and result['cjk_ratio_band'] in ('none', 'low')
                                     else 'strong' if touched >= 4 or (result['cjk_ratio_band'] == 'high' and touched >= 3)
                                     else 'moderate')
    if result['read_errors']:
        diagnostics.append(_diag(SEMANTIC_DIAGNOSTIC, 'read_error', 'io_error'))
    return result


_BILL_LITERAL = rb'"[^"\\\x00-\x1f]*(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})[^"\\\x00-\x1f]*)*"'
_BILL_STRINGS = re.compile(rb'(' + _BILL_LITERAL + rb')(\s*:\s*(' + _BILL_LITERAL + rb')?)?')
_BILL_METADATA_KEYS = {b'"type"', b'"timestamp"', b'"requestId"', b'"id"', b'"model"'}


def _mask_bill_text(match):
    """Preserve JSON structure, but do not deserialize prose or tool text."""
    key, separator, value = match.groups()
    if separator is None:
        return b'""'
    if value is not None and key not in _BILL_METADATA_KEYS:
        return match[0][:-len(value)] + b'""'
    return match[0]


def _bill_row(line, cutoff, now, ignored_models=()):
    row = json.loads(_BILL_STRINGS.sub(_mask_bill_text, line))
    if not isinstance(row, dict) or row.get('type') != 'assistant':
        return None
    msg = row.get('message')
    if not isinstance(msg, dict) or not isinstance(usage := msg.get('usage'), dict):
        return None
    stamp, mid, request, model = row.get('timestamp'), msg.get('id'), row.get('requestId'), msg.get('model')
    cache = usage.get('cache_creation')
    cache = cache if isinstance(cache, dict) else {}
    count = lambda value: value if type(value) is int and 0 <= value <= 2**53 - 1 else 0
    create = count(usage.get('cache_creation_input_tokens'))
    hour = count(cache.get('ephemeral_1h_input_tokens', usage.get('ephemeral_1h_input_tokens')))
    short = count(cache.get('ephemeral_5m_input_tokens', usage.get('ephemeral_5m_input_tokens')))
    counts = (count(usage.get('input_tokens')), count(usage.get('output_tokens')),
              count(usage.get('cache_read_input_tokens')), max(short, create - hour), hour)
    total = sum(counts)
    if isinstance(model, str) and model.lower() in ignored_models and total == 0:
        return 'synthetic'
    valid = lambda value: isinstance(value, str) and bool(value)
    if total == 0 and not (valid(mid) and valid(request)):
        return None
    if not (valid(stamp) and valid(mid) and valid(model)) or (request is not None and not valid(request)):
        raise ValueError('incomplete assistant metadata')
    when = dt.datetime.fromisoformat(stamp.removesuffix('Z') + '+00:00' if stamp.endswith('Z') else stamp)
    if when.tzinfo is None:
        raise ValueError('timestamp has no timezone')
    if not cutoff <= when <= now:
        return None
    return ((mid, request) if valid(request) else ('msg', mid)), (total, when, model, counts)


def _bill_model(model, models):
    # Use only known version prefixes, never borrow a rate from a different version.
    model = re.sub(r'-\d{8}$', '', model.lower()).replace('.', '-')
    match = re.fullmatch(r'(?:claude-)?(opus|sonnet|haiku|fable|mythos)-(\d+(?:-\d+)?)(?:-[a-z].*)?', model)
    if not match:
        return 'other', None
    family, version = match.groups()
    return family, models.get(f'claude-{family}-{version.removesuffix("-0")}')


_BILL_MAX_FILES = 2000
_BILL_MAX_TOTAL_BYTES = 1024 * 1024 * 1024
_BILL_MAX_FILE_BYTES = 128 * 1024 * 1024
_BILL_MAX_LINE_BYTES = 8 * 1024 * 1024
_BILL_MAX_RESPONSES = 250000


def estimate_token_bill(projects, spec, plan, diagnostics):
    """Stream local JSONL envelopes; only assistant timing, identity and numeric usage are consulted."""
    now = dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(days=spec['window_days'])
    errors, responses = 0, {}
    max_files, max_total_bytes, max_file_bytes = _BILL_MAX_FILES, _BILL_MAX_TOTAL_BYTES, _BILL_MAX_FILE_BYTES
    max_line_bytes, max_responses = _BILL_MAX_LINE_BYTES, _BILL_MAX_RESPONSES
    ignored_models = {m.lower() for m in spec['ignored_models']}
    try:
        recent, errors = _recent_transcripts(projects, cutoff.timestamp()) if not projects.is_symlink() else ([], 0)
    except FileNotFoundError:
        recent = []
    except OSError:
        recent, errors = [], 1
    truncated_files = max(0, len(recent) - max_files)
    truncated_lines = synthetic_ignored = total_bytes = 0
    for _, filename in recent[:max_files]:
        path = Path(filename)
        if path.is_symlink() or path.parent.is_symlink():
            continue
        remaining_total = max_total_bytes - total_bytes
        if remaining_total <= 0 or len(responses) >= max_responses:
            truncated_files += 1
            continue
        try:
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
            with os.fdopen(os.open(path, flags), 'rb') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    errors += 1
                    continue
                initial_size = info.st_size
                file_limit = min(max_file_bytes, remaining_total)
                file_bytes = 0
                broken = file_truncated = False
                while file_bytes < file_limit and file_bytes < initial_size:
                    if len(responses) >= max_responses:
                        file_truncated = True
                        break
                    line = stream.readline(max_line_bytes + 1)
                    if not line:
                        break
                    file_bytes += len(line)
                    total_bytes += len(line)
                    if len(line) > max_line_bytes:
                        if not line.endswith(b'\n'):
                            while file_bytes < file_limit:
                                skip = stream.readline(max_line_bytes)
                                if not skip:
                                    break
                                file_bytes += len(skip)
                                total_bytes += len(skip)
                                if skip.endswith(b'\n'):
                                    break
                            else:
                                file_truncated = True
                        truncated_lines += 1
                        continue
                    if b'"assistant"' not in line or b'"usage"' not in line:
                        stripped = line.lstrip()
                        if stripped and stripped[:1] != b'{':
                            broken = True
                        continue
                    is_tail = not line.endswith(b'\n')
                    try:
                        candidate = _bill_row(line, cutoff, now, ignored_models)
                    except (ValueError, RecursionError, OverflowError):
                        if is_tail:
                            break
                        broken = True
                        continue
                    if candidate == 'synthetic':
                        synthetic_ignored += 1
                    elif candidate:
                        key, row = candidate
                        previous = responses.get(key)
                        if previous is None or row[:2] >= previous[:2]:
                            responses[key] = row
                if initial_size > file_limit and file_bytes >= file_limit:
                    file_truncated = True
        except OSError:
            errors += 1
            continue
        errors += broken
        truncated_files += file_truncated
    by_family = dict.fromkeys(MODEL_FAMILIES, 0.0)
    tokens = unpriced = 0
    for total, _, model, counts in responses.values():
        family, rates = _bill_model(model, spec['models'])
        tokens += total
        if rates is None:
            unpriced += 1
        else:
            by_family[family] += sum(count * rate for count, rate in zip(counts, rates)) / 1_000_000
    if errors:
        diagnostics.append(_diag(TOKEN_BILL_DIAGNOSTIC, 'read_error', 'io_error'))
    return dict(checked=True, plan_usd=plan, estimated_api_usd=sum(by_family.values()), by_family=by_family,
                total_tokens_m=tokens / 1_000_000, deduped_responses=len(responses),
                unpriced_responses=unpriced, read_errors=errors,
                truncated_files=truncated_files, synthetic_ignored=synthetic_ignored)


def run_scan(rules, *, profile='friendly', offline=False, claude_dir=None, token_bill=False, plan_usd=None):
    if profile not in PROFILES:
        raise InputError('INVALID-PROFILE')
    intrusive = profile != 'friendly'
    system, home, diagnostics = platform.system().lower(), Path.home(), []
    config = _config_dir(home)
    ioreg = _platform_ioreg(diagnostics) if system == 'darwin' and intrusive else None
    snapshot = _collect_anchors(rules, system, diagnostics, ioreg, home, config,
                                None if intrusive else FRIENDLY_ANCHORS)
    spec = rules['vendors']['anthropic']['probes']
    probes = {}
    if intrusive:
        probes['ssh_environment'] = {'state': 'present', 'value': {key: key in os.environ for key in spec['ssh_environment']}}
    for id_, fn, args in (
        ('process_patterns', _processes, (system, spec['process_patterns'])),
        ('ports', _ports, (system, spec['ports'])),
        ('hosts', _hosts, (system, spec['hosts'])),
        ('telemetry_flags', _telemetry, (config, spec['telemetry_flags'])),
        ('virtualization', _virtualization, (system, spec['virtualization'])),
        ('dns_resolvers', _dns, (system, spec['dns_resolvers'])),
        ('root_certificates', _roots, (system,)),
        ('macos_region_info', _region_darwin, (spec['macos_region_info'], ioreg)),
    ):
        if not (intrusive or id_ in FRIENDLY_PROBES):
            continue
        supported = system in SYSTEMS or id_ == 'telemetry_flags'
        supported = supported and (id_ != 'macos_region_info' or system == 'darwin')
        probes[id_] = _observe(diagnostics, id_, fn, *args) if supported else _unsupported(diagnostics, id_)
    if intrusive:
        battery = {'linux': _battery_linux, 'darwin': _battery_darwin, 'windows': _battery_windows}.get(system)
        probes['battery'] = _observe(diagnostics, 'battery', battery) if battery else _unsupported(diagnostics, 'battery')
    result = dict(snapshot, profile=profile, probes=probes)
    vendor = rules['vendors']['anthropic']
    projects = Path(claude_dir).expanduser() if claude_dir else config / 'projects'
    result['behavior_rhythm'] = behavior_check.analyze_claude_projects(projects, vendor['behavior_rhythm']['window_days'])
    if profile == 'shameless':
        result['semantic_exposure'] = semantic_exposure(projects, vendor['semantic_audit'], diagnostics)
    if token_bill or profile == 'shameless':
        pricing = vendor['model_pricing']
        result['token_bill'] = estimate_token_bill(projects, pricing, pricing['default_plan_usd'] if plan_usd is None else plan_usd,
                                                   diagnostics)
    if not offline:
        result['network_quality'] = _network(vendor['network_qc'], system, diagnostics)
    return result


_LEGACY_SOURCES = {
    '/etc/machine-id': 'linux:/etc/machine-id',
    '/var/lib/dbus/machine-id': 'linux:/var/lib/dbus/machine-id',
    'dmi:product_uuid,board_serial,product_serial': 'linux:dmi',
    'linux:/proc/net/arp(default-gw)': 'linux:default_gateway_arp',
    'darwin:arp(default-gw)': 'darwin:default_gateway_arp',
    'windows:arp(default-gw)': 'windows:default_gateway_arp',
    'claude.json:userID': 'claude_json:legacy_v2',
    'wmic:bios+csproduct': 'windows:wmic:legacy_v2',
}


def _normalized(record, version, spec, legacy_os):
    if not isinstance(record, dict) or record.get('state') not in STATES or 'digest' not in record:
        return None
    state, digest = record['state'], record['digest']
    source = record.get('source' if version == SNAPSHOT_V2 else 'source_id')
    if state == 'present':
        if not isinstance(digest, str) or not re.fullmatch(r'(?:sha256:)?[0-9a-fA-F]+', digest):
            return None
        if not isinstance(source, str) or not source.strip():
            return None
    elif digest is not None:
        return None
    if source is not None and not isinstance(source, str):
        return None
    if version == SNAPSHOT_V2 and source:
        if re.fullmatch(r'/dev/disk/by-uuid(?:\s*\(\d+\))?', source):
            source = 'linux:/dev/disk/by-uuid'
        source = _LEGACY_SOURCES.get(source, source)
        if source == 'os:tz+locale' and legacy_os == 'Linux':
            source = 'linux:timezone_only:legacy_v2'
    if version == SNAPSHOT_V3 and any(record.get(key) != spec[key] for key in ('tier', 'volatility')):
        return None
    return dict(state=state, digest=digest.removeprefix('sha256:').lower() if digest else None,
                source_id=source, tier=spec['tier'], volatility=spec['volatility'])


def _comparison(b, a):
    if b is None or a is None:
        return 'INCOMPARABLE', 'invalid_anchor_record'
    bs, as_ = b['state'], a['state']
    if bs not in ('present', 'absent') or as_ not in ('present', 'absent'):
        return 'INCOMPARABLE', None
    if bs == as_ == 'absent':
        return 'INCOMPARABLE', None
    if b['source_id'] != a['source_id']:
        return 'INCOMPARABLE', None
    ephemeral = a['volatility'] == 'ephemeral_cache'
    if bs == 'present' and as_ == 'absent':
        return ('INCOMPARABLE', 'not_observed') if ephemeral else ('CONFIRMED_REMOVED', None)
    if bs == 'absent' and as_ == 'present':
        return ('INCOMPARABLE', 'newly_observed_cache') if ephemeral else ('ADDED', None)
    if b['digest'] == a['digest']:
        return 'UNCHANGED', None
    return 'CHANGED', None


def capture_time(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)', value):
        raise InputError('INVALID-SNAPSHOT-TIME')
    try:
        stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise InputError('INVALID-SNAPSHOT-TIME') from None
    return stamp.isoformat(timespec='seconds').replace('+00:00', 'Z')


def diff_snapshots(rules, before_path, *, after=None):
    try:
        before = json.loads(_text(before_path))
    except (OSError, ValueError, RecursionError):
        raise InputError('INVALID-SNAPSHOT-FILE') from None
    if not isinstance(before, dict) or before.get('schema') not in (SNAPSHOT_V2, SNAPSHOT_V3):
        raise InputError('INVALID-SNAPSHOT-SCHEMA')
    if not isinstance(before.get('anchors'), dict):
        raise InputError('INVALID-SNAPSHOT-ANCHORS')
    before_stamp = capture_time(before.get('captured_at_utc'))
    if after is None:
        after = collect_device_anchors(rules)
    after_stamp = capture_time(after.get('captured_at_utc'))
    if before_stamp > after_stamp:
        raise InputError('INVALID-SNAPSHOT-TIME-ORDER')
    details = {}
    missing = dict(state='missing', digest=None, source_id=None)
    for id_, spec in _definitions(rules).items():
        items = [_normalized(s['anchors'][id_], s['schema'], spec, s.get('os')) if id_ in s['anchors'] else missing
                 for s in (before, after)]
        status, substatus = _comparison(*items)
        details[id_] = dict(status=status, substatus=substatus, before=items[0], after=items[1])
    return dict(before_captured_at=before_stamp, after_captured_at=after_stamp, details=details,
                collector_diagnostics=after.get('collector_diagnostics', []))


def invalid_anchor_error(diff):
    if any(item['substatus'] == 'invalid_anchor_record' for item in diff['details'].values()):
        return 'INVALID-SNAPSHOT-ANCHOR'
    return None
