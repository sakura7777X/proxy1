#!/usr/bin/env bash
# SB6 0.3.0 | sing-box 六协议单文件安装与管理脚本（固定核心 sing-box 1.14.9 + SHA-256 校验）
#   VLESS+Reality+Vision / Hysteria2 / TUIC v5 / VLESS+WS+TLS / Trojan+TLS / AnyTLS+TLS
# 用法: sudo bash sb6.sh install      交互式安装（全部回车 = 默认值）
#       sudo bash sb6.sh install -y   无交互，全部默认
#       sudo sb6 help                 安装后的管理命令
# 不依赖域名与 Cloudflare；不执行任何远程脚本。安装前请阅读 README.md。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if ! command -v python3 >/dev/null 2>&1; then
  echo '需要 python3。Debian/Ubuntu: apt-get update && apt-get install -y python3 ca-certificates' >&2
  exit 1
fi
exec python3 -I -X utf8 - "$0" "$@" <<'SB6_PYTHON'
import argparse
import base64
import copy
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import platform
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import quote, urlencode

APP = '0.3.0'
CORE = '1.14.9'
HASHES = {  # 官方 Release 资产 sing-box-1.14.9-linux-<arch>.tar.gz 的 SHA-256
    'amd64': '24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33',
    'arm64': '4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505',
}
ETC = pathlib.Path('/etc/sb6')
DATA = pathlib.Path('/var/lib/sb6')
LIB = pathlib.Path('/usr/local/libexec/sb6')
BIN = LIB / 'sing-box'
ENTRY = pathlib.Path('/usr/local/sbin/sb6')
UNIT = pathlib.Path('/etc/systemd/system/sb6.service')
LOCK = '/run/sb6.lock'
USER = 'sb6svc'
MARKER = '# Managed by SB6\n'
SCRIPT = None  # 由 main() 设置为当前脚本路径

PROTOCOLS = ('reality', 'hy2', 'tuic', 'ws', 'trojan', 'anytls')
TCP = ('reality', 'ws', 'trojan', 'anytls')
UDP = ('hy2', 'tuic')
CERT_TCP = ('trojan', 'anytls', 'ws')  # 使用证书的 TCP 协议（本机 TLS 自检按此顺序选端口）
PORTS = {'reality': 443, 'hy2': 443, 'tuic': 8443, 'ws': 8443, 'trojan': 2053, 'anytls': 2083}
LABELS = {'reality': 'VLESS+Reality+Vision', 'hy2': 'Hysteria2', 'tuic': 'TUIC v5',
          'ws': 'VLESS+WS+TLS', 'trojan': 'Trojan+TLS', 'anytls': 'AnyTLS+TLS'}
SUFFIX = {'reality': 'Reality', 'hy2': 'Hy2', 'tuic': 'TUIC', 'ws': 'WS', 'trojan': 'Trojan', 'anytls': 'AnyTLS'}
REALITY_CANDIDATES = ['www.microsoft.com', 'www.apple.com', 'www.amazon.com']
DEFAULT_SNI = 'www.bing.com'
SETTING_KEYS = {'server_ip', 'domain', 'email', 'acme_ca', 'reality_host', 'tls_sni', 'ports', 'protocols',
                'ipv6_egress', 'listen', 'name'}
BLOCK_CIDRS = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
    '192.0.0.0/24', '198.18.0.0/15', '224.0.0.0/4', '240.0.0.0/4',
    '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8',
]
PROBE_HELP = {
    'dns': '域名解析失败：检查拼写或本机 DNS。',
    'network': '无法连接目标 443 端口：检查本机出站网络/防火墙，或更换握手域名。',
    'intercepted': '连接被重置或收到非 TLS 数据：通常是本机出口被代理、透明网关或防火墙接管，'
                   '并不代表目标站点不支持 TLS 1.3。请确认本机直连出口（检查 http_proxy/https_proxy、'
                   '透明代理、云厂商出口策略）后重试。',
    'cert': '证书校验失败：目标证书不被信任、域名不符，或连接被中间人替换。请更换握手域名。',
    'tls_version': '目标不支持 TLS 1.3：请更换握手域名。',
    'tls_other': 'TLS 握手失败：请更换握手域名。',
}


class Fail(Exception):
    pass


def fail(message):
    raise Fail(message)


def say(*lines):
    print(*lines, sep='\n', flush=True)


def run(args, *, timeout=60, capture=True, check=True):
    # 参数不经过 shell；失败时只回显 stderr 末尾，绝不回显 stdout（可能含密钥）。
    args = [str(x) for x in args]
    r = subprocess.run(args, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE if capture else None,
                       stderr=subprocess.PIPE if capture else None,
                       text=True, errors='replace', timeout=timeout)
    if check and r.returncode:
        tail = re.sub(r'\x1b\[[0-9;]*m', '', r.stderr or '').strip().splitlines()[-6:]
        fail(f'{pathlib.Path(args[0]).name} {" ".join(args[1:3])} 失败 (exit {r.returncode})'
             + ('\n  ' + '\n  '.join(tail) if tail else ''))
    return r


def atomic(path, content, mode=0o600, gid=None):
    path = pathlib.Path(path)
    if path.is_symlink():
        fail(f'拒绝写入符号链接: {path}')
    fd, tmp = tempfile.mkstemp(prefix='.sb6-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            if gid is not None:
                os.fchown(f.fileno(), 0, gid)
            f.write(content.encode() if isinstance(content, str) else content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def dump(obj):
    return json.dumps(obj, indent=2, ensure_ascii=False) + '\n'


# ---------------------------------------------------------------- 设置校验

def hostname(value, what='域名'):
    if not isinstance(value, str) or not value.strip():
        fail(f'{what}不能为空')
    value = value.strip().lower().rstrip('.')
    if len(value) > 253 or '.' not in value or not all(
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in value.split('.')):
        fail(f'{what}无效: {value!r}（需为完整 ASCII 域名，国际化域名请先转 Punycode）')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    fail(f'{what}必须是域名，不能是 IP 地址')


def validate_settings(obj):
    if not isinstance(obj, dict):
        fail('设置必须是 JSON 对象')
    if set(obj) - SETTING_KEYS:
        fail('未知设置项: ' + ', '.join(sorted(set(obj) - SETTING_KEYS)))
    s = {}
    try:
        ip = ipaddress.ip_address(str(obj.get('server_ip') or '').strip())
    except ValueError:
        fail('server_ip 不是有效的 IP 地址')
    if not ip.is_global:
        fail('server_ip 必须是客户端可达的公网 IP（IPv4 或 IPv6）')
    s['server_ip'] = str(ip)
    s['domain'] = hostname(obj['domain'], '域名') if obj.get('domain') else ''
    email = obj.get('email') or ''
    if not isinstance(email, str) or (email and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email.strip())):
        fail('ACME 邮箱格式无效')
    s['email'] = email.strip()
    s['acme_ca'] = obj.get('acme_ca') or 'letsencrypt'  # 进阶项：自定义 ACME 目录 URL（如 staging），默认 Let's Encrypt
    if not isinstance(s['acme_ca'], str) or not (s['acme_ca'] == 'letsencrypt' or re.fullmatch(r'https://[^\s"]+', s['acme_ca'])):
        fail('acme_ca 只能是 "letsencrypt" 或 https:// 开头的 ACME 目录地址')
    s['reality_host'] = hostname(obj.get('reality_host'), 'Reality 握手域名')
    s['tls_sni'] = hostname(obj.get('tls_sni') or DEFAULT_SNI, '自签证书 SNI')
    if s['domain'] and s['domain'] == s['reality_host']:
        fail('Reality 握手域名必须是第三方站点，不能与本机域名相同')
    protocols = obj.get('protocols', list(PROTOCOLS))
    if not isinstance(protocols, list) or not protocols or any(x not in PROTOCOLS for x in protocols):
        fail('protocols 必须是非空列表，可选: ' + ', '.join(PROTOCOLS))
    s['protocols'] = [x for x in PROTOCOLS if x in protocols]
    supplied = obj.get('ports') or {}
    if not isinstance(supplied, dict) or set(supplied) - set(PORTS):
        fail('ports 无效，可用键: ' + ', '.join(PORTS))
    ports = {**PORTS, **supplied}
    if any(type(v) is not int or not 1 <= v <= 65535 for v in ports.values()):
        fail('端口必须是 1-65535 的整数')
    s['ports'] = {x: ports[x] for x in PROTOCOLS}
    for group, kind in ((TCP, 'TCP'), (UDP, 'UDP')):
        used = {80: None} if kind == 'TCP' and s['domain'] else {}
        for x in group:
            if x not in s['protocols']:
                continue
            if ports[x] in used:
                other = used[ports[x]]
                fail(f'{kind} 端口 {ports[x]} 冲突: {LABELS[x]} 与 '
                     + (LABELS[other] if other else 'ACME HTTP-01 验证（域名模式保留 TCP 80）'))
            used[ports[x]] = x
    if type(obj.get('ipv6_egress', False)) is not bool:
        fail('ipv6_egress 必须是 true 或 false')
    s['ipv6_egress'] = obj.get('ipv6_egress', False)
    s['listen'] = obj.get('listen', '::')
    if s['listen'] not in ('::', '0.0.0.0'):
        fail('listen 只能是 "::" 或 "0.0.0.0"')
    s['name'] = obj.get('name', 'SB6')
    if not isinstance(s['name'], str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,24}', s['name']):
        fail('name 只能包含字母、数字、点、下划线、连字符（最长 24）')
    return s


# ---------------------------------------------------------------- 环境探测

def detect_public_ip():
    for family, target in ((socket.AF_INET, '8.8.8.8'), (socket.AF_INET6, '2001:4860:4860::8888')):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((target, 53))  # UDP connect 不发包，只取本机出口地址
                ip = ipaddress.ip_address(sock.getsockname()[0])
            if ip.is_global:
                return str(ip)
        except OSError:
            continue
    # 网卡是内网地址（AWS/GCP/Oracle 等 1:1 NAT）：询问公共回显服务
    for url in ('https://api.ipify.org', 'https://ipv4.icanhazip.com'):
        try:
            request = urllib.request.Request(url, headers={'User-Agent': 'sb6/' + APP})
            with urllib.request.urlopen(request, timeout=8) as response:
                ip = ipaddress.ip_address(response.read(64).decode('ascii', 'replace').strip())
            if ip.is_global:
                return str(ip)
        except (OSError, ValueError):
            continue
    return ''


def detect_listen():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(('::', 0))
        return '::'
    except OSError:
        return '0.0.0.0'


def detect_ipv6_egress():
    for target in ('2606:4700:4700::1111', '2001:4860:4860::8888'):
        try:
            with socket.create_connection((target, 443), timeout=4):
                return True
        except OSError:
            continue
    return False


def port_free(port, udp, listen):
    families = [(socket.AF_INET, '0.0.0.0')] + ([(socket.AF_INET6, '::')] if listen == '::' else [])
    for family, addr in families:
        with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            if not udp:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((addr, port))
            except OSError:
                return False
    return True


def wanted_ports(s):
    wanted = [(s['ports'][x], x in UDP, LABELS[x]) for x in s['protocols']]
    if s['domain']:
        wanted.append((80, False, 'ACME HTTP-01 验证'))
    return wanted


def probe_ports(s, held=()):
    for port, udp, label in wanted_ports(s):
        if (port, udp) not in held and not port_free(port, udp, s['listen']):
            fail(f'{"UDP" if udp else "TCP"} 端口 {port}（{label}）已被占用。脚本不会停止其他服务；'
                 '请释放端口或改用其他端口。')


def probe_reality(host, port=443, address=None, timeout=10):
    """探测握手域名：返回 (类别, 详情)。类别 ok 表示通过公信证书完成 TLS 1.3 握手。"""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(['h2', 'http/1.1'])
    try:
        raw = socket.create_connection((address or host, port), timeout=timeout)
    except socket.gaierror as exc:
        return 'dns', str(exc)
    except OSError as exc:
        return 'network', f'{type(exc).__name__}: {exc}'
    try:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return 'ok', tls.selected_alpn_protocol() or ''
    except ssl.SSLCertVerificationError as exc:
        return 'cert', exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        text = f'{exc.reason or ""} {exc}'.upper()
        if any(k in text for k in ('WRONG_VERSION_NUMBER', 'EOF', 'UNKNOWN_PROTOCOL', 'HTTP_REQUEST',
                                   'RECORD_LAYER_FAILURE', 'BAD_RECORD', 'DECODE_ERROR', 'PACKET_LENGTH')):
            return 'intercepted', str(exc)
        if any(k in text for k in ('PROTOCOL_VERSION', 'UNSUPPORTED_PROTOCOL', 'NO_PROTOCOLS_AVAILABLE')):
            return 'tls_version', str(exc)
        return 'tls_other', str(exc)
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
        return 'intercepted', f'{type(exc).__name__}: {exc}'
    except OSError as exc:
        return 'network', f'{type(exc).__name__}: {exc}'
    finally:
        raw.close()


def choose_reality(candidates, skip=False, probe=None):
    """依次探测候选握手域名，返回第一个通过的；全部失败时按原因分类报错。"""
    if skip:
        say(f'已跳过 Reality 握手域名探测，直接使用 {candidates[0]}（风险自负）。')
        return candidates[0]
    kinds = []
    for host in candidates:
        kind, detail = (probe or probe_reality)(host)
        if kind == 'ok':
            say(f'  ✓ {host}: 公信证书 + TLS 1.3 握手通过' + ('' if detail == 'h2' else '（未协商 h2，可用但建议优先选支持 h2 的站点）'))
            return host
        kinds.append(kind)
        say(f'  ✗ {host}: {PROBE_HELP[kind]}', f'      详情: {detail}')
    if set(kinds) == {'intercepted'}:
        fail('所有候选握手域名都“被重置/返回非 TLS 数据”——问题在本机出口而不在这些站点：'
             '本机很可能处于强制代理或非直连出口之后。\n请恢复直连后重试；'
             '若确认 sing-box 运行时出口正常，可加 --skip-reality-probe 跳过探测。')
    fail('没有可用的 Reality 握手域名（原因见上）。请换用其他支持 TLS 1.3 的大站域名，'
         '多个候选用逗号分隔；或加 --skip-reality-probe 跳过探测。')


def check_domain_points_here(s):
    try:
        found = {ipaddress.ip_address(x[4][0].split('%')[0]) for x in socket.getaddrinfo(s['domain'], None)}
    except (socket.gaierror, ValueError):
        fail(f'域名 {s["domain"]} 解析失败。请先添加指向本机的 A/AAAA 记录。')
    if ipaddress.ip_address(s['server_ip']) not in found:
        fail(f'域名 {s["domain"]} 当前解析到 {", ".join(sorted(map(str, found)))}，不包含本机 {s["server_ip"]}。\n'
             '本脚本不套 CDN：记录必须直接指向本机（Cloudflare 用户请关闭橙云，设为“仅 DNS”）。\n'
             '刚改完解析可稍后重试，或加 --skip-dns-check 跳过。')


# ---------------------------------------------------------------- 核心下载

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith('https://'):
            raise urllib.error.URLError('拒绝非 HTTPS 跳转')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, dest, limit=150_000_000, deadline=600):
    opener = urllib.request.build_opener(HTTPSOnly)
    error = None
    for attempt in range(3):
        try:
            start, size = time.monotonic(), 0
            request = urllib.request.Request(url, headers={'User-Agent': 'sb6/' + APP})
            with opener.open(request, timeout=30) as response, open(dest, 'wb') as out:
                while True:
                    chunk = response.read(1 << 20)
                    if not chunk:
                        return
                    size += len(chunk)
                    if size > limit or time.monotonic() - start > deadline:
                        raise OSError('下载超出大小或时间限制')
                    out.write(chunk)
        except (OSError, http.client.HTTPException) as exc:
            error = exc
            time.sleep(2 * (attempt + 1))
    fail(f'下载失败: {error}\n可在能访问 GitHub 的机器下载同名文件后用 --core-archive 指定本地路径（仍会校验 SHA-256）。')


def download_binary(directory, archive=None):
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if arch is None:
        fail('仅支持 Linux amd64 / arm64。')
    name = f'sing-box-{CORE}-linux-{arch}.tar.gz'
    if archive:
        archive = pathlib.Path(archive)
        if not archive.is_file():
            fail(f'--core-archive 指定的文件不存在: {archive}')
    else:
        archive = pathlib.Path(directory) / name
        say(f'下载官方 sing-box {CORE} ({arch}) 并校验固定 SHA-256...')
        fetch(f'https://github.com/SagerNet/sing-box/releases/download/v{CORE}/{name}', archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != HASHES[arch]:
        fail(f'SHA-256 不匹配，文件未被执行。期望 {name} = {HASHES[arch]}')
    binary = pathlib.Path(directory) / 'sing-box'
    with tarfile.open(archive, 'r:gz') as tar:
        members = [m for m in tar.getmembers() if m.isfile() and m.name.endswith('/sing-box')]
        if len(members) != 1 or members[0].size > 200_000_000:
            fail('发布包结构异常。')
        atomic(binary, tar.extractfile(members[0]).read(), 0o755)
    version = run([binary, 'version']).stdout
    if f'sing-box version {CORE}\n' not in version:
        fail('核心版本与预期不符。')
    for tag in ('with_quic', 'with_utls', 'with_acme'):
        if tag not in version:
            fail('核心缺少必需的构建特性: ' + tag)
    return binary


# ---------------------------------------------------------------- 凭据与证书

def keypair(binary):
    match = re.search(r'PrivateKey:\s+(\S+)\s+PublicKey:\s+(\S+)', run([binary, 'generate', 'reality-keypair']).stdout)
    if not match:
        fail('密钥生成器输出异常。')
    return {'private': match[1], 'public': match[2]}


def der_item(data, pos):
    """读取一个 DER 元素头，返回 (tag, 内容起点, 内容长度)。"""
    tag, first = data[pos], data[pos + 1]
    if first < 0x80:
        return tag, pos + 2, first
    count = first & 0x7F
    if not 1 <= count <= 4:
        fail('证书 DER 编码异常。')
    return tag, pos + 2 + count, int.from_bytes(data[pos + 2:pos + 2 + count], 'big')


def spki_der(cert_der):
    """从 X.509 证书 DER 中取出 SubjectPublicKeyInfo（用于公钥 pin）。"""
    _, start, _ = der_item(cert_der, 0)       # Certificate
    _, pos, _ = der_item(cert_der, start)     # TBSCertificate
    tag, begin, length = der_item(cert_der, pos)
    if tag == 0xA0:                           # [0] version
        pos = begin + length
    for _ in range(5):                        # serial, signature, issuer, validity, subject
        _, begin, length = der_item(cert_der, pos)
        pos = begin + length
    tag, begin, length = der_item(cert_der, pos)
    if tag != 0x30:
        fail('证书结构异常：未找到公钥信息。')
    return cert_der[pos:begin + length]


def cert_fingerprints(cert_pem):
    der = ssl.PEM_cert_to_DER_cert(cert_pem.strip() + '\n')
    return {'sha256': hashlib.sha256(der).hexdigest(),  # 证书指纹(hex): Hy2 pinSHA256 / Xray pcs / mihomo fingerprint
            'spki_sha256': base64.b64encode(hashlib.sha256(spki_der(der)).digest()).decode()}  # sing-box 公钥 pin


def new_cert(binary, sni):
    output = run([binary, 'generate', 'tls-keypair', sni, '-m', '120']).stdout.replace('\r', '')
    key = re.search(r'-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----', output, re.S)
    cert = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', output, re.S)
    if not key or not cert:
        fail('自签证书生成器输出异常。')
    return {'sni': sni, 'key_pem': key[0] + '\n', 'cert_pem': cert[0] + '\n', **cert_fingerprints(cert[0])}


def new_credentials(protocol, binary):
    password = lambda: secrets.token_urlsafe(24)
    if protocol == 'reality':
        return {'uuid': str(uuid.uuid4()), **keypair(binary), 'short_id': secrets.token_hex(8)}
    if protocol == 'tuic':
        return {'uuid': str(uuid.uuid4()), 'password': password()}
    if protocol == 'ws':
        return {'uuid': str(uuid.uuid4()), 'path': '/' + secrets.token_hex(12)}
    return {'password': password()}


def new_state(s, binary):
    state = {'schema': 2, 'app': APP, 'core': CORE, 'settings': s}
    for protocol in PROTOCOLS:  # 未启用的协议也预生成独立凭据，之后 enable 即可用
        state[protocol] = new_credentials(protocol, binary)
    state['cert'] = new_cert(binary, s['tls_sni'])  # 域名模式下不使用，留作切回自签
    return state


# ---------------------------------------------------------------- 配置生成

def tls_name(state):
    return state['settings']['domain'] or state['settings']['tls_sni']


def reality_tls(state, client=False):
    keys, host = state['reality'], state['settings']['reality_host']
    tls = {'enabled': True, 'server_name': host}
    if client:
        tls['utls'] = {'enabled': True, 'fingerprint': 'chrome'}
        tls['reality'] = {'enabled': True, 'public_key': keys['public'], 'short_id': keys['short_id']}
    else:
        tls['reality'] = {'enabled': True, 'private_key': keys['private'], 'short_id': [keys['short_id']],
                          'handshake': {'server': host, 'server_port': 443}}
    return tls


def server_tls(state, alpn=None, tcp=False):
    tls = {'enabled': True, 'server_name': tls_name(state)}
    if state['settings']['domain']:
        tls['certificate_provider'] = 'acme'
    else:
        tls['certificate'] = state['cert']['cert_pem'].strip().splitlines()
        tls['key'] = state['cert']['key_pem'].strip().splitlines()
    if alpn:
        tls['alpn'] = alpn
    if tcp:
        tls['min_version'] = '1.3'  # TLS 1.3 下证书加密传输，旁路观察不到证书内容
    return tls


def client_tls(state, alpn=None):
    tls = {'enabled': True, 'server_name': tls_name(state)}
    if not state['settings']['domain']:
        tls['certificate_public_key_sha256'] = [state['cert']['spki_sha256']]
    if alpn:
        tls['alpn'] = alpn
    return tls


def server_config(state):
    s, p = state['settings'], state['settings']['ports']
    inbound = lambda kind, tag, **extra: {'type': kind, 'tag': tag, 'listen': s['listen'], 'listen_port': p[tag], **extra}
    build = {
        'reality': lambda: inbound('vless', 'reality', tls=reality_tls(state),
                                   users=[{'uuid': state['reality']['uuid'], 'flow': 'xtls-rprx-vision'}]),
        'hy2': lambda: inbound('hysteria2', 'hy2', tls=server_tls(state, ['h3']),
                               users=[{'password': state['hy2']['password']}]),
        'tuic': lambda: inbound('tuic', 'tuic', tls=server_tls(state, ['h3']), congestion_control='bbr',
                                users=[{'uuid': state['tuic']['uuid'], 'password': state['tuic']['password']}]),
        'ws': lambda: inbound('vless', 'ws', tls=server_tls(state, ['http/1.1'], tcp=True),
                              users=[{'uuid': state['ws']['uuid']}],
                              transport={'type': 'ws', 'path': state['ws']['path']}),
        'trojan': lambda: inbound('trojan', 'trojan', tls=server_tls(state, tcp=True),
                                  users=[{'password': state['trojan']['password']}]),
        'anytls': lambda: inbound('anytls', 'anytls', tls=server_tls(state, tcp=True),
                                  users=[{'password': state['anytls']['password']}]),
    }
    strategy = 'prefer_ipv4' if s['ipv6_egress'] else 'ipv4_only'
    rules = [{'action': 'resolve', 'strategy': strategy},
             {'ip_cidr': BLOCK_CIDRS + [str(ipaddress.ip_network(s['server_ip']))], 'action': 'reject'}]
    if not s['ipv6_egress']:
        rules.append({'ip_version': 6, 'action': 'reject'})
    config = {
        'log': {'level': 'warn', 'timestamp': False},
        'dns': {'servers': [{'type': 'local', 'tag': 'local'}], 'strategy': strategy},
        'inbounds': [build[x]() for x in s['protocols']],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {'rules': rules, 'final': 'direct', 'default_domain_resolver': 'local'},
    }
    if s['domain'] and any(x not in ('reality',) for x in s['protocols']):
        provider = {'type': 'acme', 'tag': 'acme', 'domain': [s['domain']], 'default_server_name': s['domain'],
                    'provider': s['acme_ca'], 'data_directory': str(DATA / 'acme'), 'key_type': 'p256',
                    'disable_tls_alpn_challenge': True}  # 只用 HTTP-01（TCP 80）
        if s['email']:
            provider['email'] = s['email']
        config['certificate_providers'] = [provider]
    return config


def client_outbounds(state):
    s, p = state['settings'], state['settings']['ports']
    host = s['domain'] or s['server_ip']  # 证书协议：域名模式连域名，自签模式连 IP
    out = lambda kind, tag, server, **extra: {'type': kind, 'tag': tag, 'server': server, 'server_port': p[tag], **extra}
    build = {
        'reality': lambda: out('vless', 'reality', s['server_ip'], uuid=state['reality']['uuid'],
                               flow='xtls-rprx-vision', tls=reality_tls(state, True)),
        'hy2': lambda: out('hysteria2', 'hy2', host, password=state['hy2']['password'], tls=client_tls(state, ['h3'])),
        'tuic': lambda: out('tuic', 'tuic', host, uuid=state['tuic']['uuid'], password=state['tuic']['password'],
                            congestion_control='bbr', udp_relay_mode='native', tls=client_tls(state, ['h3'])),
        'ws': lambda: out('vless', 'ws', host, uuid=state['ws']['uuid'], tls=client_tls(state, ['http/1.1']),
                          transport={'type': 'ws', 'path': state['ws']['path'], 'headers': {'Host': tls_name(state)}}),
        'trojan': lambda: out('trojan', 'trojan', host, password=state['trojan']['password'], tls=client_tls(state)),
        'anytls': lambda: out('anytls', 'anytls', host, password=state['anytls']['password'], tls=client_tls(state)),
    }
    return [build[x]() for x in s['protocols']]


def client_config(state, only=None):
    outbounds = [o for o in client_outbounds(state) if only in (None, o['tag'])]
    tags = [o['tag'] for o in outbounds]
    groups = [] if only else [
        {'type': 'selector', 'tag': 'proxy', 'outbounds': ['auto'] + tags, 'default': 'auto'},
        {'type': 'urltest', 'tag': 'auto', 'outbounds': tags,
         'url': 'https://www.gstatic.com/generate_204', 'interval': '3m', 'tolerance': 50},
    ]
    return {'log': {'level': 'warn'},
            'dns': {'servers': [{'type': 'local', 'tag': 'local'}]},
            'inbounds': [{'type': 'mixed', 'tag': 'mixed-in', 'listen': '127.0.0.1', 'listen_port': 2080}],
            'outbounds': groups + outbounds,
            'route': {'final': only or 'proxy', 'default_domain_resolver': 'local'}}


def share_links(state):
    s, p = state['settings'], state['settings']['ports']
    bracket = lambda host: f'[{host}]' if ':' in host else host
    ip, host, sni = bracket(s['server_ip']), bracket(s['domain'] or s['server_ip']), tls_name(state)
    pin = '' if s['domain'] else state['cert']['sha256']
    query = lambda items: urlencode(items, quote_via=quote)
    title = lambda x: '#' + quote(f'{s["name"]}-{SUFFIX[x]}')
    # 自签模式：各客户端的“跳过校验/固定证书”参数名不统一，全部写上；未知参数会被忽略
    loose = [('allowInsecure', '1'), ('insecure', '1'), ('pcs', pin)] if pin else []
    build = {
        'reality': lambda: f'vless://{state["reality"]["uuid"]}@{ip}:{p["reality"]}?' + query([
            ('encryption', 'none'), ('flow', 'xtls-rprx-vision'), ('security', 'reality'),
            ('sni', s['reality_host']), ('fp', 'chrome'), ('pbk', state['reality']['public']),
            ('sid', state['reality']['short_id']), ('type', 'tcp'), ('headerType', 'none')]),
        'hy2': lambda: f'hysteria2://{state["hy2"]["password"]}@{host}:{p["hy2"]}/?' + query(
            [('sni', sni)] + ([('insecure', '1'), ('pinSHA256', pin)] if pin else [])),
        'tuic': lambda: f'tuic://{state["tuic"]["uuid"]}:{state["tuic"]["password"]}@{host}:{p["tuic"]}?' + query(
            [('sni', sni), ('alpn', 'h3'), ('congestion_control', 'bbr'), ('udp_relay_mode', 'native')]
            + ([('allow_insecure', '1')] + loose if pin else [])),
        'ws': lambda: f'vless://{state["ws"]["uuid"]}@{host}:{p["ws"]}?' + query(
            [('encryption', 'none'), ('security', 'tls'), ('sni', sni), ('alpn', 'http/1.1'),
             ('type', 'ws'), ('host', sni), ('path', state['ws']['path'])] + loose),
        'trojan': lambda: f'trojan://{state["trojan"]["password"]}@{host}:{p["trojan"]}?' + query(
            [('security', 'tls'), ('sni', sni), ('type', 'tcp'), ('headerType', 'none')] + loose),
        'anytls': lambda: f'anytls://{state["anytls"]["password"]}@{host}:{p["anytls"]}/?' + query(
            [('sni', sni)] + ([('insecure', '1')] if pin else [])),
    }
    return [(x, build[x]() + title(x)) for x in s['protocols']]


def mihomo_config(state):
    s, p = state['settings'], state['settings']['ports']
    host, sni = s['domain'] or s['server_ip'], tls_name(state)
    pin = {} if s['domain'] else {'fingerprint': state['cert']['sha256']}
    node = lambda tag, kind, server, **extra: {'name': f'{s["name"]}-{SUFFIX[tag]}', 'type': kind,
                                               'server': server, 'port': p[tag], **extra}
    build = {
        'reality': lambda: node('reality', 'vless', s['server_ip'], uuid=state['reality']['uuid'], network='tcp',
                                tls=True, udp=True, flow='xtls-rprx-vision', servername=s['reality_host'],
                                **{'reality-opts': {'public-key': state['reality']['public'],
                                                    'short-id': state['reality']['short_id']},
                                   'client-fingerprint': 'chrome'}),
        'hy2': lambda: node('hy2', 'hysteria2', host, password=state['hy2']['password'], sni=sni, alpn=['h3'], **pin),
        'tuic': lambda: node('tuic', 'tuic', host, uuid=state['tuic']['uuid'], password=state['tuic']['password'],
                             sni=sni, alpn=['h3'], **{'udp-relay-mode': 'native', 'congestion-controller': 'bbr'}, **pin),
        'ws': lambda: node('ws', 'vless', host, uuid=state['ws']['uuid'], udp=True, tls=True, network='ws',
                           servername=sni, alpn=['http/1.1'],
                           **{'ws-opts': {'path': state['ws']['path'], 'headers': {'Host': sni}}}, **pin),
        'trojan': lambda: node('trojan', 'trojan', host, password=state['trojan']['password'], udp=True, sni=sni, **pin),
        'anytls': lambda: node('anytls', 'anytls', host, password=state['anytls']['password'], udp=True, sni=sni, **pin),
    }
    proxies = [build[x]() for x in s['protocols']]
    names = [x['name'] for x in proxies]
    return {'mixed-port': 7890, 'allow-lan': False, 'mode': 'rule', 'log-level': 'warning',
            'proxies': proxies,
            'proxy-groups': [
                {'name': 'PROXY', 'type': 'select', 'proxies': ['AUTO'] + names},
                {'name': 'AUTO', 'type': 'url-test', 'proxies': names,
                 'url': 'https://www.gstatic.com/generate_204', 'interval': 300}],
            'rules': ['MATCH,PROXY']}


def yaml_lines(value, depth=0):
    """极简 YAML 输出（仅 dict/list/str/int/bool）；字符串一律 JSON 双引号，YAML 可直接解析。"""
    pad, scalar = '  ' * depth, lambda v: json.dumps(v)
    lines = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)) and item:
                lines += [f'{pad}{key}:'] + yaml_lines(item, depth + 1)
            else:
                lines.append(f'{pad}{key}: {scalar(item)}')
    else:
        for item in value:
            if isinstance(item, dict):
                block = yaml_lines(item, depth + 1)
                lines += [pad + '- ' + block[0].lstrip()] + block[1:]
            else:
                lines.append(f'{pad}- {scalar(item)}')
    return lines


def export_files(state):
    s = state['settings']
    links = share_links(state)
    if s['domain']:
        mode = (f'证书模式: 域名 {s["domain"]} + Let\'s Encrypt 正式证书，客户端严格校验，无需任何“跳过验证”。\n'
                '证书协议的服务器地址是域名；Reality 始终直连 IP。\n')
    else:
        mode = (f'证书模式: 自签证书（SNI 伪装为 {s["tls_sni"]}），无需域名。\n'
                '  - sing-box.json 用公钥指纹 certificate_public_key_sha256 固定证书，不关闭校验。\n'
                '  - mihomo.yaml 用 fingerprint 固定证书，不使用 skip-cert-verify。\n'
                '  - links.txt 同时带“跳过校验”和“证书指纹”参数：支持指纹的客户端按指纹校验；\n'
                '    只认“跳过校验”的客户端不校验签发者——流量仍加密、仍需密码，但理论上存在中间人风险。\n'
                f'  - 证书 SHA-256 指纹（hex）: {state["cert"]["sha256"]}\n'
                f'  - 公钥 SHA-256（base64）: {state["cert"]["spki_sha256"]}\n'
                '  想要严格校验且不带任何跳过参数：准备一个直连解析到本机的域名后运行 sb6 domain 你的域名。\n')
    readme = (
        '这些文件含私密凭据：不要公开，不要粘贴到在线转换网站。\n\n'
        'links.txt      分享链接，每行一个节点；整份复制后在客户端“从剪贴板导入”。\n'
        'sing-box.json  sing-box 1.13+ 客户端配置：本地 SOCKS/HTTP 代理 127.0.0.1:2080，含自动测速与手动选择。\n'
        '               这是本地代理配置，不是手机全局 TUN 配置。\n'
        'mihomo.yaml    mihomo (Clash Meta) 配置：本地混合代理 127.0.0.1:7890；也可只复制 proxies 段。\n\n'
        + mode +
        '\nReality 不使用证书，不受上述证书模式影响。\n'
        '服务器拒绝访问回环、内网、链路本地/云元数据地址以及本机公网 IP：这是上网代理，不是内网入口。\n'
        '改端口、增删协议、轮换凭据后请重新获取本目录文件（sb6 export 会自动重写）。\n')
    return {'links.txt': '\n'.join(uri for _, uri in links) + '\n',
            'sing-box.json': dump(client_config(state)),
            'mihomo.yaml': '\n'.join(yaml_lines(mihomo_config(state))) + '\n',
            'README.txt': readme}


def unit_text():
    return MARKER + f'''[Unit]
Description=SB6 sing-box multi-protocol server
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User={USER}
Group={USER}
WorkingDirectory={DATA}
ExecStartPre={BIN} check -c {ETC}/config.json
ExecStart={BIN} run -c {ETC}/config.json
Restart=on-failure
RestartSec=5
TimeoutStartSec=90
TimeoutStopSec=30
UMask=0077
LimitNOFILE=65536
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
RestrictSUIDSGID=true
RestrictRealtime=true
RestrictNamespaces=true
LockPersonality=true
RemoveIPC=true
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
ReadWritePaths={DATA}
InaccessiblePaths=-{ETC}/state.json -{ETC}/exports

[Install]
WantedBy=multi-user.target
'''


# ---------------------------------------------------------------- 系统交互

def require_environment(skip_os=False):
    if os.geteuid() != 0:
        fail('请以 root 运行（sudo bash sb6.sh ... 或 sudo sb6 ...）。')
    if platform.system() != 'Linux' or not pathlib.Path('/run/systemd/system').is_dir():
        fail('需要运行 systemd 的 Linux VPS（不支持容器、OpenRC 等环境）。')
    if sys.version_info < (3, 8):
        fail('需要 Python 3.8 或更新版本。')
    if not skip_os:
        release = pathlib.Path('/etc/os-release').read_text()
        distro = re.search(r'^ID="?(debian|ubuntu)"?$', release, re.M)
        major = re.search(r'^VERSION_ID="?(\d+)', release, re.M)
        if not distro or not major or int(major[1]) < {'debian': 12, 'ubuntu': 22}[distro[1]]:
            fail('已验证的系统为 Debian 12+ / Ubuntu 22.04+。其他 systemd 发行版可加 --skip-os-check 自行尝试。')
    for command in ('systemctl', 'useradd', 'userdel'):
        if shutil.which(command) is None:
            fail('缺少系统命令: ' + command)
    for path in (ETC, DATA, LIB, ENTRY, UNIT):
        if path.is_symlink():
            fail(f'拒绝符号链接: {path}')


def service_gid():
    import pwd
    return pwd.getpwnam(USER).pw_gid


def script_bytes():
    """当前脚本的内容，用于安装为 /usr/local/sbin/sb6；必须是保存在磁盘上的完整文件。"""
    try:
        content = SCRIPT.read_bytes()
    except OSError:
        content = b''
    if not content.startswith(b'#!') or b"<<'SB6_PYTHON'" not in content:
        fail('请先把 sb6.sh 保存为文件再运行（不支持通过管道或进程替换直接执行）。')
    return content


def recent_logs():
    if shutil.which('journalctl'):
        logs = run(['journalctl', '-u', UNIT.name, '-n', '15', '--no-pager', '-o', 'cat'], check=False).stdout
        if logs and logs.strip():
            say('服务日志（末尾）：', logs.strip())


def load_state():
    path = ETC / 'state.json'
    st = path.stat()
    if st.st_uid != 0 or st.st_mode & 0o077 or not stat.S_ISREG(st.st_mode):
        fail('state.json 权限异常：应为 root 所有、模式 600。')
    state = json.loads(path.read_text())
    if state.get('schema') != 2:
        fail('不支持的状态文件版本，未做自动转换。')
    state['settings'] = validate_settings(state['settings'])
    return state


def require_installation():
    if not UNIT.is_file() or not UNIT.read_text().startswith(MARKER) or not (ETC / 'state.json').is_file():
        fail('未找到 SB6 安装。先运行: sudo bash sb6.sh install')


def exec_tempdir():
    """root 专用且允许执行文件的临时目录。/tmp 常被挂载为 noexec，所以逐个候选位置实际试跑。"""
    for base in (None, '/var/tmp', '/var/lib', '/root'):
        try:
            temp = tempfile.TemporaryDirectory(prefix='sb6-', dir=base)
        except OSError:
            continue
        probe = pathlib.Path(temp.name) / 'probe'
        probe.write_text('#!/bin/sh\nexit 0\n')
        probe.chmod(0o700)
        try:
            if subprocess.run([str(probe)], stdin=subprocess.DEVNULL).returncode == 0:
                probe.unlink()
                return temp
        except OSError:
            pass
        temp.cleanup()
    fail('找不到允许执行文件的临时目录（/tmp、/var/tmp、/var/lib、/root 均不可用）。')


def check_config(binary, config, directory):
    path = pathlib.Path(directory) / 'check.json'
    atomic(path, dump(config))
    try:
        run([binary, 'check', '-c', path], timeout=90)
    finally:
        path.unlink(missing_ok=True)


def write_state_config(state, config):
    atomic(ETC / 'state.json', dump(state))
    atomic(ETC / 'config.json', dump(config), 0o640, service_gid())


def write_exports(state):
    folder = ETC / 'exports'
    if folder.is_symlink():
        fail('拒绝符号链接的导出目录。')
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    for name, content in export_files(state).items():
        atomic(folder / name, content)


def service_active():
    return run(['systemctl', 'is-active', '--quiet', UNIT.name], check=False).returncode == 0


def start_service(restart=False):
    """（重）启动服务。先清零 systemd 的启动频率计数：短时间内多次改配置不是崩溃循环，不应被限流拒绝。"""
    run(['systemctl', 'reset-failed', UNIT.name], check=False)
    return run(['systemctl', 'restart' if restart else 'start', UNIT.name], check=False, timeout=120).returncode == 0


def tcp_open(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=2):
            return True
    except OSError:
        return False


def alive(state, timeout=25):
    """服务处于 active 且所有已启用的 TCP 端口可连接，并保持稳定。"""
    s = state['settings']
    ports = [s['ports'][x] for x in TCP if x in s['protocols']]
    end, stable = time.monotonic() + timeout, 0
    while time.monotonic() < end:
        stable = stable + 1 if service_active() and all(tcp_open(x) for x in ports) else 0
        if stable >= 3:
            return True
        time.sleep(1)
    return False


def tls_status(state):
    """本机 TLS 自检：返回 (True/False/None, 说明)。None 表示无可检查的 TCP 证书协议。"""
    s = state['settings']
    port = next((s['ports'][x] for x in CERT_TCP if x in s['protocols']), None)
    if port is None:
        return None, '未启用 TCP 证书协议（Trojan/AnyTLS/VLESS-WS），跳过本机 TLS 自检。'
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=4) as raw:
            if s['domain']:
                with ssl.create_default_context().wrap_socket(raw, server_hostname=s['domain']) as tls:
                    return True, f'ACME 证书已就绪并通过校验，到期时间 {tls.getpeercert().get("notAfter")}'
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            with context.wrap_socket(raw, server_hostname=s['tls_sni']) as tls:
                online = hashlib.sha256(tls.getpeercert(True)).hexdigest()
            if online == state['cert']['sha256']:
                return True, '自签证书在线，指纹与导出文件一致。'
            return False, '在线证书指纹与状态文件不一致。'
    except (OSError, ssl.SSLError) as exc:
        return False, f'本机 TLS 握手未成功（{type(exc).__name__}）。'


def show_ports(state):
    s = state['settings']
    say('需要在【云安全组】和【主机防火墙】同时放行（脚本不会修改防火墙）：')
    for port, udp, label in wanted_ports(s):
        say(f'  {"UDP" if udp else "TCP"} {port:<5} {label}')
    rules = ' && '.join(f'ufw allow {port}/{"udp" if udp else "tcp"}' for port, udp, _ in wanted_ports(s))
    say(f'ufw 示例: {rules}')


def show_links(state):
    say('', '分享链接（含凭据，请勿公开）：')
    for protocol, uri in share_links(state):
        say(f'[{LABELS[protocol]}]', uri, '')
    say(f'客户端文件目录: {ETC}/exports/ （仅 root 可读，请用 SSH/SFTP 取回）',
        '  links.txt / sing-box.json / mihomo.yaml / README.txt')
    if not state['settings']['domain']:
        say('当前为自签证书模式：链接带证书指纹与跳过校验参数，详见 README.txt。')


def apply(state):
    """校验新配置 → 落盘 → 重启 → 存活检查；失败则回滚到原配置。"""
    config = server_config(state)
    with tempfile.TemporaryDirectory(prefix='sb6-') as temp:
        check_config(BIN, config, temp)
        check_config(BIN, client_config(state), temp)
    old_state, old_config = (ETC / 'state.json').read_bytes(), (ETC / 'config.json').read_bytes()
    active = service_active()
    write_state_config(state, config)
    if active:
        if not (start_service(True) and alive(state)):
            atomic(ETC / 'state.json', old_state)
            atomic(ETC / 'config.json', old_config, 0o640, service_gid())
            start_service(True)
            fail('新配置未能正常启动，已回滚到原配置。排查: sudo sb6 logs')
    write_exports(state)
    say('已应用。' + ('' if active else '服务当前未运行，配置已写入；用 sudo sb6 start 启动。'))


# ---------------------------------------------------------------- 安装

def ask(prompt, default=''):
    try:
        with open('/dev/tty', 'w', encoding='utf-8') as out, open('/dev/tty', 'r', encoding='utf-8', errors='replace') as tty:
            out.write(f'{prompt} [{default}]: ' if default else f'{prompt}: ')
            out.flush()
            answer = tty.readline()
    except OSError:
        fail('没有可用的交互终端。请改用: install -y  或  install --settings 文件')
    if not answer:
        fail('输入已结束。请改用: install -y  或  install --settings 文件')
    return answer.strip() or default


def gather_settings(args):
    """收集原始设置：--settings 文件 > 命令行参数 > 交互输入/默认值。"""
    if args.settings:
        path = pathlib.Path(args.settings)
        st = path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            fail('设置文件必须是 root 所有、模式 600 的普通文件。')
        raw = json.loads(path.read_text())
        if not isinstance(raw, dict):
            fail('设置文件必须是 JSON 对象。')
    else:
        raw = {}
    for key in ('ip', 'domain', 'email', 'reality_host'):
        if getattr(args, key):
            raw['server_ip' if key == 'ip' else key] = getattr(args, key)
    if not raw.get('server_ip'):
        say('正在探测本机公网 IP...')
        raw['server_ip'] = detect_public_ip()
    hosts = raw.get('reality_host') or list(REALITY_CANDIDATES)
    if not args.settings and not args.yes:
        say('', 'SB6 安装向导：直接回车采用 [默认值]，Ctrl+C 取消。')
        raw['server_ip'] = ask('① VPS 公网 IP', raw['server_ip'])
        say('② 域名（可选）。留空 = 自签证书，无需域名。',
            '   填写 = 自动申请 Let\'s Encrypt 正式证书：A/AAAA 记录须直接指向本机（不套 CDN），且 TCP 80 可从公网访问。')
        raw['domain'] = ask('   域名', raw.get('domain') or '')
        if raw['domain']:
            raw['email'] = ask('   ACME 联系邮箱（可选）', raw.get('email') or '')
        hosts = ask('③ Reality 握手域名（可填多个，逗号分隔，按顺序探测）',
                    hosts if isinstance(hosts, str) else ','.join(hosts))
    if not raw.get('server_ip'):
        fail('未能自动探测公网 IP，请用 --ip 指定。')
    if isinstance(hosts, str):
        hosts = [x for x in re.split(r'[,\s]+', hosts) if x]
    if not isinstance(hosts, list) or not hosts:
        fail('reality_host 必须是域名或域名列表。')
    raw.setdefault('listen', detect_listen())
    if raw.get('ipv6_egress') is None:
        raw['ipv6_egress'] = detect_ipv6_egress()
    return raw, [hostname(x, 'Reality 握手域名') for x in hosts]


def resolve_settings(args):
    raw, hosts = gather_settings(args)
    s = validate_settings({**raw, 'reality_host': hosts[0]})
    if s['domain'] and not args.skip_dns_check:
        check_domain_points_here(s)
    say('探测 Reality 握手域名（需公信证书 + TLS 1.3）：')
    s['reality_host'] = choose_reality(hosts, args.skip_reality_probe)
    return validate_settings(s)


def remove_installation():
    """只删除 SB6 自有的固定路径与专用账户；不通配、不碰防火墙、不杀同名进程。"""
    import pwd
    run(['systemctl', 'disable', '--now', UNIT.name], check=False, timeout=120)
    for path in (UNIT, ENTRY):
        if path.is_file() and not path.is_symlink():
            path.unlink()
    for path in (ETC, DATA, LIB):
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
    try:
        pwd.getpwnam(USER)
        run(['userdel', USER], check=False)  # 不带 --remove：绝不递归删除家目录
    except KeyError:
        pass
    run(['systemctl', 'daemon-reload'], check=False)


def install(args):
    import pwd
    if (ETC / 'state.json').exists():
        fail('SB6 已安装，凭据保持不变。查看: sudo sb6 status / links；彻底重装请先 sudo sb6 uninstall --purge')
    for path in (ETC, DATA, LIB, ENTRY, UNIT):
        if path.exists():
            fail(f'路径 {path} 已存在，拒绝覆盖。')
    try:
        pwd.getpwnam(USER)
        fail(f'用户 {USER} 已存在，拒绝复用无关账户。')
    except KeyError:
        pass
    script = script_bytes()
    s = resolve_settings(args)
    probe_ports(s)
    with exec_tempdir() as temp:
        binary = download_binary(temp, args.core_archive)
        state = new_state(s, binary)
        config = server_config(state)
        check_config(binary, config, temp)
        check_config(binary, client_config(state), temp)
        # 以上全部通过后才开始改动系统；中途失败会清理本次创建的内容。
        try:
            run(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', DATA,
                 '--shell', '/usr/sbin/nologin', USER])
            account = pwd.getpwnam(USER)
            ETC.mkdir(mode=0o750)
            os.chmod(ETC, 0o750)
            os.chown(ETC, 0, account.pw_gid)
            DATA.mkdir(mode=0o700)
            os.chown(DATA, account.pw_uid, account.pw_gid)
            for folder in (LIB.parent, LIB, ENTRY.parent):
                if not folder.exists():
                    folder.mkdir(mode=0o755)
                    os.chmod(folder, 0o755)
            atomic(BIN, binary.read_bytes(), 0o755)
            write_state_config(state, config)
            write_exports(state)
            atomic(ENTRY, script, 0o755)
            atomic(UNIT, unit_text(), 0o644)
            run(['systemctl', 'daemon-reload'])
            run(['systemctl', 'enable', '--now', UNIT.name], timeout=120)
            if not alive(state):
                fail('服务未能正常启动。')
        except BaseException:
            recent_logs()
            remove_installation()
            say('安装失败，已清理本次创建的文件与账户。')
            raise
    say('', f'SB6 {APP} 安装完成：sing-box {CORE} 以专用用户 {USER} 运行。')
    show_ports(state)
    wait_tls(state)
    show_links(state)
    say('', '管理命令: sudo sb6 help')


def wait_tls(state, timeout=180):
    if state['settings']['domain']:
        say('', '等待 Let\'s Encrypt 签发证书（最长 3 分钟，需 TCP 80 可从公网访问）...')
    end = time.monotonic() + (timeout if state['settings']['domain'] else 10)
    while True:
        ok, message = tls_status(state)
        if ok is not False or time.monotonic() > end:
            break
        time.sleep(3)
    say(('' if ok is not False else '警告: ') + message)
    if ok is False and state['settings']['domain']:
        say('证书可能仍在签发。无需重装：稍后运行 sudo sb6 status；检查域名解析、TCP 80 放行与 sudo sb6 logs。',
            'Reality 不依赖证书，现在即可使用。')
    return ok


# ---------------------------------------------------------------- 管理命令

def cmd_status(state, args):
    s = state['settings']
    say(f'SB6 {state.get("app")} / sing-box {state.get("core")}'
        + ('' if state.get('core') == CORE else f'（脚本内置 {CORE}，可运行 upgrade）'))
    run(['systemctl', 'show', UNIT.name, '--property=ActiveState,SubState,MainPID,ExecMainStartTimestamp'], capture=False)
    say(f'公网 IP: {s["server_ip"]}    IPv6 出站: {"开" if s["ipv6_egress"] else "关"}    监听: {s["listen"]}',
        f'证书: ' + (f'域名 {s["domain"]}（Let\'s Encrypt）' if s['domain'] else f'自签（SNI {s["tls_sni"]}）'),
        f'Reality 握手域名: {s["reality_host"]}')
    for protocol in PROTOCOLS:
        kind = 'UDP' if protocol in UDP else 'TCP'
        say(f'  {"●" if protocol in s["protocols"] else "○"} {LABELS[protocol]:<22} {kind} {s["ports"][protocol]}'
            + ('' if protocol in s['protocols'] else '  (未启用)'))
    if service_active():
        say(tls_status(state)[1])


def cmd_check(state, args):
    run([BIN, 'check', '-c', ETC / 'config.json'])
    say('核心配置检查通过。')


def cmd_start(state, args):
    run([BIN, 'check', '-c', ETC / 'config.json'])
    run(['systemctl', 'enable', UNIT.name], timeout=120)
    if not (start_service(args.command == 'restart') and alive(state)):
        fail('服务未能正常启动。排查: sudo sb6 logs')
    say('服务运行中。', tls_status(state)[1])


def cmd_stop(state, args):
    run(['systemctl', 'stop', UNIT.name], timeout=120)
    say('服务已停止（开机自启设置未变）。恢复: sudo sb6 start')


def cmd_logs(state, args):
    run(['journalctl', '-u', UNIT.name, '-n', args.lines, '--no-pager'], capture=False, check=False)


def cmd_export(state, args):
    write_exports(state)
    show_links(state)


def cmd_port(state, args):
    s = copy.deepcopy(state['settings'])
    if s['ports'][args.protocol] == args.port:
        fail('端口未变化。')
    s['ports'][args.protocol] = args.port
    state['settings'] = validate_settings(s)
    if args.protocol in s['protocols'] and not port_free(args.port, args.protocol in UDP, s['listen']):
        fail(f'端口 {args.port} 已被占用。')
    apply(state)
    show_ports(state)


def cmd_toggle(state, args):
    s = copy.deepcopy(state['settings'])
    enabled = args.protocol in s['protocols']
    if enabled == (args.command == 'enable'):
        fail(f'{LABELS[args.protocol]} 已经是{"启用" if enabled else "停用"}状态。')
    if args.command == 'enable':
        s['protocols'].append(args.protocol)
        if not port_free(s['ports'][args.protocol], args.protocol in UDP, s['listen']):
            fail(f'端口 {s["ports"][args.protocol]} 已被占用；先用 sb6 port {args.protocol} <端口> 换一个。')
    else:
        s['protocols'].remove(args.protocol)
    state['settings'] = validate_settings(s)
    apply(state)
    show_ports(state)


def cmd_reality(state, args):
    hosts = [hostname(x, 'Reality 握手域名') for x in re.split(r'[,\s]+', args.hosts) if x]
    if not hosts:
        fail('请提供握手域名。')
    s = copy.deepcopy(state['settings'])
    s['reality_host'] = choose_reality(hosts, args.skip_reality_probe)
    state['settings'] = validate_settings(s)
    apply(state)


def cmd_domain(state, args):
    s = copy.deepcopy(state['settings'])
    was = bool(s['domain'])
    s['domain'] = '' if args.name.lower() in ('none', 'off') else args.name
    s['email'] = args.email or (s['email'] if s['domain'] else '')
    s = validate_settings(s)
    if s['domain']:
        if not args.skip_dns_check:
            check_domain_points_here(s)
        if not was and not port_free(80, False, s['listen']):
            fail('TCP 80 已被占用，无法进行 ACME HTTP-01 验证。')
    state['settings'] = s
    apply(state)
    if s['domain'] and service_active():
        wait_tls(state)
    show_links(state)


def cmd_rotate(state, args):
    targets = PROTOCOLS + ('cert',) if args.target == 'all' else (args.target,)
    for target in targets:
        if target == 'cert':
            state['cert'] = new_cert(BIN, state['settings']['tls_sni'])
        else:
            state[target] = new_credentials(target, BIN)
    apply(state)
    say('已更换: ' + ', '.join(targets) + '。旧凭据立即失效，请重新导入客户端配置。')
    show_links(state)


def cmd_upgrade(state, args):
    import pwd
    if state.get('core') == CORE and state.get('app') == APP and not args.force:
        say(f'已是 SB6 {APP} / sing-box {CORE}，无需升级（--force 可强制重装核心与单元）。')
        return
    script = script_bytes()
    new = copy.deepcopy(state)
    new['core'], new['app'] = CORE, APP
    config = server_config(new)
    targets = [BIN, ETC / 'config.json', ETC / 'state.json', UNIT, ENTRY]
    backup = [path.read_bytes() for path in targets]
    gid = pwd.getpwnam(USER).pw_gid
    modes = [(0o755, None), (0o640, gid), (0o600, None), (0o644, None), (0o755, None)]
    active = service_active()
    with exec_tempdir() as temp:
        binary = download_binary(temp, args.core_archive)
        check_config(binary, config, temp)
        check_config(binary, client_config(new), temp)
        try:
            atomic(BIN, binary.read_bytes(), 0o755)
            atomic(ENTRY, script, 0o755)
            atomic(UNIT, unit_text(), 0o644)
            write_state_config(new, config)
            run(['systemctl', 'daemon-reload'])
            if active and not (start_service(True) and alive(new)):
                fail('升级后服务未能正常启动。')
        except BaseException:
            for path, content, (mode, group) in zip(targets, backup, modes):
                atomic(path, content, mode, group)
            run(['systemctl', 'daemon-reload'], check=False)
            if active:
                start_service(True)
            say('升级失败，已回滚到原版本。')
            raise
    write_exports(new)
    say(f'已升级到 SB6 {APP} / sing-box {CORE}。凭据与端口保持不变。')


def cmd_uninstall(state, args):
    if not args.purge:
        run(['systemctl', 'disable', '--now', UNIT.name], timeout=120)
        say('服务已停止并取消开机自启；配置、凭据与文件全部保留。恢复: sudo sb6 start',
            '彻底删除: sudo sb6 uninstall --purge')
        return
    remove_installation()
    say('已删除 SB6 的服务、核心、配置、证书、导出凭据与专用账户；未触碰任何无关文件或防火墙规则。')


COMMANDS = {
    'status': cmd_status, 'check': cmd_check, 'start': cmd_start, 'restart': cmd_start, 'stop': cmd_stop,
    'logs': cmd_logs, 'export': cmd_export, 'links': lambda state, args: show_links(state),
    'ports': lambda state, args: show_ports(state), 'port': cmd_port, 'enable': cmd_toggle,
    'disable': cmd_toggle, 'reality': cmd_reality, 'domain': cmd_domain, 'rotate': cmd_rotate,
    'upgrade': cmd_upgrade, 'uninstall': cmd_uninstall,
}

HELP = f'''SB6 {APP} —— sing-box {CORE} 六协议单文件管理脚本
  VLESS+Reality+Vision / Hysteria2 / TUIC v5 / VLESS+WS+TLS / Trojan+TLS / AnyTLS+TLS

安装:
  sudo bash sb6.sh install                交互式（全部回车 = 默认：自签证书、无需域名）
  sudo bash sb6.sh install -y             无交互，全部默认
  sudo bash sb6.sh install -y --domain d.example.com [--email you@example.com]
  sudo bash sb6.sh install --settings /root/sb6-settings.json
  其他安装参数: --ip  --reality-host a.com,b.com  --core-archive 本地核心包
                --skip-reality-probe  --skip-dns-check  --skip-os-check

日常:
  sudo sb6 status | links | ports | check | logs [-n 行数]
  sudo sb6 start | stop | restart
  sudo sb6 export                         重新生成 /etc/sb6/exports/ 下的客户端文件

调整（先校验新配置，启动失败自动回滚）:
  sudo sb6 port <协议> <端口>             改端口，例: sb6 port hy2 8443
  sudo sb6 enable|disable <协议>          启用/停用某个协议
  sudo sb6 reality <域名[,域名...]>       更换 Reality 握手域名
  sudo sb6 domain <域名|none> [--email]   切换 域名+正式证书 / 自签证书
  sudo sb6 rotate [协议|cert|all]         重新生成凭据（旧凭据立即失效）
  协议名: {' '.join(PROTOCOLS)}

维护:
  sudo bash 新版sb6.sh upgrade            升级核心与管理脚本，保留凭据，失败回滚
  sudo sb6 uninstall                      停止并取消自启，保留全部数据
  sudo sb6 uninstall --purge              删除 SB6 的全部文件与专用账户
'''


def build_parser():
    parser = argparse.ArgumentParser(prog='sb6', add_help=False)
    sub = parser.add_subparsers(dest='command')
    ins = sub.add_parser('install', add_help=False)
    ins.add_argument('-y', '--yes', action='store_true')
    for flag in ('--settings', '--ip', '--domain', '--email', '--reality-host', '--core-archive'):
        ins.add_argument(flag)
    for flag in ('--skip-reality-probe', '--skip-dns-check', '--skip-os-check'):
        ins.add_argument(flag, action='store_true')
    for name in ('status', 'check', 'start', 'restart', 'stop', 'export', 'links', 'ports', 'help'):
        sub.add_parser(name, add_help=False)
    sub.add_parser('logs', add_help=False).add_argument('-n', '--lines', type=int, default=80)
    port = sub.add_parser('port', add_help=False)
    port.add_argument('protocol', choices=PROTOCOLS)
    port.add_argument('port', type=int)
    for name in ('enable', 'disable'):
        sub.add_parser(name, add_help=False).add_argument('protocol', choices=PROTOCOLS)
    reality = sub.add_parser('reality', add_help=False)
    reality.add_argument('hosts')
    reality.add_argument('--skip-reality-probe', action='store_true')
    domain = sub.add_parser('domain', add_help=False)
    domain.add_argument('name')
    domain.add_argument('--email')
    domain.add_argument('--skip-dns-check', action='store_true')
    sub.add_parser('rotate', add_help=False).add_argument('target', nargs='?', default='all',
                                                           choices=PROTOCOLS + ('cert', 'all'))
    upgrade = sub.add_parser('upgrade', add_help=False)
    upgrade.add_argument('--core-archive')
    upgrade.add_argument('--force', action='store_true')
    upgrade.add_argument('--skip-os-check', action='store_true')
    sub.add_parser('uninstall', add_help=False).add_argument('--purge', action='store_true')
    return parser


def main(argv):
    global SCRIPT
    import fcntl
    SCRIPT = pathlib.Path(argv[0]).resolve()
    if not argv[1:] or {'help', '-h', '--help'} & set(argv[1:]):
        say(HELP)
        return
    args = build_parser().parse_args(argv[1:])
    os.umask(0o077)
    require_environment(getattr(args, 'skip_os_check', False))
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fail('另一个 sb6 命令正在运行。')
        if args.command == 'install':
            install(args)
            return
        require_installation()
        COMMANDS[args.command](load_state(), args)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        print('\n已取消。', file=sys.stderr)
        sys.exit(130)
    except Fail as exc:
        print('错误: ' + str(exc), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        # 不打印回溯：回溯可能带出凭据。
        print(f'错误: {type(exc).__name__}: {exc}', file=sys.stderr)
        sys.exit(1)
SB6_PYTHON
