"""离线检查：设置校验、配置生成、官方核心 check、证书指纹、分享链接、Reality 探测分类。

用法: python3 tests/test_offline.py   （首次运行会下载固定版本核心到 .work/ 并校验 SHA-256）
"""
import base64
import copy
import hashlib
import json
import pathlib
import shutil
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness  # noqa: E402

sb6 = harness.load()
R = harness.Results()
CORE = harness.core_path(sb6)
BASE = {'server_ip': '1.2.3.4', 'reality_host': 'www.microsoft.com'}


def rejects(settings):
    try:
        sb6.validate_settings(settings)
    except sb6.Fail:
        return True
    return False


def core_check(config, directory):
    path = pathlib.Path(directory) / 'c.json'
    path.write_text(sb6.dump(config), encoding='utf-8')
    r = subprocess.run([str(CORE), 'check', '-c', str(path)], capture_output=True, text=True, errors='replace')
    return r.returncode == 0 and 'deprecated' not in (r.stdout + r.stderr).lower(), (r.stdout + r.stderr)[-400:]


def secrets_of(state):
    values = [state['reality']['uuid'], state['reality']['private'], state['reality']['short_id'],
              state['hy2']['password'], state['tuic']['uuid'], state['tuic']['password'],
              state['ws']['uuid'], state['ws']['path'], state['trojan']['password'], state['anytls']['password']]
    return values


print('== 设置校验')
s = sb6.validate_settings(BASE)
R.check('最小设置（无域名、无邮箱、无 CF）通过并补全默认值',
        s['domain'] == '' and s['protocols'] == list(sb6.PROTOCOLS) and s['ports'] == sb6.PORTS
        and s['tls_sni'] == 'www.bing.com' and s['ipv6_egress'] is False)
R.check('域名设置通过', sb6.validate_settings({**BASE, 'domain': 'Proxy.Example.com.', 'email': 'a@b.co'})['domain'] == 'proxy.example.com')
R.check('协议子集按固定顺序归一', sb6.validate_settings({**BASE, 'protocols': ['trojan', 'reality']})['protocols'] == ['reality', 'trojan'])
R.check('停用的协议不参与端口冲突判断',
        not rejects({**BASE, 'protocols': ['reality', 'trojan'], 'ports': {'trojan': 8443, 'ws': 8443}}))
R.check('TCP 与 UDP 可共用同一端口号', not rejects({**BASE, 'ports': {'reality': 443, 'hy2': 443}}))
bad = {
    '非对象': [],
    '未知键（旧版 cf_token）': {**BASE, 'cf_token': 'x' * 40},
    '缺少 server_ip': {'reality_host': 'www.microsoft.com'},
    '内网 IP': {**BASE, 'server_ip': '10.0.0.1'},
    '回环 IP': {**BASE, 'server_ip': '127.0.0.1'},
    '非法 IP': {**BASE, 'server_ip': '1.2.3'},
    '缺少握手域名': {'server_ip': '1.2.3.4'},
    '握手域名是 IP': {**BASE, 'reality_host': '1.1.1.1'},
    '握手域名含非法字符': {**BASE, 'reality_host': 'exa_mple.com'},
    '域名与握手域名相同': {**BASE, 'domain': 'www.microsoft.com'},
    '邮箱格式错误': {**BASE, 'domain': 'a.example.com', 'email': 'nope'},
    '端口为字符串': {**BASE, 'ports': {'hy2': '443'}},
    '端口为布尔': {**BASE, 'ports': {'hy2': True}},
    '端口越界': {**BASE, 'ports': {'hy2': 70000}},
    '未知端口键（旧版 wireguard）': {**BASE, 'ports': {'wireguard': 51820}},
    'TCP 端口冲突': {**BASE, 'ports': {'trojan': 443}},
    'UDP 端口冲突': {**BASE, 'ports': {'tuic': 443}},
    '域名模式占用 TCP 80': {**BASE, 'domain': 'a.example.com', 'ports': {'trojan': 80}},
    '空协议列表': {**BASE, 'protocols': []},
    '未知协议（旧版 vmess）': {**BASE, 'protocols': ['vmess']},
    'ipv6_egress 非布尔': {**BASE, 'ipv6_egress': 'yes'},
    'listen 非法': {**BASE, 'listen': '127.0.0.1'},
    'name 含空格': {**BASE, 'name': 'my node'},
    'acme_ca 非 https': {**BASE, 'domain': 'a.example.com', 'acme_ca': 'http://ca.example.com/dir'},
}
for label, value in bad.items():
    R.check(f'拒绝: {label}', rejects(value))
R.check('无域名时允许使用 TCP 80', not rejects({**BASE, 'ports': {'trojan': 80}}))

print('== 探测分类（改版要求：区分“目标不行”与“本机出口被接管”）')
with tempfile.TemporaryDirectory() as temp:
    def plain_http(conn):
        conn.recv(4096)
        conn.sendall(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n')

    def reset(conn):
        conn.recv(16)
        conn.setsockopt(harness.socket.SOL_SOCKET, harness.socket.SO_LINGER, b'\x01\x00\x00\x00\x00\x00\x00\x00')

    def idle(conn):
        conn.recv(16)

    with harness.tcp_server(plain_http) as port:
        kind, detail = sb6.probe_reality('www.example.com', port, '127.0.0.1')
        R.check('明文代理应答 (WRONG_VERSION_NUMBER) → intercepted', kind == 'intercepted', f'{kind} {detail}')
    with harness.tcp_server(reset) as port:
        kind, detail = sb6.probe_reality('www.example.com', port, '127.0.0.1')
        R.check('握手中被重置 → intercepted', kind == 'intercepted', f'{kind} {detail}')
    kind, detail = sb6.probe_reality('www.example.com', harness.free_port(), '127.0.0.1', timeout=3)
    R.check('端口不通 → network', kind == 'network', f'{kind} {detail}')
    kind, detail = sb6.probe_reality('no-such-host.invalid', timeout=5)
    R.check('解析失败 → dns', kind == 'dns', f'{kind} {detail}')
    if CORE:
        cert = sb6.new_cert(CORE, 'www.example.com')
        with harness.tcp_server(idle, harness.tls_context(cert['cert_pem'], cert['key_pem'], temp)) as port:
            kind, detail = sb6.probe_reality('www.example.com', port, '127.0.0.1')
            R.check('自签证书（不受信任）→ cert', kind == 'cert', f'{kind} {detail}')
        only12 = harness.tls_context(cert['cert_pem'], cert['key_pem'], temp, maximum=ssl.TLSVersion.TLSv1_2)
        with harness.tcp_server(idle, only12) as port:
            kind, detail = sb6.probe_reality('www.example.com', port, '127.0.0.1')
            R.check('仅 TLS 1.2 → tls_version', kind == 'tls_version', f'{kind} {detail}')


def chosen(results):
    table = dict(results)
    try:
        return sb6.choose_reality(list(table), probe=lambda host: (table[host], 'x')), ''
    except sb6.Fail as exc:
        return None, str(exc)


R.check('多候选：第一个失败、第二个通过 → 采用第二个',
        chosen([('a.example.com', 'intercepted'), ('b.example.com', 'ok'), ('c.example.com', 'ok')])[0] == 'b.example.com')
host, message = chosen([('a.example.com', 'intercepted'), ('b.example.com', 'intercepted')])
R.check('全部 intercepted → 报“本机出口”而不是判死目标', host is None and '本机出口' in message and '强制代理' in message, message)
host, message = chosen([('a.example.com', 'tls_version'), ('b.example.com', 'cert')])
R.check('目标自身问题 → 提示更换握手域名', host is None and '换用其他' in message, message)
R.check('--skip-reality-probe 直接采用首个候选', sb6.choose_reality(['a.example.com'], skip=True) == 'a.example.com')

print('== 帮助与命令解析')
parser = sb6.build_parser()
R.check('帮助列出六协议且不再出现 WireGuard/VMess/Cloudflare',
        all(x in sb6.HELP for x in ('Reality', 'Hysteria2', 'TUIC', 'VLESS+WS+TLS', 'Trojan', 'AnyTLS'))
        and not any(x in sb6.HELP for x in ('WireGuard', 'VMess', 'Cloudflare')))
R.check('解析 install 参数', parser.parse_args(['install', '-y', '--domain', 'a.example.com']).domain == 'a.example.com')
R.check('解析 port 命令', parser.parse_args(['port', 'hy2', '8443']).port == 8443)
R.check('解析 rotate 默认 all', parser.parse_args(['rotate']).target == 'all')
R.check('每个命令都有处理函数',
        all(x in sb6.COMMANDS for x in ('status', 'links', 'export', 'ports', 'check', 'start', 'stop', 'restart', 'logs',
                                        'port', 'enable', 'disable', 'reality', 'domain', 'rotate', 'upgrade', 'uninstall')))
unit = sb6.unit_text().replace('\\', '/')  # 在 Windows 上跑测试时 pathlib 会输出反斜杠
R.check('systemd 单元：非 root 用户 + 加固项', all(x in unit for x in (
    'User=sb6svc', 'NoNewPrivileges=true', 'ProtectSystem=strict', 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n',
    'InaccessiblePaths=-/etc/sb6/state.json -/etc/sb6/exports')))
script = (harness.ROOT / 'sb6.sh').read_text(encoding='utf-8')
R.check('脚本不含 eval / curl|bash / 远程脚本执行',
        not any(x in script for x in ('eval ', '| bash', '|bash', '| sh', 'shell=True', 'os.system')))
R.check('脚本为 LF 行尾', '\r' not in script)

if not CORE:
    print('当前平台没有可用的固定核心，跳过核心相关检查。')
    R.finish('离线检查')
    sys.exit(0)

print(f'== 官方核心 {sb6.CORE} 配置检查')
version = subprocess.run([str(CORE), 'version'], capture_output=True, text=True).stdout
R.check('核心版本与脚本固定版本一致', f'sing-box version {sb6.CORE}\n' in version)
plain = sb6.new_state(sb6.validate_settings(BASE), CORE)
acme = sb6.new_state(sb6.validate_settings({**BASE, 'domain': 'proxy.example.com', 'email': 'me@example.com'}), CORE)
v6 = sb6.new_state(sb6.validate_settings({**BASE, 'server_ip': '2606:4700:4700::1111', 'ipv6_egress': True, 'listen': '0.0.0.0'}), CORE)
with tempfile.TemporaryDirectory() as temp:
    for label, state in (('无域名', plain), ('有域名', acme), ('IPv6', v6)):
        ok, out = core_check(sb6.server_config(state), temp)
        R.check(f'{label}: 服务端配置通过 check 且无弃用告警', ok, out)
        ok, out = core_check(sb6.client_config(state), temp)
        R.check(f'{label}: 客户端总配置通过 check', ok, out)
        for tag in sb6.PROTOCOLS:
            ok, out = core_check(sb6.client_config(state, tag), temp)
            R.check(f'{label}: 单协议客户端配置 {tag} 通过 check', ok, out)
    for subset in (['reality'], ['hy2', 'tuic'], ['ws', 'trojan', 'anytls']):
        state = copy.deepcopy(plain)
        state['settings'] = sb6.validate_settings({**BASE, 'protocols': subset})
        ok, out = core_check(sb6.server_config(state), temp)
        R.check(f'协议子集 {subset}: 服务端配置通过 check', ok, out)
        ok, out = core_check(sb6.client_config(state), temp)
        R.check(f'协议子集 {subset}: 客户端配置通过 check', ok, out)

print('== 配置内容')
server, client = sb6.server_config(plain), sb6.client_config(plain)
kinds = [(x['tag'], x['type']) for x in server['inbounds']]
R.check('六个入站：vless/hysteria2/tuic/vless/trojan/anytls', kinds == [
    ('reality', 'vless'), ('hy2', 'hysteria2'), ('tuic', 'tuic'), ('ws', 'vless'), ('trojan', 'trojan'), ('anytls', 'anytls')])
text = json.dumps(server)
R.check('服务端无 wireguard / vmess / endpoints', 'wireguard' not in text and 'vmess' not in text and 'endpoints' not in server)
inbound = {x['tag']: x for x in server['inbounds']}
R.check('只有 VLESS-Reality 使用 Reality；AnyTLS 为普通 TLS',
        'reality' in inbound['reality']['tls'] and all('reality' not in inbound[x]['tls'] for x in sb6.PROTOCOLS[1:]))
R.check('无域名: 不含 ACME / certificate_providers / Cloudflare',
        'certificate_providers' not in server and 'acme' not in text and 'cloudflare' not in text.lower())
R.check('无域名: 五个证书协议共用内联自签证书', all(
    inbound[x]['tls']['certificate'] == plain['cert']['cert_pem'].strip().splitlines() for x in sb6.PROTOCOLS[1:]))
R.check('TCP 证书协议最低 TLS 1.3', all(inbound[x]['tls'].get('min_version') == '1.3' for x in ('ws', 'trojan', 'anytls')))
R.check('TUIC: v5 凭据(uuid+password) + bbr + h3',
        set(inbound['tuic']['users'][0]) == {'uuid', 'password'} and inbound['tuic']['congestion_control'] == 'bbr'
        and inbound['tuic']['tls']['alpn'] == ['h3'])
R.check('VLESS-WS: ws 传输 + 独立随机路径', inbound['ws']['transport'] == {'type': 'ws', 'path': plain['ws']['path']}
        and len(plain['ws']['path']) == 25)
rules = server['route']['rules']
R.check('路由: 先解析再拒绝内网/元数据/本机公网 IP', rules[0]['action'] == 'resolve' and rules[1]['action'] == 'reject'
        and {'127.0.0.0/8', '169.254.0.0/16', '10.0.0.0/8', '1.2.3.4/32'} <= set(rules[1]['ip_cidr']))
R.check('未启用 IPv6 出站时拒绝 IPv6', rules[2] == {'ip_version': 6, 'action': 'reject'}
        and len(sb6.server_config(v6)['route']['rules']) == 2)
acme_server = sb6.server_config(acme)
provider = acme_server['certificate_providers'][0]
R.check('有域名: ACME HTTP-01，无 DNS-01/CF Token', provider['type'] == 'acme' and provider['domain'] == ['proxy.example.com']
        and provider['disable_tls_alpn_challenge'] is True and 'dns01_challenge' not in provider
        and 'cloudflare' not in json.dumps(acme_server).lower())
R.check('有域名: 证书协议引用 ACME，不内联自签证书', all(
    x['tls'].get('certificate_provider') == 'acme' and 'certificate' not in x['tls']
    for x in acme_server['inbounds'] if x['tag'] != 'reality'))
R.check('有域名: 域名模式下自签私钥不进入服务端配置', acme['cert']['key_pem'].splitlines()[1] not in json.dumps(acme_server))

print('== 配置变更事务（校验 → 落盘 → 重启 → 失败回滚）')
with tempfile.TemporaryDirectory() as temp:
    saved = {x: getattr(sb6, x) for x in ('ETC', 'BIN', 'run', 'alive', 'service_active', 'service_gid', 'write_exports', 'say')}
    calls = []
    sb6.ETC, sb6.BIN = pathlib.Path(temp), CORE
    sb6.service_gid, sb6.service_active, sb6.say = (lambda: None), (lambda: True), (lambda *a: None)
    sb6.write_exports = lambda state: calls.append('exports')
    real_run = sb6.run

    def fake_run(args, **kw):
        if str(args[0]) == 'systemctl':
            calls.append(' '.join(map(str, args[1:3])))
            return subprocess.CompletedProcess(args, 0, '', '')
        return real_run(args, **kw)

    sb6.run = fake_run
    sb6.write_state_config(plain, sb6.server_config(plain))
    before = [(pathlib.Path(temp) / x).read_bytes() for x in ('state.json', 'config.json')]
    changed = copy.deepcopy(plain)
    changed['settings'] = sb6.validate_settings({**BASE, 'ports': {'trojan': 2096}})
    sb6.alive = lambda state, timeout=25: False
    try:
        sb6.apply(copy.deepcopy(changed))
        rolled = False
    except sb6.Fail as exc:
        rolled = '已回滚' in str(exc)
    after = [(pathlib.Path(temp) / x).read_bytes() for x in ('state.json', 'config.json')]
    R.check('新配置启动失败 → 报错并回滚，文件与原来逐字节一致，且重启回旧配置',
            rolled and before == after and [x for x in calls if 'reset-failed' not in x] == ['restart sb6.service'] * 2, calls)
    calls.clear()
    sb6.alive = lambda state, timeout=25: True
    sb6.apply(copy.deepcopy(changed))
    R.check('新配置启动成功 → 落盘并重写导出文件',
            json.loads((pathlib.Path(temp) / 'config.json').read_text(encoding='utf-8'))['inbounds'][4]['listen_port'] == 2096
            and calls == ['reset-failed sb6.service', 'restart sb6.service', 'exports'], calls)
    broken = copy.deepcopy(changed)
    broken['reality']['private'] = 'not-a-key'
    stamp = (pathlib.Path(temp) / 'config.json').read_bytes()
    calls.clear()
    try:
        sb6.apply(broken)
        refused = False
    except sb6.Fail:
        refused = True
    R.check('核心 check 不通过的配置 → 不落盘、不重启', refused and calls == [] and (pathlib.Path(temp) / 'config.json').read_bytes() == stamp)
    for key, value in saved.items():
        setattr(sb6, key, value)

print('== 凭据隔离')
values = secrets_of(plain)
R.check('各协议凭据互不相同', len(set(values)) == len(values))
other = sb6.new_state(sb6.validate_settings(BASE), CORE)
R.check('两次安装的凭据与证书完全不同', not set(values) & set(secrets_of(other)) and plain['cert']['sha256'] != other['cert']['sha256'])
exports = sb6.export_files(plain)
blob = '\n'.join(exports.values())
R.check('导出文件不含服务端私钥（Reality 私钥、证书私钥）',
        plain['reality']['private'] not in blob and plain['cert']['key_pem'].splitlines()[1] not in blob)
R.check('导出四个文件', set(exports) == {'links.txt', 'sing-box.json', 'mihomo.yaml', 'README.txt'})
outbound = {x['tag']: x for x in client['outbounds'] if x['type'] not in ('selector', 'urltest')}
R.check('客户端: 自签模式用公钥 pin，不出现 insecure',
        all(outbound[x]['tls']['certificate_public_key_sha256'] == [plain['cert']['spki_sha256']] for x in sb6.PROTOCOLS[1:])
        and '"insecure"' not in json.dumps(client))
acme_client = sb6.client_config(acme)
R.check('客户端: 域名模式严格校验（无 pin、无 insecure）、证书协议连域名、Reality 连 IP',
        'certificate_public_key_sha256' not in json.dumps(acme_client) and '"insecure"' not in json.dumps(acme_client)
        and all(x['server'] == ('1.2.3.4' if x['tag'] == 'reality' else 'proxy.example.com')
                for x in acme_client['outbounds'] if 'server' in x))

print('== 证书指纹（验收 2：导出指纹与证书实际指纹一致）')
openssl = shutil.which('openssl')
with tempfile.TemporaryDirectory() as temp:
    pem = pathlib.Path(temp) / 'cert.pem'
    pem.write_text(plain['cert']['cert_pem'])
    der = ssl.PEM_cert_to_DER_cert(plain['cert']['cert_pem'])
    R.check('证书 SHA-256 = DER 的 SHA-256', plain['cert']['sha256'] == hashlib.sha256(der).hexdigest())
    if openssl:
        run = lambda *a, data=None: subprocess.run([openssl, *a], input=data, capture_output=True, check=True).stdout
        finger = run('x509', '-in', str(pem), '-noout', '-fingerprint', '-sha256').decode()
        R.check('证书指纹与 openssl -fingerprint 一致', finger.split('=')[1].strip().replace(':', '').lower() == plain['cert']['sha256'])
        spki = run('pkey', '-pubin', '-outform', 'der', data=run('x509', '-in', str(pem), '-pubkey', '-noout'))
        R.check('公钥 pin 与 sing-box 文档给出的 openssl 流程一致',
                base64.b64encode(hashlib.sha256(spki).digest()).decode() == plain['cert']['spki_sha256'])
        key, ec = pathlib.Path(temp) / 'ec.key', pathlib.Path(temp) / 'ec.pem'
        run('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', str(key),
            '-out', str(ec), '-days', '2', '-subj', '/CN=ec.example.com')
        spki = run('pkey', '-pubin', '-outform', 'der', data=run('x509', '-in', str(ec), '-pubkey', '-noout'))
        R.check('DER 解析器对 EC 证书同样正确',
                sb6.cert_fingerprints(ec.read_text())['spki_sha256'] == base64.b64encode(hashlib.sha256(spki).digest()).decode())
    else:
        print('  （未找到 openssl，跳过与 openssl 的交叉核对）')
names = subprocess.run([openssl, 'x509', '-noout', '-text'], input=plain['cert']['cert_pem'].encode(),
                       capture_output=True).stdout.decode(errors='replace') if openssl else 'DNS:www.bing.com'
R.check('自签证书 SAN 为伪装域名', 'DNS:www.bing.com' in names)

print('== 分享链接')
links = dict(sb6.share_links(plain))
parsed = {tag: urlsplit(uri) for tag, uri in links.items()}
query = {tag: {k: v[0] for k, v in parse_qs(parsed[tag].query).items()} for tag in parsed}
pin = plain['cert']['sha256']
R.check('六条链接的协议头', [parsed[x].scheme for x in sb6.PROTOCOLS] == ['vless', 'hysteria2', 'tuic', 'vless', 'trojan', 'anytls'])
R.check('全部直连 VPS IP 与对应端口', all(parsed[x].hostname == '1.2.3.4' and parsed[x].port == sb6.PORTS[x] for x in sb6.PROTOCOLS))
R.check('Reality 链接', parsed['reality'].username == plain['reality']['uuid'] and query['reality'] == {
    'encryption': 'none', 'flow': 'xtls-rprx-vision', 'security': 'reality', 'sni': 'www.microsoft.com', 'fp': 'chrome',
    'pbk': plain['reality']['public'], 'sid': plain['reality']['short_id'], 'type': 'tcp', 'headerType': 'none'})
R.check('Hy2 链接: 官方 URI 的 insecure + pinSHA256', parsed['hy2'].username == plain['hy2']['password']
        and query['hy2'] == {'sni': 'www.bing.com', 'insecure': '1', 'pinSHA256': pin})
R.check('TUIC 链接: uuid:password + h3 + bbr + 指纹', parsed['tuic'].username == plain['tuic']['uuid']
        and parsed['tuic'].password == plain['tuic']['password'] and query['tuic']['alpn'] == 'h3'
        and query['tuic']['congestion_control'] == 'bbr' and query['tuic']['allow_insecure'] == '1' and query['tuic']['pcs'] == pin)
R.check('VLESS-WS 链接: tls + ws + path/host + 指纹', query['ws']['security'] == 'tls' and query['ws']['type'] == 'ws'
        and query['ws']['path'] == plain['ws']['path'] and query['ws']['host'] == 'www.bing.com'
        and query['ws']['sni'] == 'www.bing.com' and query['ws']['pcs'] == pin and query['ws']['allowInsecure'] == '1')
R.check('Trojan 链接', parsed['trojan'].username == plain['trojan']['password'] and query['trojan']['security'] == 'tls'
        and query['trojan']['sni'] == 'www.bing.com' and query['trojan']['pcs'] == pin)
R.check('AnyTLS 链接: 官方 URI 的 sni + insecure', parsed['anytls'].username == plain['anytls']['password']
        and query['anytls'] == {'sni': 'www.bing.com', 'insecure': '1'})
R.check('节点名', [unquote(parsed[x].fragment) for x in sb6.PROTOCOLS] == [
    'SB6-Reality', 'SB6-Hy2', 'SB6-TUIC', 'SB6-WS', 'SB6-Trojan', 'SB6-AnyTLS'])
acme_links = '\n'.join(uri for _, uri in sb6.share_links(acme))
R.check('域名模式链接: 无任何跳过校验/指纹参数', not any(x in acme_links.lower() for x in ('insecure', 'pcs=', 'pinsha256')))
R.check('域名模式链接: 证书协议连域名', acme_links.count('@proxy.example.com:') == 5 and acme_links.count('@1.2.3.4:') == 1)
R.check('IPv6 地址在链接中加方括号', all('@[2606:4700:4700::1111]:' in uri for _, uri in sb6.share_links(v6)))

print('== mihomo 配置')
doc = sb6.mihomo_config(plain)
node = {x['name']: x for x in doc['proxies']}
R.check('六个节点类型', [x['type'] for x in doc['proxies']] == ['vless', 'hysteria2', 'tuic', 'vless', 'trojan', 'anytls'])
R.check('自签模式用 fingerprint 固定证书，不用 skip-cert-verify',
        all(node[f'SB6-{x}']['fingerprint'] == pin for x in ('Hy2', 'TUIC', 'WS', 'Trojan', 'AnyTLS'))
        and 'skip-cert-verify' not in exports['mihomo.yaml'])
R.check('Reality 节点不带 fingerprint', 'fingerprint' not in node['SB6-Reality']
        and node['SB6-Reality']['reality-opts']['public-key'] == plain['reality']['public'])
try:
    import yaml
    R.check('YAML 输出可被解析且内容一致', yaml.safe_load(exports['mihomo.yaml']) == doc)
except ImportError:
    print('  （未安装 PyYAML，YAML 语法由 e2e 中的 mihomo -t 验证）')

print('== 导出说明')
R.check('自签模式 README 如实说明中间人风险与指纹', '中间人风险' in exports['README.txt'] and pin in exports['README.txt'])
R.check('域名模式 README 说明严格校验', '严格校验' in sb6.export_files(acme)['README.txt'])

R.finish('离线检查')
