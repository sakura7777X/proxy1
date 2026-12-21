"""真机验收：在带 systemd 的真实 Linux 上以 root 完整走一遍 安装 → 传输 → 管理 → 升级 → 卸载。

用法: sudo python3 tests/ci_live.py          （会真实安装并最终彻底卸载 SB6；只应在一次性测试机/CI 上运行）
CI 在 GitHub Actions 的 Ubuntu 22.04 / 24.04 (amd64、arm64) 与 Debian 12 / 13 (systemd 容器) 上运行。
客户端与服务端在同一台机器：客户端配置取自真实导出文件，仅把服务器地址改成 127.0.0.1；
代理出去的目标是真实公网站点，Reality 握手目标是真实站点。
"""
import contextlib
import grp
import ipaddress
import json
import os
import pathlib
import pty
import pwd
import select
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness  # noqa: E402

sb6 = harness.load()
R = harness.Results()
SCRIPT = harness.ROOT / 'sb6.sh'
ETC, DATA, LIB = pathlib.Path('/etc/sb6'), pathlib.Path('/var/lib/sb6'), pathlib.Path('/usr/local/libexec/sb6')
ENTRY, UNIT, BIN = pathlib.Path('/usr/local/sbin/sb6'), pathlib.Path('/etc/systemd/system/sb6.service'), LIB / 'sing-box'
EXPORTS = ETC / 'exports'
TEMP = pathlib.Path(tempfile.mkdtemp(prefix='sb6-ci-'))
MIHOMO = harness.mihomo_path()

if os.geteuid() != 0 or not pathlib.Path('/run/systemd/system').is_dir():
    sys.exit('需要 root 与 systemd。')


def sh(*args, timeout=900):
    r = subprocess.run([str(x) for x in args], capture_output=True, text=True, errors='replace', timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def sb(*args):
    return sh('bash', SCRIPT, *args)


def cli(*args):
    return sh(ENTRY, *args)


def state():
    return json.loads((ETC / 'state.json').read_text())


def absent():
    return not any(x.exists() for x in (ETC, DATA, LIB, ENTRY, UNIT)) and sh('id', 'sb6svc')[0] != 0


def active():
    return sh('systemctl', 'is-active', 'sb6.service')[1].strip() == 'active'


def listening(port, udp=False):
    out = sh('ss', '-H', '-lun' if udp else '-ltn')[1]
    return any(len(x.split()) > 3 and x.split()[3].endswith(f':{port}') for x in out.splitlines())


def listening_set(st):
    return {x for x in sb6.PROTOCOLS if listening(st['settings']['ports'][x], x in sb6.UDP)}


def owner(path):
    st = os.stat(path)
    return oct(stat.S_IMODE(st.st_mode)), pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name


def exported():
    doc = json.loads((EXPORTS / 'sing-box.json').read_text())
    return {x['tag']: x for x in doc['outbounds'] if 'server' in x}


@contextlib.contextmanager
def client(outbound):
    """用已安装的核心跑一个单出站客户端（服务器地址改为 127.0.0.1），给出本地代理端口。"""
    port = harness.free_port()
    config = {'log': {'level': 'warn'}, 'dns': {'servers': [{'type': 'local', 'tag': 'local'}]},
              'inbounds': [{'type': 'mixed', 'tag': 'in', 'listen': '127.0.0.1', 'listen_port': port}],
              'outbounds': [{**outbound, 'server': '127.0.0.1'}],
              'route': {'final': outbound['tag'], 'default_domain_resolver': 'local'}}
    path = TEMP / f'client-{port}.json'
    path.write_text(json.dumps(config))
    with harness.process([BIN, 'run', '-c', path], port, TEMP / f'client-{port}.log', settle=0.3):
        yield port


def tcp_ok(port):
    for host, path, mark in (('www.gstatic.com', '/generate_204', b' 204 '), ('cp.cloudflare.com', '/generate_204', b' 204 '),
                             ('detectportal.firefox.com', '/success.txt', b'success')):
        if mark in harness.http_via(port, host, 80, path=path):
            return True
    return False


def udp_ok(port):
    query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
    for server in ('8.8.8.8', '1.1.1.1'):
        reply = harness.udp_via(port, server, 53, query)
        if reply[:2] == b'\x12\x34' and len(reply) > len(query):
            return True
    return False


def traffic(title, tags=None, udp=True, outbounds=None, expect=True):
    outbounds = outbounds or exported()
    for tag in tags or outbounds:
        label = f'{title}: {sb6.LABELS[tag]}'
        try:
            with client(outbounds[tag]) as port:
                ok = tcp_ok(port)
                R.check(f'{label} 真实 TCP 流量' + ('' if expect else ' 必须失败'), ok == expect)
                if udp and expect:
                    R.check(f'{label} 真实 UDP 流量（DNS 查询）', udp_ok(port))
        except RuntimeError as exc:
            R.check(f'{label} 客户端启动', False, str(exc))


def run_pty(args, answers, timeout=900):
    """在伪终端里运行交互式命令：每当输出停在提示符（以 ': ' 结尾）就送入下一条回答。"""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(args[0], [str(x) for x in args])
    output, pending, end = b'', list(answers), time.monotonic() + timeout
    while time.monotonic() < end:
        ready, _, _ = select.select([fd], [], [], 5)
        if not ready:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        output += data
        if pending and output.rstrip(b' ').endswith(b':') and output.endswith(b' '):
            os.write(fd, pending.pop(0).encode() + b'\n')
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), output.decode('utf-8', 'replace')


print(f'== 环境: {sh("uname", "-srm")[1].strip()} / {sh("systemctl", "--version")[1].splitlines()[0]} / python {sys.version.split()[0]}')
print((pathlib.Path('/etc/os-release').read_text().split('PRETTY_NAME=')[1].splitlines()[0]))
arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[os.uname().machine]
name = f'sing-box-{sb6.CORE}-linux-{arch}.tar.gz'
ARCHIVE = harness.download(f'https://github.com/SagerNet/sing-box/releases/download/v{sb6.CORE}/{name}',
                           TEMP / name, sb6.HASHES[arch])

print('== A. 失败路径：任何失败都不得留下残留')
R.check('初始环境没有 SB6', absent())
code, out = sb('help')
R.check('help 可用且无需安装', code == 0 and 'TUIC v5' in out)
code, out = sb('status')
R.check('未安装时管理命令给出明确提示', code == 1 and '未找到 SB6 安装' in out, out)
with socket.socket() as busy:
    busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    busy.bind(('0.0.0.0', 2053))
    busy.listen(1)
    code, out = sb('install', '-y', '--core-archive', ARCHIVE)
    R.check('端口被占用 → 拒绝安装并指出端口，无残留', code == 1 and 'TCP 端口 2053' in out and '已被占用' in out and absent(), out[-300:])
code, out = sb('install', '-y', '--core-archive', '/etc/hostname')
R.check('核心包哈希不符 → 不执行、无残留', code == 1 and 'SHA-256 不匹配' in out and absent(), out[-300:])
code, out = sh('bash', '-c', f'cat {SCRIPT} | bash -s install -y')
R.check('通过管道执行脚本 → 拒绝、无残留', code == 1 and '保存为文件' in out and absent(), out[-300:])
loose = TEMP / 'loose.json'
loose.write_text('{}')
loose.chmod(0o644)
code, out = sb('install', '--settings', loose)
R.check('设置文件权限过宽 → 拒绝', code == 1 and '600' in out and absent(), out[-300:])
code, out = sb('install', '-y', '--domain', 'sb6-no-such-name.example.com', '--core-archive', ARCHIVE)
R.check('域名未指向本机 → 安装前即拒绝、无残留', code == 1 and '域名' in out and absent(), out[-300:])

print('== B. 交互式安装（伪终端；核心由脚本自行从 GitHub 下载并校验）')
code, out = run_pty(['bash', str(SCRIPT), 'install'], ['', '', 'no-such-host.invalid,www.microsoft.com'])
R.check('交互式安装成功（IP 回车默认、域名留空、自填握手域名）', code == 0 and '安装完成' in out, out[-1500:])
if code == 0:
    st = state()
    R.check('多候选握手域名：第一个解析失败，采用第二个', st['settings']['reality_host'] == 'www.microsoft.com' and '域名解析失败' in out)
    R.check('自动探测到公网 IP，且为无域名自签模式', st['settings']['domain'] == '' and ipaddress.ip_address(st['settings']['server_ip']).is_global)
    R.check('安装结尾打印六条分享链接', all(x in out for x in ('vless://', 'hysteria2://', 'tuic://', 'trojan://', 'anytls://')))
    R.check('六个协议端口均在监听', listening_set(st) == set(sb6.PROTOCOLS), listening_set(st))
    traffic('交互式安装', udp=False)
    code, out = cli('uninstall', '--purge')
    R.check('purge 后无残留', code == 0 and absent(), out)

print('== C. 设置文件安装（自定义端口 + 协议子集 + 节点名）')
settings = TEMP / 'settings.json'
settings.write_text(json.dumps({'reality_host': ['www.microsoft.com', 'www.apple.com'], 'name': 'CI',
                                'protocols': ['reality', 'hy2', 'trojan'],
                                'ports': {'reality': 8443, 'hy2': 8443, 'trojan': 9443}}))
settings.chmod(0o600)
code, out = sb('install', '--settings', settings, '--core-archive', ARCHIVE)
R.check('设置文件安装成功', code == 0, out[-1500:])
if code == 0:
    st = state()
    R.check('只监听启用的三个协议，端口为自定义值', listening(8443) and listening(8443, True) and listening(9443)
            and not any(listening(x) for x in (443, 2053, 2083)) and not listening(443, True))
    links = (EXPORTS / 'links.txt').read_text().split()
    R.check('导出三条链接且使用自定义节点名', len(links) == 3 and all('#CI-' in x for x in links), links)
    traffic('设置文件安装')
    R.check('purge 后无残留', cli('uninstall', '--purge')[0] == 0 and absent())

print('== D. 默认一键安装（install -y）与完整生命周期')
code, out = sb('install', '-y', '--core-archive', ARCHIVE)
R.check('install -y 成功', code == 0 and '自签证书在线，指纹与导出文件一致' in out, out[-1500:])
if code != 0:
    R.finish('真机验收')
st = state()
pid = sh('systemctl', 'show', 'sb6.service', '-p', 'MainPID', '--value')[1].strip()
status = pathlib.Path(f'/proc/{pid}/status').read_text()
field = lambda key: next(x.split(':', 1)[1].split() for x in status.splitlines() if x.startswith(key + ':'))
R.check('服务 active 且开机自启', active() and sh('systemctl', 'is-enabled', 'sb6.service')[1].strip() == 'enabled')
R.check('核心以专用非 root 用户运行', field('Uid')[0] == str(pwd.getpwnam('sb6svc').pw_uid) and pwd.getpwnam('sb6svc').pw_shell.endswith('nologin'))
R.check('进程仅保留 CAP_NET_BIND_SERVICE，NoNewPrivs 生效', int(field('CapEff')[0], 16) == 1 << 10 and int(field('CapBnd')[0], 16) == 1 << 10
        and field('NoNewPrivs')[0] == '1', (field('CapEff'), field('CapBnd'), field('NoNewPrivs')))
expected = {ETC: ('0o750', 'root', 'sb6svc'), ETC / 'state.json': ('0o600', 'root', 'root'),
            ETC / 'config.json': ('0o640', 'root', 'sb6svc'), EXPORTS: ('0o700', 'root', 'root'),
            DATA: ('0o700', 'sb6svc', 'sb6svc'), BIN: ('0o755', 'root', 'root'), ENTRY: ('0o755', 'root', 'root'),
            UNIT: ('0o644', 'root', 'root'), **{x: ('0o600', 'root', 'root') for x in EXPORTS.iterdir()}}
wrong = {str(k): owner(k) for k, v in expected.items() if owner(k) != v}
R.check('文件属主与权限：状态/导出仅 root，配置仅 root 与服务组', not wrong, wrong)
R.check('服务用户读不到 state.json 与导出凭据，但能读 config.json',
        sh('runuser', '-u', 'sb6svc', '--', 'cat', ETC / 'state.json')[0] != 0
        and sh('runuser', '-u', 'sb6svc', '--', 'ls', EXPORTS)[0] != 0
        and sh('runuser', '-u', 'sb6svc', '--', 'cat', ETC / 'config.json')[0] == 0)
R.check('六个协议端口均在监听', listening_set(st) == set(sb6.PROTOCOLS), listening_set(st))
R.check('无域名安装：没有 ACME 数据、没有 TCP 80 监听', not (DATA / 'acme').exists() and not listening(80))
R.check('导出文件与状态重新生成的内容逐字节一致',
        all((EXPORTS / k).read_text() == v for k, v in sb6.export_files(sb6.load_state()).items()))
code, out = sb('install', '-y')
R.check('重复安装被拒绝，凭据不变', code == 1 and '已安装' in out and state() == st)
for command in ('status', 'check', 'ports', 'links', 'export', 'logs'):
    code, out = cli(command)
    R.check(f'sb6 {command} 正常', code == 0 and bool(out.strip()), out[-300:])
print(cli('status')[1])
online = sh('bash', '-c', f'echo | openssl s_client -connect 127.0.0.1:{st["settings"]["ports"]["trojan"]} -servername www.bing.com 2>/dev/null'
            ' | openssl x509 -noout -fingerprint -sha256')[1]
R.check('验收 2：线上证书指纹(openssl s_client) = 导出指纹', online.split('=')[-1].strip().replace(':', '').lower() == st['cert']['sha256'], online)

traffic('默认安装')
with harness.http_target() as target:
    with client(exported()['trojan']) as port:
        R.check('服务端拒绝访问本机回环目标', harness.TOKEN not in harness.http_via(port, '127.0.0.1', target))
        R.check('服务端拒绝访问云元数据地址 169.254.169.254', b' 200 ' not in harness.http_via(port, '169.254.169.254', 80, timeout=6)[:16])
        R.check('服务端拒绝访问本机公网 IP', harness.TOKEN not in harness.http_via(port, st['settings']['server_ip'], target, timeout=6))

if MIHOMO:
    print('== 第三方内核：mihomo 使用导出的 mihomo.yaml 节点')
    doc = sb6.mihomo_config(sb6.load_state())
    for proxy in doc['proxies']:
        port = harness.free_port()
        one = {**doc, 'mixed-port': port, 'proxies': [{**proxy, 'server': '127.0.0.1'}], 'proxy-groups': [], 'rules': [f'MATCH,{proxy["name"]}']}
        home = TEMP / f'mihomo-{proxy["name"]}'
        home.mkdir()
        (home / 'config.yaml').write_text('\n'.join(sb6.yaml_lines(one)) + '\n')
        try:
            with harness.process([MIHOMO, '-d', home, '-f', home / 'config.yaml'], port, home / 'log.txt', settle=0.5):
                R.check(f'mihomo {proxy["name"]}: 真实 TCP 流量', tcp_ok(port))
                R.check(f'mihomo {proxy["name"]}: 真实 UDP 流量', udp_ok(port))
        except RuntimeError as exc:
            R.check(f'mihomo {proxy["name"]}: 启动', False, str(exc))
    code, out = sh(MIHOMO, '-d', TEMP, '-t', '-f', EXPORTS / 'mihomo.yaml')
    R.check('导出的 mihomo.yaml 原样通过 mihomo -t', code == 0, out[-300:])

print('== E. 管理命令')
old = exported()
code, out = cli('port', 'trojan', '2096')
st = state()
R.check('改端口：新端口监听、旧端口关闭、导出同步', code == 0 and listening(2096) and not listening(2053)
        and exported()['trojan']['server_port'] == 2096 and ':2096?' in (EXPORTS / 'links.txt').read_text(), out[-300:])
traffic('改端口后', ['trojan'], udp=False)
code, out = cli('port', 'trojan', '443')
R.check('改端口：与其他协议冲突 → 拒绝且不改动', code == 1 and '冲突' in out and state() == st and active(), out[-300:])
with socket.socket() as busy:
    busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    busy.bind(('0.0.0.0', 9999))
    busy.listen(1)
    code, out = cli('port', 'anytls', '9999')
    R.check('改端口：端口被其他进程占用 → 拒绝且不改动', code == 1 and '已被占用' in out and state() == st and active(), out[-300:])
code, out = cli('disable', 'tuic')
R.check('停用 TUIC：端口关闭、链接减为五条', code == 0 and not listening(st['settings']['ports']['tuic'], True)
        and len((EXPORTS / 'links.txt').read_text().split()) == 5 and 'tuic' not in exported(), out[-300:])
code, out = cli('enable', 'tuic')
R.check('重新启用 TUIC：凭据不变', code == 0 and exported()['tuic'] == old['tuic'], out[-300:])
traffic('重新启用后', ['tuic'])
code, out = cli('rotate', 'trojan')
R.check('轮换单个协议凭据：仅该协议变化', code == 0 and state()['trojan'] != st['trojan']
        and all(state()[x] == st[x] for x in sb6.PROTOCOLS if x != 'trojan') and state()['cert'] == st['cert'], out[-300:])
traffic('轮换后旧 Trojan 密码', ['trojan'], outbounds={'trojan': {**old['trojan'], 'server_port': 2096}}, expect=False)
traffic('轮换后新 Trojan 密码', ['trojan'], udp=False)
before = state()
code, out = cli('rotate')
after = state()
R.check('rotate all：全部凭据与自签证书更换', code == 0 and all(after[x] != before[x] for x in sb6.PROTOCOLS + ('cert',)), out[-300:])
traffic('全部轮换后', udp=False)
code, out = cli('reality', 'no-such-host.invalid,www.apple.com')
R.check('更换 Reality 握手域名（多候选探测）', code == 0 and state()['settings']['reality_host'] == 'www.apple.com', out[-400:])
traffic('更换握手域名后', ['reality'], udp=False)
before = state()
code, out = cli('domain', 'sb6-no-such-name.example.com')
R.check('切换域名：解析不到本机 → 拒绝且不改动', code == 1 and state() == before and active(), out[-300:])
R.check('stop / start / restart', cli('stop')[0] == 0 and not active() and cli('start')[0] == 0 and active()
        and cli('restart')[0] == 0 and active())

print('== F. 升级')
code, out = cli('upgrade')
R.check('版本一致时 upgrade 不做任何事', code == 0 and '无需升级' in out, out)
doc = state()
doc['core'], doc['app'] = '1.14.3', '0.1.0'
(ETC / 'state.json').write_text(json.dumps(doc))
os.chmod(ETC / 'state.json', 0o600)
code, out = sb('upgrade', '--core-archive', ARCHIVE)
after = state()
R.check('旧版本状态 → upgrade 成功，凭据与端口不变，服务恢复运行', code == 0 and after['core'] == sb6.CORE and after['app'] == sb6.APP
        and all(after[x] == doc[x] for x in sb6.PROTOCOLS + ('cert', 'settings')) and active(), out[-600:])
traffic('升级后', ['reality', 'hy2'], udp=False)
print(sh('bash', '-c', 'systemd-analyze security sb6.service --no-pager | tail -n 1')[1].strip())

print('== G. 卸载')
sentinel = pathlib.Path('/etc/sb6-unrelated')
sentinel.write_text('keep')
code, out = cli('uninstall')
R.check('uninstall：停止并取消自启，数据全部保留', code == 0 and not active() and (ETC / 'state.json').exists()
        and sh('systemctl', 'is-enabled', 'sb6.service')[1].strip() == 'disabled', out)
R.check('start 可恢复', cli('start')[0] == 0 and active())
code, out = cli('uninstall', '--purge')
R.check('uninstall --purge：服务/文件/账户全部删除', code == 0 and absent() and not active(), out)
R.check('purge 不触碰无关文件，端口全部释放', sentinel.read_text() == 'keep' and not any(listening(x) for x in (443, 8443, 2096, 2083)))
sentinel.unlink()

print('== H. 域名模式：对本机 ACME 测试 CA（Let\'s Encrypt 官方的 Pebble）走完整 HTTP-01 签发与严格校验')
# 真实 Let's Encrypt 需要真实域名，CI 无法提供；这里用同一协议（RFC 8555）的官方测试 CA 代替：
# sing-box 在加固的 systemd 单元内以非 root 身份绑定 TCP 80 应答 HTTP-01，证书链由系统信任库校验。
DOMAIN = 'sb6-ci.example.net'
PEBBLE = {'amd64': '7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2',
          'arm64': '1dc8fa9b1dd68529eb62fe685d3a40d5929cea8a17fefbff0940aed0901a1a47'}
CA_DIR = pathlib.Path('/usr/local/share/ca-certificates')
hosts_before = pathlib.Path('/etc/hosts').read_text()
try:
    bundle = harness.download(f'https://github.com/letsencrypt/pebble/releases/download/v2.10.3/pebble-linux-{arch}.tar.gz',
                              TEMP / 'pebble.tar.gz', PEBBLE[arch])
    pebble = harness.WORK / 'pebble'
    with tarfile.open(bundle) as tar:
        member = next(x for x in tar.getmembers() if x.isfile() and x.name.rsplit('/', 1)[-1] == 'pebble')
        pebble.write_bytes(tar.extractfile(member).read())
    pebble.chmod(0o755)
    code, out = sh('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                   '-keyout', TEMP / 'pebble-key.pem', '-out', TEMP / 'pebble-cert.pem', '-days', '2',
                   '-subj', '/CN=sb6-ci pebble endpoint', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1')
    assert code == 0, out
    CA_DIR.mkdir(parents=True, exist_ok=True)
    (CA_DIR / 'sb6-ci-endpoint.crt').write_text((TEMP / 'pebble-cert.pem').read_text())
    assert sh('update-ca-certificates')[0] == 0
    (TEMP / 'pebble.json').write_text(json.dumps({'pebble': {
        'listenAddress': '127.0.0.1:14000', 'managementListenAddress': '127.0.0.1:15000',
        'certificate': str(TEMP / 'pebble-cert.pem'), 'privateKey': str(TEMP / 'pebble-key.pem'),
        'httpPort': 80, 'tlsPort': 443, 'ocspResponderURL': '', 'externalAccountBindingRequired': False}}))
    os.environ.update(PEBBLE_VA_NOSLEEP='1', PEBBLE_WFE_NONCEREJECT='0')
    with harness.process([pebble, '-config', TEMP / 'pebble.json'], 14000, TEMP / 'pebble.log', settle=1.0):
        with urllib.request.urlopen('https://127.0.0.1:15000/roots/0', timeout=10) as response:
            (CA_DIR / 'sb6-ci-root.crt').write_bytes(response.read())
        assert sh('update-ca-certificates')[0] == 0
        with open('/etc/hosts', 'a') as hosts:
            hosts.write(f'\n127.0.0.1 {DOMAIN}\n')
        settings.write_text(json.dumps({'domain': DOMAIN, 'email': 'ci@example.net', 'reality_host': 'www.microsoft.com',
                                        'acme_ca': 'https://127.0.0.1:14000/dir'}))
        code, out = sb('install', '--settings', settings, '--skip-dns-check', '--core-archive', ARCHIVE)
        R.check('域名模式安装：ACME HTTP-01 签发成功，本机严格校验通过', code == 0 and 'ACME 证书已就绪并通过校验' in out, out[-1500:])
        if code == 0:
            if 'ACME 证书已就绪' not in out:
                print(sh('journalctl', '-u', 'sb6.service', '-n', '40', '--no-pager', '-o', 'cat')[1])
                print((TEMP / 'pebble.log').read_text(errors='replace')[-3000:])
            config_text = (ETC / 'config.json').read_text()
            R.check('域名模式：服务端不含自签私钥，ACME 数据归服务用户所有',
                    'PRIVATE KEY' not in config_text and owner(DATA / 'acme')[1] == 'sb6svc', owner(DATA))
            links = (EXPORTS / 'links.txt').read_text()
            R.check('域名模式：链接与客户端配置不含任何跳过校验/指纹参数，证书协议连域名',
                    not any(x in links.lower() for x in ('insecure', 'pcs=', 'pinsha256')) and links.count(f'@{DOMAIN}:') == 5
                    and 'certificate_public_key_sha256' not in (EXPORTS / 'sing-box.json').read_text()
                    and 'fingerprint: "' not in (EXPORTS / 'mihomo.yaml').read_text().replace('client-fingerprint', ''))
            traffic('域名模式（客户端严格校验证书链与域名）', udp=False)
            wrong_name = {k: ({**v, 'tls': {**v['tls'], 'server_name': 'other.example.net'}} if k == 'trojan' else v) for k, v in exported().items()}
            traffic('域名模式下 SNI/域名不符', ['trojan'], outbounds=wrong_name, expect=False)
            R.check('status 显示 ACME 证书就绪', 'ACME 证书已就绪' in cli('status')[1])
            code, out = cli('domain', 'none')
            R.check('切回自签模式', code == 0 and 'certificate_public_key_sha256' in (EXPORTS / 'sing-box.json').read_text()
                    and state()['settings']['domain'] == '', out[-400:])
            traffic('切回自签后', ['hy2', 'trojan'], udp=False)
            code, out = cli('domain', DOMAIN, '--skip-dns-check')
            R.check('再切到域名模式（复用已签发证书）', code == 0 and 'ACME 证书已就绪' in out, out[-600:])
            traffic('再切到域名模式后', ['tuic', 'anytls', 'ws'], udp=False)
            R.check('域名模式 purge 后无残留', cli('uninstall', '--purge')[0] == 0 and absent())
except Exception as exc:  # 测试 CA 环境自身搭建失败
    R.check('Pebble 测试环境', False, f'{type(exc).__name__}: {exc}')
finally:
    pathlib.Path('/etc/hosts').write_text(hosts_before)
    for name in ('sb6-ci-endpoint.crt', 'sb6-ci-root.crt'):
        (CA_DIR / name).unlink(missing_ok=True)
    sh('update-ca-certificates', '--fresh')
    if not absent():
        cli('uninstall', '--purge')

R.finish('真机验收')
