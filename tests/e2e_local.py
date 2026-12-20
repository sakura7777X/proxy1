"""本机回环端到端测试：用固定版本的官方核心真实启动服务端与客户端，逐协议传输 TCP/UDP 流量。

用法: python3 tests/e2e_local.py
全部走 127.0.0.1，不需要外网（首次需下载核心）。为了能在一台机器上闭环，测试对生成的配置做了三处
且仅三处改动：监听地址改为 127.0.0.1、端口改为随机空闲端口、Reality 握手目标改为本机的一个 TLS 1.3 服务
（直接借用同一服务端的 Trojan 入站；真实握手域名由 CI 在真机上验证）。
“功能”阶段额外把 127.0.0.0/8 从拒绝列表移除（否则回环目标必然被拒）；“安全”阶段使用未改动的规则，
验证回环目标确实被拒绝。
"""
import base64
import copy
import hashlib
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness  # noqa: E402

sb6 = harness.load()
R = harness.Results()
CORE = harness.core_path(sb6)
if not CORE:
    print('当前平台没有可用的固定核心，无法运行 e2e。')
    sys.exit(1)
MIHOMO = harness.mihomo_path()


def localize(config, reality_target, allow_loopback):
    """把服务端配置改成可在本机回环运行（见文件头说明）。"""
    config = copy.deepcopy(config)
    for inbound in config['inbounds']:
        inbound['listen'] = '127.0.0.1'
        if 'reality' in inbound['tls']:
            inbound['tls']['reality']['handshake'] = {'server': '127.0.0.1', 'server_port': reality_target}
    if allow_loopback:
        config['route']['rules'][1]['ip_cidr'].remove('127.0.0.0/8')
    return config


def client(state, tag, port, mutate=None):
    config = sb6.client_config(state, tag)
    config['inbounds'][0]['listen_port'] = port
    config['outbounds'][0]['server'] = '127.0.0.1'
    if mutate:
        mutate(config['outbounds'][0])
    return config


def run_client(config, temp, name):
    path = pathlib.Path(temp) / f'client-{name}.json'
    path.write_text(sb6.dump(config), encoding='utf-8')
    return harness.process([CORE, 'run', '-c', path], config['inbounds'][0]['listen_port'],
                           pathlib.Path(temp) / f'client-{name}.log', settle=0.3)


def fetch(state, tag, temp, target, mutate=None, name=None):
    port = harness.free_port()
    try:
        with run_client(client(state, tag, port, mutate), temp, name or tag):
            return harness.http_via(port, '127.0.0.1', target)
    except RuntimeError as exc:
        return str(exc).encode()


with tempfile.TemporaryDirectory() as temp, harness.http_target() as target, harness.udp_echo() as echo:
    ports = {x: harness.free_port(x in sb6.UDP) for x in sb6.PROTOCOLS}
    state = sb6.new_state(sb6.validate_settings({
        'server_ip': '1.2.3.4', 'reality_host': 'www.microsoft.com', 'listen': '0.0.0.0', 'ports': ports}), CORE)
    reality_target = ports['trojan']  # Reality 握手目标：本机 TLS 1.3 服务
    server_path = pathlib.Path(temp) / 'server.json'

    print('== 功能：六协议逐一经服务端访问本机 HTTP / UDP 目标')
    server_path.write_text(sb6.dump(localize(sb6.server_config(state), reality_target, True)), encoding='utf-8')
    check = subprocess.run([str(CORE), 'check', '-c', str(server_path)], capture_output=True, text=True, errors='replace')
    R.check('本机化后的服务端配置通过 check', check.returncode == 0, check.stderr[-300:])
    with harness.process([CORE, 'run', '-c', server_path], ports['trojan'], pathlib.Path(temp) / 'server.log', settle=1.0):
        for tag in sb6.PROTOCOLS:
            port = harness.free_port()
            try:
                with run_client(client(state, tag, port), temp, tag):
                    body = harness.http_via(port, '127.0.0.1', target)
                    R.check(f'{sb6.LABELS[tag]}: TCP 代理成功', harness.TOKEN in body, body[-200:])
                    reply = harness.udp_via(port, '127.0.0.1', echo, b'ping-' + tag.encode())
                    R.check(f'{sb6.LABELS[tag]}: UDP 代理成功', reply == b'echo:ping-' + tag.encode(), reply)
            except RuntimeError as exc:
                R.check(f'{sb6.LABELS[tag]}: 客户端启动', False, str(exc))

        print('== 证书固定（验收 2：pin 开/关）')
        wrong = base64.b64encode(hashlib.sha256(b'not-the-key').digest()).decode()
        for tag in ('hy2', 'tuic', 'trojan', 'anytls', 'ws'):
            body = fetch(state, tag, temp, target, lambda o: o['tls'].update(certificate_public_key_sha256=[wrong]), f'{tag}-wrongpin')
            R.check(f'{sb6.LABELS[tag]}: 错误的公钥指纹 → 拒绝连接', harness.TOKEN not in body)

        def no_pin(o):
            o['tls'].pop('certificate_public_key_sha256')

        def insecure(o):
            no_pin(o)
            o['tls']['insecure'] = True

        for tag in ('hy2', 'trojan'):
            R.check(f'{sb6.LABELS[tag]}: 关闭 pin 且不跳过校验 → 自签证书被拒绝',
                    harness.TOKEN not in fetch(state, tag, temp, target, no_pin, f'{tag}-nopin'))
            R.check(f'{sb6.LABELS[tag]}: 关闭 pin 并 insecure → 可连接（即分享链接里“跳过校验”的行为）',
                    harness.TOKEN in fetch(state, tag, temp, target, insecure, f'{tag}-insecure'))

        print('== 凭据校验：错误凭据必须失败')
        bad = {
            'reality': lambda o: o.update(uuid='00000000-0000-4000-8000-000000000000'),
            'hy2': lambda o: o.update(password='wrong'),
            'tuic': lambda o: o.update(password='wrong'),
            'ws': lambda o: o['transport'].update(path='/wrong'),
            'trojan': lambda o: o.update(password='wrong'),
            'anytls': lambda o: o.update(password='wrong'),
        }
        for tag, mutate in bad.items():
            R.check(f'{sb6.LABELS[tag]}: 错误凭据 → 失败', harness.TOKEN not in fetch(state, tag, temp, target, mutate, f'{tag}-bad'))
        other = sb6.keypair(CORE)['public']
        R.check('VLESS+Reality+Vision: 错误的 Reality 公钥 → 失败', harness.TOKEN not in fetch(
            state, 'reality', temp, target, lambda o: o['tls']['reality'].update(public_key=other), 'reality-badkey'))
        R.check('跨协议凭据不可互用（Trojan 密码用于 AnyTLS）→ 失败', harness.TOKEN not in fetch(
            state, 'anytls', temp, target, lambda o: o.update(password=state['trojan']['password']), 'anytls-cross'))

        if MIHOMO:
            print('== 第三方内核互通：mihomo 作为客户端（自签模式用 fingerprint 固定证书）')
            doc = sb6.mihomo_config(state)
            for proxy in doc['proxies']:
                port = harness.free_port()
                one = {**doc, 'mixed-port': port, 'proxies': [{**proxy, 'server': '127.0.0.1'}],
                       'proxy-groups': [], 'rules': [f'MATCH,{proxy["name"]}']}
                home = pathlib.Path(temp) / f'mihomo-{proxy["name"]}'
                home.mkdir()
                path = home / 'config.yaml'
                path.write_text('\n'.join(sb6.yaml_lines(one)) + '\n', encoding='utf-8')
                test = subprocess.run([str(MIHOMO), '-d', str(home), '-t', '-f', str(path)], capture_output=True, text=True, errors='replace')
                R.check(f'mihomo {proxy["name"]}: 配置通过 mihomo -t', test.returncode == 0, (test.stdout + test.stderr)[-300:])
                try:
                    with harness.process([MIHOMO, '-d', home, '-f', path], port, home / 'log.txt', settle=0.5):
                        body = harness.http_via(port, '127.0.0.1', target)
                        R.check(f'mihomo {proxy["name"]}: TCP 代理成功', harness.TOKEN in body, body[-200:])
                        reply = harness.udp_via(port, '127.0.0.1', echo, b'ping-mihomo')
                        R.check(f'mihomo {proxy["name"]}: UDP 代理成功', reply == b'echo:ping-mihomo', reply)
                except RuntimeError as exc:
                    R.check(f'mihomo {proxy["name"]}: 启动', False, str(exc))
            proxy = next(x for x in doc['proxies'] if x['type'] == 'trojan')
            port = harness.free_port()
            one = {**doc, 'mixed-port': port, 'proxies': [{**proxy, 'server': '127.0.0.1', 'fingerprint': 'ab' * 32}],
                   'proxy-groups': [], 'rules': [f'MATCH,{proxy["name"]}']}
            home = pathlib.Path(temp) / 'mihomo-wrongpin'
            home.mkdir()
            (home / 'config.yaml').write_text('\n'.join(sb6.yaml_lines(one)) + '\n', encoding='utf-8')
            with harness.process([MIHOMO, '-d', home, '-f', home / 'config.yaml'], port, home / 'log.txt', settle=0.5):
                R.check('mihomo: 错误的证书指纹 → 拒绝连接', harness.TOKEN not in harness.http_via(port, '127.0.0.1', target))
        else:
            print('（当前平台无 mihomo 固定版本，跳过第三方内核互通）')

    print('== 安全：未改动的路由规则必须拒绝回环目标')
    server_path.write_text(sb6.dump(localize(sb6.server_config(state), reality_target, False)), encoding='utf-8')
    with harness.process([CORE, 'run', '-c', server_path], ports['trojan'], pathlib.Path(temp) / 'server2.log', settle=1.0):
        for tag in sb6.PROTOCOLS:
            port = harness.free_port()
            with run_client(client(state, tag, port), temp, f'{tag}-blocked'):
                R.check(f'{sb6.LABELS[tag]}: 访问 127.0.0.1 被服务端拒绝',
                        harness.TOKEN not in harness.http_via(port, '127.0.0.1', target))
                R.check(f'{sb6.LABELS[tag]}: 以域名 localhost 访问（先解析再判断）同样被拒绝',
                        harness.TOKEN not in harness.http_via(port, 'localhost', target))

R.finish('本机回环 e2e')
