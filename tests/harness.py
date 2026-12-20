"""测试公共设施：把 sb6.sh 内嵌的 Python 加载为模块（不执行 main），并提供核心下载、进程与网络小工具。

仅用于开发与 CI；运行 sb6.sh 本身不需要本目录。
"""
import contextlib
import gzip
import hashlib
import http.server
import os
import pathlib
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORK = ROOT / '.work'
TOKEN = b'sb6-e2e-ok'
WINDOWS_CORE_SHA256 = '51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1'  # sing-box-1.14.9-windows-amd64.zip
MIHOMO = '1.19.35'
MIHOMO_ASSETS = {  # (系统, 架构) -> (资产名, SHA-256)
    ('Windows', 'AMD64'): ('mihomo-windows-amd64-v1-v1.19.35.zip', '41c6bb95874d4975a4438e7afbebbb148cfc3167bf81d421a7243ceb9a338962'),
    ('Linux', 'x86_64'): ('mihomo-linux-amd64-v1-v1.19.35.gz', '9380a643f794c115f4ac25ee6a78267e88992290222dea2b3e3523ae5e622ccb'),
    ('Linux', 'aarch64'): ('mihomo-linux-arm64-v1.19.35.gz', 'c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94'),
}

for name in ('fchmod', 'fchown'):  # Windows 上没有这些调用；离线测试只需占位
    if not hasattr(os, name):
        setattr(os, name, lambda *args: None)


def load():
    text = (ROOT / 'sb6.sh').read_text(encoding='utf-8')
    marker = "<<'SB6_PYTHON'\n"
    body = text[text.index(marker) + len(marker):text.rindex('\nSB6_PYTHON') + 1]
    module = types.ModuleType('sb6')
    module.__file__ = str(ROOT / 'sb6.sh')
    exec(compile(body, 'sb6.sh<python>', 'exec'), module.__dict__)
    return module


def download(url, dest, sha256):
    if not dest.is_file() or hashlib.sha256(dest.read_bytes()).hexdigest() != sha256:
        print(f'  下载 {url}', flush=True)
        with urllib.request.urlopen(url, timeout=120) as response, open(dest, 'wb') as out:
            shutil.copyfileobj(response, out)
    if hashlib.sha256(dest.read_bytes()).hexdigest() != sha256:
        raise RuntimeError(f'SHA-256 不匹配: {dest.name}')
    return dest


def core_path(sb6):
    """固定版本的 sing-box 核心：优先 SB6_CORE 环境变量，否则下载到 .work/ 并校验哈希。"""
    if os.environ.get('SB6_CORE'):
        return pathlib.Path(os.environ['SB6_CORE'])
    WORK.mkdir(exist_ok=True)
    if platform.system() == 'Windows':
        binary = WORK / 'sing-box.exe'
        if not binary.is_file():
            name = f'sing-box-{sb6.CORE}-windows-amd64.zip'
            archive = download(f'https://github.com/SagerNet/sing-box/releases/download/v{sb6.CORE}/{name}',
                               WORK / name, WINDOWS_CORE_SHA256)
            with zipfile.ZipFile(archive) as bundle:
                member = next(x for x in bundle.namelist() if x.endswith('/sing-box.exe'))
                binary.write_bytes(bundle.read(member))
        return binary
    if platform.system() == 'Linux':
        binary = WORK / 'sing-box'
        if not binary.is_file():
            with tempfile.TemporaryDirectory() as temp:
                shutil.copy(sb6.download_binary(temp), binary)  # 走脚本自身的下载与哈希校验
            binary.chmod(0o755)
        return binary
    return None


def mihomo_path():
    if os.environ.get('SB6_MIHOMO'):
        return pathlib.Path(os.environ['SB6_MIHOMO'])
    asset = MIHOMO_ASSETS.get((platform.system(), platform.machine()))
    if asset is None:
        return None
    WORK.mkdir(exist_ok=True)
    binary = WORK / ('mihomo.exe' if platform.system() == 'Windows' else 'mihomo')
    if not binary.is_file():
        archive = download(f'https://github.com/MetaCubeX/mihomo/releases/download/v{MIHOMO}/{asset[0]}',
                           WORK / asset[0], asset[1])
        if asset[0].endswith('.zip'):
            with zipfile.ZipFile(archive) as bundle:
                binary.write_bytes(bundle.read(next(x for x in bundle.namelist() if x.endswith('.exe'))))
        else:
            binary.write_bytes(gzip.decompress(archive.read_bytes()))
        binary.chmod(0o755)
    return binary


def free_port(udp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_port(port, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


@contextlib.contextmanager
def process(args, ready_port=None, log=None, settle=0.0):
    """启动子进程，等待端口就绪，退出时终止；启动失败时带出日志末尾。"""
    out = open(log, 'wb') if log else subprocess.DEVNULL
    proc = subprocess.Popen([str(x) for x in args], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
    try:
        if ready_port and not wait_port(ready_port):
            proc.kill()
            tail = pathlib.Path(log).read_text(errors='replace')[-1500:] if log else ''
            raise RuntimeError(f'进程未就绪: {pathlib.Path(str(args[0])).name}\n{tail}')
        time.sleep(settle)
        yield proc
    finally:
        proc.kill()
        proc.wait(timeout=10)
        if log:
            out.close()


def http_via(proxy_port, host, port, timeout=12, path='/'):
    """通过本地 HTTP 代理端口发起一次明文 HTTP GET，返回原始响应；失败返回 b''。"""
    try:
        with socket.create_connection(('127.0.0.1', proxy_port), timeout=timeout) as sock:
            sock.sendall(f'GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n'.encode())
            data = b''
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    return data
                data += chunk
    except OSError:
        return b''


def udp_via(proxy_port, host, port, payload, timeout=8):
    """通过本地 SOCKS5 UDP ASSOCIATE 发送一个 UDP 包并返回应答载荷；失败返回 b''。"""
    try:
        with socket.create_connection(('127.0.0.1', proxy_port), timeout=timeout) as control:
            control.sendall(b'\x05\x01\x00')
            if control.recv(2) != b'\x05\x00':
                return b''
            control.sendall(b'\x05\x03\x00\x01' + bytes(6))
            reply = control.recv(64)
            if len(reply) < 10 or reply[1] != 0:
                return b''
            relay = int.from_bytes(reply[-2:], 'big')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(timeout)
                udp.sendto(b'\x00\x00\x00\x01' + socket.inet_aton(host) + port.to_bytes(2, 'big') + payload,
                           ('127.0.0.1', relay))
                data, _ = udp.recvfrom(65535)
                return data[10:] if data[3] == 1 else data[22:]
    except OSError:
        return b''


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', str(len(TOKEN)))
        self.end_headers()
        self.wfile.write(TOKEN)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def http_target():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def udp_echo():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(0.5)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(65535)
                sock.sendto(b'echo:' + data, peer)
            except OSError:
                continue

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield sock.getsockname()[1]
    finally:
        stop.set()
        sock.close()


@contextlib.contextmanager
def tcp_server(handler, context=None):
    """在 127.0.0.1 上起一个一次一连接的 TCP 服务，handler(conn) 处理；可选 TLS。"""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(('127.0.0.1', 0))
    listener.listen(16)
    listener.settimeout(0.5)
    stop = threading.Event()

    def serve(conn):
        try:
            if context:
                conn = context.wrap_socket(conn, server_side=True)
            handler(conn)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def loop():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            conn.settimeout(10)
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        listener.close()


def tls_context(cert_pem, key_pem, directory, minimum=None, maximum=None):
    cert, key = pathlib.Path(directory) / 'tls-cert.pem', pathlib.Path(directory) / 'tls-key.pem'
    cert.write_text(cert_pem)
    key.write_text(key_pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if minimum:
        context.minimum_version = minimum
    if maximum:
        context.maximum_version = maximum
    return context


class Results:
    def __init__(self):
        self.passed, self.failed = 0, []

    def check(self, name, condition, detail=''):
        if condition:
            self.passed += 1
            print(f'  PASS  {name}', flush=True)
        else:
            self.failed.append(name)
            print(f'  FAIL  {name}  {detail}', flush=True)

    def finish(self, title):
        print(f'\n{title}: {self.passed} 通过, {len(self.failed)} 失败', flush=True)
        if self.failed:
            print('失败项: ' + '; '.join(self.failed))
            sys.exit(1)
