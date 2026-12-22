"""Drex Bambu MCP. Read-only H2D telemetry and camera over stdio."""
import base64, datetime, getpass, ipaddress, json, os, pathlib, re, secrets, shutil, socket, ssl, struct, subprocess, sys, time
import urllib.request as ur
from pathlib import Path
CONFIG = Path(os.getenv('DREX_CONFIG', str(Path.home() / '.config/drex-bambu/printer.json'))).expanduser()
DEFAULT_CA = '/Applications/BambuStudio.app/Contents/Resources/cert/printer.cer'


def setup():
    """Create a private, per-user config. Never emit the access code."""
    host = str(ipaddress.IPv4Address(input('Printer IPv4 address: ').strip()))
    serial = input('Printer serial: ').strip()
    if not re.fullmatch('[A-Za-z0-9]{8,32}', serial):
        raise ValueError('Check printer serial')
    ca = Path(input('Bambu printer.cer path [Enter for macOS default]: ').strip() or DEFAULT_CA).expanduser().resolve()
    ssl.create_default_context(cafile=str(ca))
    code = getpass.getpass('LAN access code (Enter to use DREX_ACCESS_CODE at runtime): ')
    CONFIG.parent.mkdir(mode=448, parents=True, exist_ok=True)
    with CONFIG.open('x') as f:
        json.dump(dict(host=host, serial=serial, ca=str(ca), access_code=code), f)
    print('Created', CONFIG)


def connect(port):
    """Verify the Bambu chain and selected printer serial before authentication."""
    if CONFIG.stat().st_mode & 63:
        raise PermissionError('Config needs mode 600')
    d = json.loads(CONFIG.read_text())
    host = str(ipaddress.IPv4Address(d['host']))
    sn = d['serial']
    if not re.fullmatch('[A-Za-z0-9]{8,32}', sn):
        raise ValueError('Invalid serial')
    if sys.platform == 'darwin' and 'GATEWAY' in subprocess.check_output(['/sbin/route', '-n', 'get', host], text=True, timeout=3):
        raise ValueError('Printer is off LAN')
    pw = os.getenv('DREX_ACCESS_CODE') or d.get('access_code')
    if not pw:
        raise ValueError('Access code missing')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(d['ca'])
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.check_hostname = False
    s = ctx.wrap_socket(socket.create_connection((host, port), 5))
    if not any((('commonName', sn) in item for item in s.getpeercert()['subject'])):
        s.close()
        raise ValueError('Printer identity mismatch')
    return (s, sn, pw)


def word(x):
    b = x.encode()
    return struct.pack('!H', len(b)) + b


def packet(t, b):
    n = len(b)
    h = bytes([t])
    while n >= 128:
        h += bytes([128 + n % 128])
        n //= 128
    return h + bytes([n]) + b


def message(f):
    t = f.read(1)[0]
    n = 0
    for i in range(4):
        x = f.read(1)[0]
        n += (x & 127) << 7 * i
        if x < 128:
            break
    if x >= 128 or n > 2097152:
        raise ValueError('Report too large')
    body = f.read(n)
    if len(body) != n:
        raise EOFError()
    return (t, body)


def status():
    """Subscribe to reports without publishing a command."""
    s, sn, pw = connect(8883)
    with s, s.makefile('rb') as f:
        s.sendall(packet(16, word('MQTT') + b'\x04\xc2\x00\x1e' + word('drex' + secrets.token_hex(7)) + word('bblp') + word(pw)))
        t, b = message(f)
        if t != 32 or b[-1]:
            raise ValueError('MQTT login refused')
        s.sendall(packet(130, b'\x00\x01' + word('device/' + sn + '/report') + b'\x00'))
        data = {}
        end = time.monotonic() + 10
        while time.monotonic() < end:
            s.settimeout(max(0.1, end - time.monotonic()))
            try:
                t, b = message(f)
            except TimeoutError:
                break
            if t == 144:
                if b[-1] == 128:
                    raise ValueError('Subscription denied')
                continue
            if t >> 4 != 3:
                continue
            p = json.loads(b[2 + int.from_bytes(b[:2], 'big'):]).get('print', {})
            data.update(p)
            if 'gcode_state' in data and 'mc_percent' in data:
                break
        keys = 'gcode_state mc_percent mc_remaining_time layer_num total_layer_num subtask_name bed_temper bed_target_temper nozzle_temper nozzle_target_temper chamber_temper print_error stg_cur wifi_signal'.split()
        out = {k: data[k] for k in keys if k in data}
        if 'hms' in data:
            out['hms'] = data['hms']
        if not out:
            raise ValueError('No telemetry received')
        return dict(source='H2D LAN MQTT', at=datetime.datetime.now().astimezone().isoformat(timespec='seconds'), **out)


def camera():
    """Read one H.264 keyframe over interleaved RTSPS and decode locally."""
    s, sn, pw = connect(322)
    url = 'rtsps://' + s.getpeername()[0] + ':322/streaming/live/1'
    with s, s.makefile('rb') as f:
        auth = ur.HTTPDigestAuthHandler()
        seq = 0
        challenge = None
        session = None

        def ask(method, target, headers=''):
            nonlocal seq, challenge, session
            for attempt in range(2):
                seq += 1
                req = f'{method} {target} RTSP/1.0\r\nCSeq: {seq}\r\n' + headers
                if session:
                    req += 'Session: ' + session + '\r\n'
                if challenge:
                    part = auth.get_authorization(ur.Request(target, method=method), challenge)
                    req += 'Authorization: Digest ' + part + '\r\n'
                s.sendall((req + '\r\n').encode())
                first = f.read(1)
                while first == b'$':
                    head = f.read(3)
                    f.read(int.from_bytes(head[1:], 'big'))
                    first = f.read(1)
                code = (first + f.readline(2048)).split()[1]
                h = {}
                while True:
                    line = f.readline(16384).decode().strip()
                    if not line:
                        break
                    k, _, v = line.partition(':')
                    h[k.lower()] = v.strip()
                body = f.read(min(65536, int(h.get('content-length', '0')))).decode()
                if code == b'401' and attempt == 0:
                    challenge = ur.parse_keqv_list(ur.parse_http_list(h['www-authenticate'].split(' ', 1)[1]))
                    auth.add_password(challenge['realm'], url, 'bblp', pw)
                    continue
                if code != b'200':
                    raise ValueError(method + ' status ' + code.decode())
                if 'session' in h:
                    session = h['session'].split(';')[0]
                return body
        desc = ask('DESCRIBE', url, 'Accept: application/sdp\r\n')
        video = desc.split('m=video')[1].split('m=')[0]
        track = re.search('a=control:(\\S+)', video).group(1)
        target = track if '://' in track else url + '/' + track
        if not 'H264' in video.upper():
            raise ValueError('Camera codec unsupported')
        ask('SETUP', target, 'Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n')
        ask('PLAY', url)
        start = b'\x00\x00\x00\x01'
        buf = bytearray()
        params = re.search('sprop-parameter-sets=([A-Za-z0-9+/=,]+)', video)
        if params:
            for nal in params[1].split(','):
                buf += start + base64.b64decode(nal)
        end = time.monotonic() + 10
        key = False
        while time.monotonic() < end and len(buf) < 10000000:
            mark, channel, size = struct.unpack('!BBH', f.read(4))
            if mark != 36:
                raise ValueError('Unexpected stream')
            b = f.read(size)
            if channel or len(b) < 13:
                continue
            i = 12 + 4 * (b[0] & 15)
            if b[0] & 16:
                i += 4 + 4 * int.from_bytes(b[i + 2:i + 4], 'big')
            payload = b[i:]
            typ = payload[0] & 31
            if typ == 28:
                if payload[1] & 128:
                    kind = payload[1] & 31
                    key |= kind == 5
                    buf += start + bytes([payload[0] & 224 | kind])
                buf += payload[2:]
            elif typ == 24:
                j = 1
                while j + 2 < len(payload):
                    n = int.from_bytes(payload[j:j + 2], 'big')
                    j += 2
                    if not n or j + n > len(payload):
                        raise ValueError('Invalid RTP frame')
                    key |= payload[j] & 31 == 5
                    buf += start + payload[j:j + n]
                    j += n
            elif typ in (5, 6, 7, 8):
                key |= typ == 5
                buf += start + payload
            if key and b[1] & 128:
                break
        if not key:
            raise ValueError('No camera keyframe')
    return subprocess.run([shutil.which('ffmpeg') or '/opt/homebrew/bin/ffmpeg', '-loglevel', 'error', '-f', 'h264', '-i', 'pipe:0', '-frames:v', '1', '-vf', 'scale=960:-2', '-f', 'image2pipe', '-c:v', 'mjpeg', 'pipe:1'], input=buf, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=8).stdout


def server():
    versions = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']
    names = {'h2d_status': 'Read live H2D telemetry, progress, temperatures and alerts.', 'h2d_camera': 'Read a fresh JPEG from the H2D chamber camera.'}
    for line in sys.stdin:
        resp = {'jsonrpc': '2.0', 'id': None}
        try:
            q = json.loads(line)
            if 'id' not in q:
                continue
            resp['id'] = q['id']
            m = q['method']
            params = q.get('params', {})
            if m == 'initialize':
                v = params.get('protocolVersion')
                result = dict(protocolVersion=v if v in versions else versions[0], serverInfo=dict(name='drex-bambu-mcp', version='0.1.0'), capabilities={'tools': {}})
            elif m == 'ping':
                result = {}
            elif m == 'tools/list':
                result = {'tools': [dict(name=k, description=v, inputSchema=dict(type='object', properties={}, additionalProperties=False), annotations={'readOnlyHint': True, 'destructiveHint': False}) for k, v in names.items()]}
            elif m == 'tools/call':
                name = params.get('name')
                if name not in names or params.get('arguments'):
                    raise ValueError()
                try:
                    if name == 'h2d_status':
                        content = dict(type='text', text=json.dumps(status()))
                    else:
                        jpeg = camera()
                        if not jpeg.startswith(b'\xff\xd8'):
                            raise ValueError()
                        content = dict(type='image', mimeType='image/jpeg', data=base64.b64encode(jpeg).decode())
                    result = {'content': [content]}
                except Exception as e:
                    result = {'content': [dict(type='text', text='H2D connection failed: ' + type(e).__name__)], 'isError': True}
            else:
                resp['error'] = dict(code=-32601, message='Unknown method')
            if 'error' not in resp:
                resp['result'] = result
        except Exception:
            resp['error'] = dict(code=-32602, message='Invalid request')
        print(json.dumps(resp), flush=True)


def main(args):
    os.umask(63)
    if not args or args == ['serve']:
        server()
    elif args == ['setup']:
        setup()
    elif args == ['status']:
        print(json.dumps(status(), indent=2))
    elif args == ['config']:
        print(json.dumps({'mcpServers': {'drex-bambu': {'command': sys.executable, 'args': ['-I', str(Path(__file__).resolve()), 'serve'], 'env': {'DREX_CONFIG': str(CONFIG.resolve())}}}}, indent=2))
    elif args == ['watch']:
        while True:
            data = status()
            print(json.dumps(data), flush=True)
            if data.get('gcode_state') in ('FINISH', 'FAILED', 'IDLE', 'CANCELLED'):
                break
            time.sleep(90)
    elif len(args) == 2 and args[0] == 'camera':
        data = camera()
        if not data.startswith(b'\xff\xd8'):
            raise ValueError('No frame')
        with open(args[1], 'xb') as f:
            f.write(data)
    else:
        sys.exit('Usage: server.py [setup | config | serve | status | camera FILE.jpg | watch]')
if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        sys.exit('Drex Bambu: ' + type(exc).__name__ + '. Check setup, network, printer and dependencies.')
