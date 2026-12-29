"""Spawn the probe terminal under Frida so connect/auth hooks are installed before it connects."""
import frida, time, json, os, sys
sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
import mt5native
BASE = os.path.dirname(os.path.abspath(__file__))
EXE = r'D:\Projects\mt5_6416_probe\terminal64.exe'
PROBE = r'D:\Projects\mt5_6416_probe'
INI = sys.argv[1] if len(sys.argv) > 1 else os.path.join(PROBE, 'mt5_probe.ini')
WAIT = int(sys.argv[2]) if len(sys.argv) > 2 else 25
HELLO_PATH = os.path.join(BASE, 'terminal_hello.bin')
AUTH_PATH = os.path.join(BASE, 'terminal_auth_for_s1.bin')
js = open(os.path.join(BASE, 'terminal_auth_capture.js'), 'r', encoding='utf-8').read()
log = os.path.join(BASE, 'terminal_auth_handoff.log')
if os.path.exists(log): os.remove(log)

def on_message(message, data):
    if message.get('type') == 'send':
        p = message.get('payload') or {}
        with open(log, 'a', encoding='utf-8') as f:
            f.write(json.dumps(p, ensure_ascii=False) + '\n')
        if p.get('event') in ('init', 'S251_PATCHED', 'S251_PATCH_FAIL', 'fatal', 'HELLO_FRAME', 'AUTH_FRAME'):
            print(json.dumps(p, ensure_ascii=False)[:300], flush=True)
        if p.get('event') == 'HELLO_FRAME':
            try:
                hello = mt5native.startup_decrypt(bytes.fromhex(p['payloadHex']))
                if len(hello) != 128: raise ValueError(f'bad hello length {len(hello)}')
                open(HELLO_PATH, 'wb').write(hello)
                print('HELLO_CAPTURED', len(hello), hello[:16].hex(), flush=True)
            except Exception as exc:
                print('HELLO_DECRYPT_FAIL', exc, flush=True)
        if p.get('event') == 'AUTH_FRAME':
            try:
                auth = mt5native.startup_decrypt(bytes.fromhex(p['payloadHex']))
                if len(auth) != 268: raise ValueError(f'bad auth length {len(auth)}')
                mode = os.environ.get('AUTH_MUTATION', '')
                if mode:
                    ba = bytearray(auth)
                    if mode == 'tail0': ba[96:268] = b'\x00' * 172
                    elif mode == 'tailrandom': ba[96:268] = os.urandom(172)
                    elif mode == 'f40zero': ba[40:56] = b'\x00' * 16
                    elif mode == 'f40random': ba[40:56] = os.urandom(16)
                    elif mode == 'head0': ba[0:16] = b'\x00' * 16
                    elif mode == 'head8random': ba[0:8] = os.urandom(8)
                    elif mode == 'f72random': ba[72:80] = os.urandom(8)
                    elif mode == 'f72zero': ba[72:80] = b'\x00' * 8
                    elif mode == 's2random': ba[56:72] = os.urandom(16)
                    elif mode == 'profilefields':
                        st = open(os.path.join(BASE, 'profile_auth.bin'), 'rb').read()
                        ba[0:8] = st[0:8]
                        ba[56:72] = st[56:72]
                        ba[72:80] = st[72:80]
                        ba[96:268] = st[96:268]
                    else: raise ValueError('unknown AUTH_MUTATION ' + mode)
                    auth = bytes(ba)
                    print('AUTH_MUTATION', mode, flush=True)
                open(AUTH_PATH, 'wb').write(auth)
                print('AUTH_CAPTURED', len(auth), auth[:16].hex(), flush=True)
            except Exception as exc:
                print('AUTH_DECRYPT_FAIL', exc, flush=True)
    else:
        print(json.dumps(message, ensure_ascii=False)[:300], flush=True)

device = frida.get_local_device()
pid = device.spawn([EXE, '/portable', '/config:' + INI], cwd=PROBE)
session = device.attach(pid)
script = session.create_script(js)
script.on('message', on_message)
script.load()
crypto_js = open(os.path.join(BASE, 'crypto_sign_probe.js'), 'r', encoding='utf-8').read()
crypto = session.create_script(crypto_js)
crypto.on('message', lambda message, data: print(json.dumps(message.get('payload') if message.get('type') == 'send' else message, ensure_ascii=False)[:500], flush=True))
crypto.load()
device.resume(pid)
print('SPAWNED', pid, flush=True)
time.sleep(WAIT)
print('DONE', flush=True)
try: session.detach()
except Exception as e: print('detach', e, flush=True)
