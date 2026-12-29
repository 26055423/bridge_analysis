"""Attach to a terminal, capture its hello and auth; the JS waits for native_s1.bin before patching s251."""
import frida, time, json, os, sys
sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
import mt5native
BASE = os.path.dirname(os.path.abspath(__file__))
PID = int(sys.argv[1])
WAIT = int(sys.argv[2]) if len(sys.argv) > 2 else 25
HELLO_PATH = os.path.join(BASE, 'terminal_hello.bin')
AUTH_PATH = os.path.join(BASE, 'terminal_auth_for_s1.bin')
js = open(os.path.join(BASE, 'terminal_auth_capture.js'), 'r', encoding='utf-8').read()
redirect_js = open(os.path.join(BASE, 'connect_redirect.js'), 'r', encoding='utf-8').read()
log = os.path.join(BASE, 'terminal_auth_handoff.log')
if os.path.exists(log): os.remove(log)
def on_message(message, data):
    if message.get('type') == 'send':
        p = message.get('payload') or {}
        line = json.dumps(p, ensure_ascii=False)
        with open(log, 'a', encoding='utf-8') as f: f.write(line + '\n')
        if p.get('event') in ('init', 'S251_PATCHED', 'S251_PATCH_FAIL', 'fatal'):
            print(json.dumps(p, ensure_ascii=False)[:500], flush=True)
        if p.get('event') == 'HELLO_FRAME':
            payload = bytes.fromhex(p['payloadHex'])
            try:
                hello = mt5native.startup_decrypt(payload)
                if len(hello) != 128:
                    raise ValueError(f'bad hello length {len(hello)}')
                open(HELLO_PATH, 'wb').write(hello)
                print('HELLO_CAPTURED', len(hello), hello[:16].hex(), flush=True)
            except Exception as exc:
                print('HELLO_DECRYPT_FAIL', exc, flush=True)
        if p.get('event') == 'AUTH_FRAME':
            payload = bytes.fromhex(p['payloadHex'])
            try:
                auth = mt5native.startup_decrypt(payload)
                if len(auth) != 268:
                    raise ValueError(f'bad auth length {len(auth)}')
                open(AUTH_PATH, 'wb').write(auth)
                print('AUTH_CAPTURED', len(auth), auth[:16].hex(), flush=True)
            except Exception as exc:
                print('AUTH_DECRYPT_FAIL', exc, flush=True)
    else:
        print(json.dumps(message, ensure_ascii=False)[:500], flush=True)
device = frida.get_local_device()
session = device.attach(PID)
redirect = session.create_script(redirect_js)
redirect.on('message', lambda message, data: print(json.dumps(message.get('payload') if message.get('type') == 'send' else message, ensure_ascii=False)[:500], flush=True))
redirect.load()
script = session.create_script(js)
script.on('message', on_message)
script.load()
print('ATTACHED', PID, flush=True)
time.sleep(WAIT)
print('DONE', flush=True)
try: session.detach()
except Exception as e: print('detach', e, flush=True)
