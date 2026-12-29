import frida, os, sys, time
BASE = os.path.dirname(os.path.abspath(__file__))
EXE = r'D:\Projects\mt5_6416_probe\terminal64.exe'
PROBE = r'D:\Projects\mt5_6416_probe'
INI = sys.argv[1] if len(sys.argv) > 1 else os.path.join(PROBE, 'mt5_probe.ini')
WAIT = int(sys.argv[2]) if len(sys.argv) > 2 else 10
js_name = os.environ.get('CRYPTO_JS', 'crypto_probe.js')
js = open(os.path.join(BASE, js_name), encoding='utf-8').read()
device = frida.get_local_device()
pid = device.spawn([EXE, '/portable', '/config:' + INI], cwd=PROBE)
session = device.attach(pid)
script = session.create_script(js)
def on_message(message, data):
    if message.get('type') == 'send':
        p = message.get('payload') or {}
        if p.get('event') in ('CRYPTO_CALL','CRYPTO_NO_MOD','crypto_probe_ready','SIGN_CALL','SIGN_NO_MOD','SIGN_HOOKED','sign_probe_ready'):
            print(p, flush=True)
    else:
        print(message, flush=True)
script.on('message', on_message)
script.load()
device.resume(pid)
print('SPAWNED', pid, flush=True)
time.sleep(WAIT)
print('DONE', flush=True)
try: session.detach()
except Exception as e: print('detach', e, flush=True)
