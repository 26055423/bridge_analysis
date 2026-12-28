import frida, time, json, os, sys
BASE = os.path.dirname(os.path.abspath(__file__))
JS = open(os.path.join(BASE, 'frame_probe.js'), 'r', encoding='utf-8').read()
LOG = os.path.join(BASE, 'frames.log')
PID = int(sys.argv[1])
WAIT = int(sys.argv[2]) if len(sys.argv) > 2 else 120
def on_message(message, data):
    if message.get('type') == 'send':
        payload = message.get('payload')
        line = json.dumps(payload, ensure_ascii=False)
    else:
        line = json.dumps(message, ensure_ascii=False)
    with open(LOG, 'a', encoding='utf-8') as f: f.write(line + '\n')
    if message.get('type') == 'send':
        p = message.get('payload') or {}
        if p.get('event') in ('send_hooked','wsasend_hooked','frame_probe_ready','S252','HMAC_IN','HMAC_OUT','fatal'):
            print(json.dumps({k:p.get(k) for k in ('event','addr','sessionKey','preF','recordHex','source32Hex','sigHex') if p.get(k) is not None})[:700], flush=True)
    else:
        print(line[:700], flush=True)
if os.path.exists(LOG): os.remove(LOG)
device = frida.get_local_device()
session = device.attach(PID)
script = session.create_script(JS)
script.on('message', on_message)
script.load()
print('ATTACHED', PID, flush=True)
time.sleep(WAIT)
print('DONE', flush=True)
try: session.detach()
except Exception as e: print('detach', e, flush=True)
