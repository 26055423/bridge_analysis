import frida, time, json, os, sys
BASE = os.path.dirname(os.path.abspath(__file__))
JS = open(os.path.join(BASE, 'hmac_probe.js'), 'r', encoding='utf-8').read()
LOG = os.path.join(BASE, 'hmac_probe.log')
PID = int(sys.argv[1])
def on_message(message, data):
    if message.get('type') == 'send':
        line = json.dumps(message.get('payload'), ensure_ascii=False)
    else:
        line = json.dumps(message, ensure_ascii=False)
    with open(LOG, 'a', encoding='utf-8') as f: f.write(line + '\n')
    print(line[:1200], flush=True)
if os.path.exists(LOG): os.remove(LOG)
device = frida.get_local_device()
session = device.attach(PID)
script = session.create_script(JS)
script.on('message', on_message)
script.load()
print('ATTACHED', PID, flush=True)
time.sleep(300)
print('DONE', flush=True)
try: session.detach()
except Exception as e: print('detach', e, flush=True)
