import frida, sys, time, json, os, threading

BASE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(BASE, 'terminal64.exe')
INI = os.path.join(BASE, 'mt5_probe.ini')
JS = open(os.path.join(BASE, 'hook_f.js'), 'r', encoding='utf-8').read()
LOG = os.path.join(BASE, 'frida_out.log')

def on_message(message, data):
    if message.get('type') == 'send':
        payload = message.get('payload')
        # Compact JSON line
        line = json.dumps(payload, ensure_ascii=False)
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
        print(line, flush=True)
        if data is not None:
            event = payload.get('event', 'dump') if isinstance(payload, dict) else 'dump'
            name = 'dump_%s_%s.bin' % (event, (payload.get('tag') or payload.get('ret') or 'x') if isinstance(payload, dict) else 'x')
            name = name.replace(':', '_').replace(' ', '_')
            with open(os.path.join(BASE, name), 'wb') as f:
                f.write(data)
            print('SAVED', name, len(data), flush=True)
    else:
        line = json.dumps(message, ensure_ascii=False)
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
        print(line, flush=True)

def main():
    if os.path.exists(LOG):
        os.remove(LOG)
    device = frida.get_local_device()
    # Explicit resume is used; spawn suspended, hook, then resume.
    pid = device.spawn([EXE, '/portable', '/config:' + INI], cwd=BASE, stdio='inherit')
    print('SPAWNED_PID', pid, flush=True)
    session = device.attach(pid)
    script = session.create_script(JS)
    script.on('message', on_message)
    script.load()
    device.resume(pid)
    print('RESUMED', pid, flush=True)
    # Keep the script attached for the login window.
    time.sleep(180)
    print('DONE_WAIT', pid, flush=True)
    # Detach but leave process running for inspection
    try:
        session.detach()
    except Exception as e:
        print('detach error', e, flush=True)
    print('DETACHED', flush=True)

if __name__ == '__main__':
    main()
