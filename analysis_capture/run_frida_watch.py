import frida, sys, time, json, os

BASE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(BASE, 'terminal64.exe')
INI = os.path.join(BASE, 'mt5_probe.ini')
JS = open(os.path.join(BASE, 'hook_watch.js'), 'r', encoding='utf-8').read()
LOG = os.path.join(BASE, 'frida_watch.log')

def on_message(message, data):
    if message.get('type') == 'send':
        line = json.dumps(message.get('payload'), ensure_ascii=False)
    else:
        line = json.dumps(message, ensure_ascii=False)
    with open(LOG, 'a', encoding='utf-8') as f:
        f.write(line + '\n')
    print(line, flush=True)

def main():
    if os.path.exists(LOG):
        os.remove(LOG)
    device = frida.get_local_device()
    pid = device.spawn([EXE, '/portable', '/config:' + INI], cwd=BASE, stdio='inherit')
    print('SPAWNED_PID', pid, flush=True)
    session = device.attach(pid)
    script = session.create_script(JS)
    script.on('message', on_message)
    script.load()
    device.resume(pid)
    print('RESUMED', pid, flush=True)
    time.sleep(150)
    print('DONE_WAIT', pid, flush=True)
    try:
        session.detach()
    except Exception as e:
        print('detach error', e, flush=True)

if __name__ == '__main__':
    main()
