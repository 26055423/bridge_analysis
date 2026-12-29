import frida, os, sys, time
BASE=os.path.dirname(os.path.abspath(__file__)); EXE=r'D:\Projects\mt5_6416_probe\terminal64.exe'; PROBE=r'D:\Projects\mt5_6416_probe'
INI=sys.argv[1] if len(sys.argv)>1 else os.path.join(PROBE,'mt5_demo3.ini'); WAIT=int(sys.argv[2]) if len(sys.argv)>2 else 12
js=open(os.path.join(BASE,'auth_backtrace.js'),encoding='utf-8').read()
d=frida.get_local_device(); pid=d.spawn([EXE,'/portable','/config:'+INI],cwd=PROBE); s=d.attach(pid); sc=s.create_script(js)
def m(msg,data):
    if msg.get('type')=='send': print(msg.get('payload'),flush=True)
    else: print(msg,flush=True)
sc.on('message',m); sc.load(); d.resume(pid); print('SPAWNED',pid,flush=True); time.sleep(WAIT); print('DONE',flush=True)
try: s.detach()
except Exception as e: print('detach',e,flush=True)
