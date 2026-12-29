import frida, os, sys, time
BASE=os.path.dirname(os.path.abspath(__file__)); FRESH=r'D:\Projects\bridge_analysis\tmp_clientid_fresh'; EXE=os.path.join(FRESH,'terminal64.exe'); INI=os.path.join(FRESH,'mt5_demo3.ini')
d=frida.get_local_device(); pid=d.spawn([EXE,'/portable','/config:'+INI],cwd=FRESH); s=d.attach(pid)
def load(name):
 sc=s.create_script(open(os.path.join(BASE,name),encoding='utf-8').read())
 def m(msg,data):
  if msg.get('type')=='send': print(msg.get('payload'),flush=True)
  else: print(msg,flush=True)
 sc.on('message',m); sc.load(); return sc
load('block443_only.js'); load('auth_backtrace.js'); d.resume(pid); print('SPAWNED',pid,flush=True); time.sleep(12); print('DONE',flush=True)
try: s.detach()
except Exception as e: print('detach',e,flush=True)
