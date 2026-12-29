import frida,os,sys,time
BASE=os.path.dirname(os.path.abspath(__file__)); EXE=r'D:\Projects\mt5_6416_probe\terminal64.exe'; PROBE=r'D:\Projects\mt5_6416_probe'; INI=sys.argv[1] if len(sys.argv)>1 else os.path.join(PROBE,'mt5_probe.ini'); WAIT=int(sys.argv[2]) if len(sys.argv)>2 else 20
js=open(os.path.join(BASE,'block443_only.js'),encoding='utf-8').read(); d=frida.get_local_device(); pid=d.spawn([EXE,'/portable','/config:'+INI],cwd=PROBE); s=d.attach(pid)
def load(name):
 sc=s.create_script(open(os.path.join(BASE,name),encoding='utf-8').read());
 def m(msg,data): print(msg.get('payload') if msg.get('type')=='send' else msg,flush=True)
 sc.on('message',m); sc.load(); return sc
sc1=load('block443_only.js'); d.resume(pid); print('SPAWNED',pid,flush=True); time.sleep(WAIT); print('DONE',flush=True)
try: s.detach()
except Exception as e: print('detach',e,flush=True)
