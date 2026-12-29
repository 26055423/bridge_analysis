import frida,time,os,subprocess
p=subprocess.Popen([r'C:\Windows\System32\notepad.exe'])
time.sleep(1)
s=frida.attach(p.pid)
js=r"""
send({hb:typeof Thread.setHardwareBreakpoint, hw:typeof Thread.setHardwareWatchpoint, unset:typeof Thread.unsetHardwareBreakpoint, mw:typeof MemoryAccessMonitor.enable});
"""
sc=s.create_script(js); sc.on('message',lambda m,d: print(m.get('payload',m),flush=True)); sc.load(); time.sleep(2); s.detach(); p.terminate()
