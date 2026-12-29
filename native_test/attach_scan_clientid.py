import frida, sys, time
pid=int(sys.argv[1]); s=frida.attach(pid)
js=r"""
const pat='52ec3978fac915737cad7a5e3e0b52ce';
const hits=[];
for(const r of Process.enumerateRanges({protection:'rw-',coalesce:true})){try{for(const x of Memory.scanSync(r.base,r.size,pat))hits.push(x.address.toString());}catch(e){}}
send({event:'SCAN',hits});
"""
sc=s.create_script(js)
def m(msg,data): print(msg.get('payload',msg),flush=True)
sc.on('message',m); sc.load(); time.sleep(2); s.detach()
