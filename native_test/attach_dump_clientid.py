import frida, sys, time
pid=int(sys.argv[1]) if len(sys.argv)>1 else 41172
s=frida.attach(pid)
js=r"""
function dump(addr,n,label){try{const b=new Uint8Array(ptr(addr).readByteArray(n));let a=[];for(let i=0;i<b.length;i++)a.push(('0'+b[i].toString(16)).slice(-2));send({event:'DUMP',label:String(addr),hex:a.join('')});}catch(e){send({event:'DUMP_ERR',addr:String(addr),err:e.toString()});}}
dump('0x90425ff000',512,'0x90425ff000');
dump('0x90425ff100',256,'0x90425ff100');
dump('0x90435fdf40',256,'0x90435fdf40');
setTimeout(()=>{ send({event:'done'}); },1000);
"""
sc=s.create_script(js)
def m(msg,data):
    if msg.get('type')=='send':
        p=msg['payload']
        if p.get('event')=='DUMP':
            h=p['hex']; print(p['label'],h)
            try: print('TEXT',bytes.fromhex(h).decode('utf-16le',errors='replace')[:400])
            except Exception: pass
        else: print(p,flush=True)
    else: print(msg,flush=True)
sc.on('message',m); sc.load(); time.sleep(2); s.detach()
