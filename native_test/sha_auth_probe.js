 'use strict';
const base = Process.findModuleByName('terminal64.exe').base;
function hexAt(p,n){ let a=[]; try{const b=new Uint8Array(p.readByteArray(n)); for(let i=0;i<b.length;i++)a.push(('0'+b[i].toString(16)).slice(-2));}catch(e){} return a.join(''); }
Interceptor.attach(base.add(0xfa1c30), {
  onEnter(args) {
    try {
      const data=this.context.rcx, len=this.context.rdx.toInt32(), out=this.context.r8;
      this.data=data; this.len=len; this.out=out; this.inHex = len<=512 ? hexAt(data,len) : '';
      if (len === 48) {
        let bt=[]; try { bt=Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0,16).map(a=>DebugSymbol.fromAddress(a).toString()); } catch(e){}
        send({event:'SHA48', len, inHex:this.inHex, bt});
      }
    } catch(e) { send({event:'SHA_ERR', err:e.toString()}); }
  },
  onLeave() { try { if (this.len===48) send({event:'SHA48_OUT', out:hexAt(this.out,32)}); } catch(e){} }
});
send({event:'sha_auth_probe_ready', base:base.toString()});
