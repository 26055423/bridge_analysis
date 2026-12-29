 'use strict';
function hexAt(p, n) { let a=[]; try { const b=new Uint8Array(p.readByteArray(n)); for (let i=0;i<b.length;i++) a.push(('0'+b[i].toString(16)).slice(-2)); } catch(e){} return a.join(''); }
function check(sock, p, len, ctx) {
  try {
    if (len < 9) return;
    const cmd = p.readU8(); if (cmd !== 251 && cmd !== 252) return;
    const plen = p.add(1).readS32(); if (plen < 0 || plen > 1000000 || 9 + plen > len) return;
    let bt=[]; try { if (ctx) bt = Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0,18).map(a => DebugSymbol.fromAddress(a).toString()); } catch(e){}
    send({event: cmd===251?'HELLO_FRAME':'AUTH_FRAME', sock, plen, payloadHex:hexAt(p.add(9), plen), bt});
  } catch(e) {}
}
const ws2=Process.findModuleByName('ws2_32.dll'); if (ws2) {
  function exp(n){ try { return ws2.findExportByName(n); } catch(e){ return null; } }
  const s=exp('send'); if(s) Interceptor.attach(s,{onEnter(args){ check(args[0].toString(),args[1],args[2].toInt32(),this.context); }});
  const w=exp('WSASend'); if(w) Interceptor.attach(w,{onEnter(args){ const bufs=args[1], cnt=args[2].toInt32(); for(let i=0;i<cnt;i++){ const len=bufs.add(i*16).readU32(), p=bufs.add(i*16+8).readPointer(); check(args[0].toString(),p,len,this.context);} }});
}
send({event:'auth_backtrace_ready'});
