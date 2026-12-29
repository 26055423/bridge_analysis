 'use strict';
const base=Process.findModuleByName('terminal64.exe').base;
function hexAt(p,n){let a=[];try{const b=new Uint8Array(p.readByteArray(n));for(let i=0;i<b.length;i++)a.push(('0'+b[i].toString(16)).slice(-2));}catch(e){}return a.join('');}
Interceptor.attach(base.add(0xfa1f20),{
 onEnter(args){this.ctx=this.context.rcx;this.out=this.context.rdx;},
 onLeave(){try{let bt=[];try{bt=Thread.backtrace(this.context,Backtracer.ACCURATE).slice(0,14).map(a=>DebugSymbol.fromAddress(a).toString());}catch(e){}send({event:'SHA_FINAL',out:hexAt(this.out,32),bt});}catch(e){}}
});
send({event:'sha_final_probe_ready',base:base.toString()});
