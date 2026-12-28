'use strict';
const MODULE_NAME = 'terminal64.exe';
function hexAt(p, n) {
  try { return Array.from(new Uint8Array(p.readByteArray(n))).map(b=>b.toString(16).padStart(2,'0')).join(''); }
  catch (e) { return 'ERR:' + e.toString(); }
}
function safe(fn) { try { return fn(); } catch (e) { return 'ERR:' + e.toString(); } }
const mod = Process.enumerateModules().find(m => m.name.toLowerCase() === MODULE_NAME);
if (!mod) { send({event:'fatal', msg:'module not found'}); }
else {
  const base = mod.base, modEnd = base.add(mod.size);
  send({event:'init', base:base.toString(), size:mod.size.toString()});
  Interceptor.attach(base.add(0xfa2040), {
    onEnter(args) {
      const ctx = this.context;
      const key = ctx.rcx, keyLen = ctx.rdx.toInt32(), msg = ctx.r8, msgLen = ctx.r9.toInt32();
      let out = null;
      try { out = ctx.rsp.add(0x28).readPointer(); } catch (e) {}
      this.capture = (keyLen === 0x320 && msgLen === 0x20);
      this.out = out; this.tid = Process.getCurrentThreadId();
      if (this.capture) {
        const ret = this.returnAddress;
        send({event:'HMAC_IN', tid:this.tid, keyPtr:key.toString(), keyLen, msgPtr:msg.toString(), msgLen,
              outPtr:out ? out.toString() : null,
              ret:ret.toString(), retRva:ret.sub(base).toInt32(),
              keyHex:hexAt(key,800), msgHex:hexAt(msg,32),
              backtrace:safe(()=>Thread.backtrace(this.context, Backtracer.ACCURATE).map(a=>({addr:a.toString(), rva:a.sub(base).toInt32()})))});
      }
    },
    onLeave(retval) {
      if (this.capture) {
        send({event:'HMAC_OUT', tid:this.tid, outPtr:this.out ? this.out.toString() : null,
              sigHex:this.out ? hexAt(this.out,32) : null});
      }
    }
  });
  send({event:'hmac_hooked', addr:base.add(0xfa2040).toString()});
  Interceptor.attach(base.add(0xfa1810), {
    onEnter(args) {
      const ctx = this.context;
      const buf = ctx.rcx, len = ctx.rdx.toInt32(), keyLen = ctx.r9.toInt32();
      this.tid = Process.getCurrentThreadId(); this.buf = buf; this.len = len;
      this.isKdf = (len === 128 && keyLen === 32);
      if (this.isKdf) {
        send({event:'F_KDF_IN', tid:this.tid, buf:buf.toString(), len,
              keyHex:hexAt(ctx.r8,32), preF:hexAt(buf,128,128),
              ret:safe(()=>this.returnAddress.toString())});
      }
    },
    onLeave(retval) {
      if (this.isKdf) send({event:'F_KDF_OUT', tid:this.tid, R128:hexAt(this.buf,this.len,this.len)});
    }
  });
  Interceptor.attach(base.add(0xfa1f20), {
    onEnter(args) {
      const ctx = this.context;
      this.r8v = ctx.r8.toInt32(); this.outPtr = ctx.rdx;
      if (this.r8v === 32) send({event:'1F20_32', tid:Process.getCurrentThreadId(), out:ctx.rdx.toString(),
                                 ret:safe(()=>this.returnAddress.toString())});
    },
    onLeave(retval) {
      if (this.r8v === 32 && this.outPtr) send({event:'1F20_32_OUT', tid:Process.getCurrentThreadId(),
                                                 out:hexAt(this.outPtr,32)});
    }
  });
}
