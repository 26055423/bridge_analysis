'use strict';
const MODULE_NAME = 'terminal64.exe';
function hexAt(ptr, len, cap) {
  try {
    if (ptr.isNull() || len <= 0) return '';
    const n = Math.min(len, cap);
    return Array.from(new Uint8Array(ptr.readByteArray(n)))
      .map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (e) { return 'ERR:' + e.toString(); }
}
function safe(fn) { try { return fn(); } catch (e) { return 'ERR:' + e.toString(); } }

const mod = Process.enumerateModules().find(m => m.name.toLowerCase() === MODULE_NAME);
if (!mod) {
  send({event: 'fatal', msg: 'module not found'});
} else {
  const base = mod.base;
  send({event: 'init', base: base.toString(), module: mod.name, size: mod.size.toString()});

  let armed = null;          // {tid, addr, ids:[...]}
  let handlerInstalled = false;
  let otherExc = 0;
  const sessionPtrs = new Set();

  function unsetAll(th, ids) {
    for (const id of ids) {
      try { th.unsetHardwareWatchpoint(id); } catch (e) {}
    }
  }

  function installHandler() {
    if (handlerInstalled) return;
    handlerInstalled = true;
    Process.setExceptionHandler(function(details) {
      const tid = Process.getCurrentThreadId();
      if (!armed || armed.tid !== tid) return false;
      let dr6 = -1;
      try { dr6 = details.nativeContext.add(0x68).readU64().toNumber(); } catch (e) {}
      const type = details.type;
      if ((type === 'single-step' || type === 'breakpoint') && (dr6 & 0xf) !== 0) {
        const pc = details.context ? details.context.pc : null;
        const rec = {
          event: 'WATCH_HIT', tid, type, dr6,
          pc: pc ? pc.toString() : null,
          addr: armed.addr.toString(),
          mem: hexAt(armed.addr, 32, 32),
          regs: {}
        };
        if (details.context) {
          for (const r of ['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15']) {
            try { rec.regs[r] = details.context[r] ? details.context[r].toString() : null; } catch (e) {}
          }
        }
        send(rec);
        const th = Process.findThreadById(tid);
        if (th) unsetAll(th, armed.ids);
        armed = null;
        return true;
      }
      if (otherExc < 12) {
        otherExc++;
        send({event: 'EXC_OTHER', tid, type: details.type,
              pc: details.context ? details.context.pc.toString() : null,
              dr6, addr: details.memory ? details.memory.address.toString() : null});
      }
      return false;
    });
  }

  function armAt(addr, tid, tag) {
    if (armed) return;
    installHandler();
    const th = Process.findThreadById(tid);
    if (!th) { send({event:'ARM_FAIL', tag, tid, reason:'no thread'}); return; }
    const ids = [0,1,2,3];
    for (let i=0;i<4;i++) {
      try {
        th.setHardwareWatchpoint(i, addr.add(i*8), 8, 'w');
      } catch (e) {
        send({event:'ARM_FAIL', tag, tid, id:i, err:e.toString()});
        unsetAll(th, ids.slice(0,i));
        return;
      }
    }
    armed = {tid, addr, ids, tag};
    send({event:'ARMED', tag, tid, addr:addr.toString(), before:hexAt(addr, 64, 64)});
  }

  Interceptor.attach(base.add(0xfa1810), {
    onEnter(args) {
      const ctx = this.context;
      const buf = ctx.rcx, len = ctx.rdx.toInt32(), key = ctx.r8, keyLen = ctx.r9.toInt32();
      const tid = Process.getCurrentThreadId();
      this.tid = tid; this.buf = buf; this.len = len; this.key = key; this.keyLen = keyLen;
      this.isKdf = (len === 128 && keyLen === 32);
      this.isHandshake = (len > 400 && (keyLen === 0 || keyLen === 16));
      this.isSessionKey = (keyLen === 256);
      if (this.isKdf) {
        send({event:'F_KDF_IN', tid, buf:buf.toString(), len, key:key.toString(), keyLen,
              keyHex:hexAt(key,32,32), preF:hexAt(buf,128,128),
              ret:safe(()=>this.returnAddress.toString())});
      } else if (this.isHandshake) {
        send({event:'F_LARGE_IN', tid, buf:buf.toString(), len, keyLen,
              keyHex:hexAt(key,keyLen,32), bufHex:hexAt(buf,32,32),
              ret:safe(()=>this.returnAddress.toString())});
      } else if (this.isSessionKey) {
        const kptr = key.toString();
        if (!sessionPtrs.has(kptr)) {
          sessionPtrs.add(kptr);
          send({event:'SESSION_KEY', tid, len, keyLen, keyPtr:kptr, keyHex:hexAt(key,256,256)});
        }
      }
    },
    onLeave(retval) {
      if (this.isKdf) send({event:'F_KDF_OUT', tid:this.tid, R128:hexAt(this.buf,this.len,this.len)});
      else if (this.isHandshake) send({event:'F_LARGE_OUT', tid:this.tid, len:this.len,
              plain:hexAt(this.buf,this.len,Math.min(this.len,4096))});
    }
  });
  send({event:'fhooked', addr:base.add(0xfa1810).toString()});

  Interceptor.attach(base.add(0xfa1f20), {
    onEnter(args) {
      const ctx = this.context;
      const r8v = ctx.r8.toInt32();
      const r9v = ctx.r9.toInt32();
      const ctxPtr = ctx.rcx;
      const outPtr = ctx.rdx;
      const tid = Process.getCurrentThreadId();
      this.r8v = r8v; this.r9v = r9v; this.outPtr = outPtr;
      send({event:'1F20', tid, ctx:ctxPtr.toString(), out:outPtr.toString(), r8:r8v, r9:r9v,
            ret:safe(()=>this.returnAddress.toString())});
      if (r8v === 4) {
        // #1 of the KDF: the staging array is normally #1-ctx + 0x820.
        const stage = ctxPtr.add(0x820);
        send({event:'STAGE_AT_1', tid, stage:stage.toString(), mem:hexAt(stage, 128, 128)});
        // Do not arm a second time; if a different thread hits #1, keep the first arm.
        if (!armed) armAt(stage, tid, '1F20_4');
      }
      if (armed && armed.tid === tid) {
        send({event:'STAGE_NOW', tid, r8:r8v, mem:hexAt(armed.addr, 128, 128)});
      }
    },
    onLeave(retval) {
      if (this.r8v === 16 || this.r8v === 32) {
        send({event:'1F20_OUT', tid:Process.getCurrentThreadId(), r8:this.r8v,
              out:hexAt(this.outPtr,32,32)});
      }
    }
  });
  send({event:'hooked1f20', addr:base.add(0xfa1f20).toString()});
}
