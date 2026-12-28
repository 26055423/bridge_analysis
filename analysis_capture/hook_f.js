'use strict';

const MODULE_NAME = 'terminal64.exe';
function hexAt(ptr, len, cap) {
  try {
    if (ptr.isNull() || len <= 0) return '';
    const n = Math.min(len, cap);
    return Array.from(new Uint8Array(ptr.readByteArray(n)))
      .map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (e) {
    return 'ERR:' + e.toString();
  }
}
function safe(fn) { try { return fn(); } catch (e) { return 'ERR:' + e.toString(); } }

const mod = Process.enumerateModules().find(m => m.name.toLowerCase() === MODULE_NAME);
if (!mod) {
  send({event: 'fatal', msg: 'module not found'});
} else {
  const base = mod.base;
  send({event: 'init', base: base.toString(), module: mod.name, size: mod.size.toString()});

  const sessionPtrs = new Set();
  const dumped = new Set();

  function dumpCode(tag, retPtr, before, after) {
    if (!retPtr || retPtr.isNull()) return;
    const key = tag + ':' + retPtr.toString();
    if (dumped.has(key)) return;
    dumped.add(key);
    const r = Process.findRangeByAddress(retPtr);
    if (!r) { send({event:'CODEDUMP_FAIL', tag, ret:retPtr.toString(), reason:'no range'}); return; }
    let start = retPtr.sub(before);
    if (start.compare(r.base) < 0) start = r.base;
    const size = Math.min(before + after, r.base.add(r.size).sub(start).toInt32());
    try {
      const data = start.readByteArray(size);
      send({event:'CODEDUMP', tag, ret:retPtr.toString(), start:start.toString(), size, prot:r.protection}, data);
    } catch (e) {
      send({event:'CODEDUMP_FAIL', tag, ret:retPtr.toString(), err:e.toString()});
    }
  }

  Interceptor.attach(base.add(0xfa1810), {
    onEnter(args) {
      const ctx = this.context;
      const buf = ctx.rcx;
      const len = ctx.rdx.toInt32();
      const key = ctx.r8;
      const keyLen = ctx.r9.toInt32();
      const tid = Process.getCurrentThreadId();
      this.tid = tid; this.buf = buf; this.len = len; this.key = key; this.keyLen = keyLen;
      this.isKdf = (len === 128 && keyLen === 32);
      this.isHandshake = (len > 400 && (keyLen === 0 || keyLen === 16));
      this.isSessionKey = (keyLen === 256);
      if (this.isKdf) {
        send({event: 'F_KDF_IN', tid, buf: buf.toString(), len, key: key.toString(), keyLen,
              keyHex: hexAt(key, 32, 32), preF: hexAt(buf, 128, 128),
              ret: safe(() => this.returnAddress.toString())});
        dumpCode('KDF_F', this.returnAddress, 0x5000, 0x2000);
      } else if (this.isHandshake) {
        send({event: 'F_LARGE_IN', tid, buf: buf.toString(), len, key: key.toString(), keyLen,
              keyHex: hexAt(key, keyLen, 32), bufHex: hexAt(buf, 32, 32),
              ret: safe(() => this.returnAddress.toString())});
      } else if (this.isSessionKey) {
        const kptr = key.toString();
        if (!sessionPtrs.has(kptr)) {
          sessionPtrs.add(kptr);
          send({event: 'SESSION_KEY', tid, len, keyLen, keyPtr: kptr,
                keyHex: hexAt(key, 256, 256), bufHex: hexAt(buf, 32, 32),
                ret: safe(() => this.returnAddress.toString())});
        }
      }
    },
    onLeave(retval) {
      if (this.isKdf) {
        send({event: 'F_KDF_OUT', tid: this.tid, len: this.len,
              R128: hexAt(this.buf, this.len, this.len)});
      } else if (this.isHandshake) {
        send({event: 'F_LARGE_OUT', tid: this.tid, len: this.len,
              plain: hexAt(this.buf, this.len, Math.min(this.len, 4096))});
      }
    }
  });
  send({event: 'fhooked', addr: base.add(0xfa1810).toString()});

  Interceptor.attach(base.add(0xfa1f20), {
    onEnter(args) {
      const ctx = this.context;
      const r8v = ctx.r8.toInt32();
      const r9v = ctx.r9.toInt32();
      const ctxPtr = ctx.rcx;
      const outPtr = ctx.rdx;
      this.r8v = r8v; this.r9v = r9v; this.outPtr = outPtr;
      let msgHex = '';
      let idx = -1;
      if (r8v === 4 || r8v === 16 || r8v === 32) {
        idx = safe(() => ctxPtr.add(0x28).readU32());
        msgHex = hexAt(ctxPtr.add(0x2c), 64, 64);
      }
      const ret = safe(() => this.returnAddress);
      send({event: '1F20', tid: Process.getCurrentThreadId(),
            ctx: ctxPtr.toString(), out: outPtr.toString(), r8: r8v, r9: r9v,
            msgIdx: idx, msgHex, ret: ret ? ret.toString() : 'null'});
      if (ret && ret !== 'ERR') {
        // Dump the caller's code once per call-site. The KDF glue is unpacked at runtime.
        dumpCode('1F20_' + r8v, ret, 0x3000, 0x1000);
      }
    },
    onLeave(retval) {
      if (this.r8v === 16 || this.r8v === 32) {
        send({event: '1F20_OUT', tid: Process.getCurrentThreadId(), r8: this.r8v,
              out: hexAt(this.outPtr, 32, 32)});
      }
    }
  });
  send({event: 'hooked1f20', addr: base.add(0xfa1f20).toString()});
}
