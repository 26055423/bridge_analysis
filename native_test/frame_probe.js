'use strict';
const MODULE_NAME = 'terminal64.exe';
function hexBytes(u8) { return Array.from(u8).map(b => b.toString(16).padStart(2, '0')).join(''); }
function hexAt(p, n) { try { return hexBytes(new Uint8Array(p.readByteArray(n))); } catch (e) { return 'ERR:' + e; } }
function safe(fn) { try { return fn(); } catch (e) { return 'ERR:' + e; } }
const mod = Process.enumerateModules().find(m => m.name.toLowerCase() === MODULE_NAME);
if (!mod) { send({event:'fatal', msg:'module not found'}); }
else {
  const base = mod.base;
  send({event:'init', base:base.toString(), size:mod.size.toString()});
  const sockBufs = {};
  function tryParse(sock, b) {
    let off = 0;
    while (b.u8.length - off >= 9) {
      const dv = new DataView(b.u8.buffer, b.u8.byteOffset + off, 9);
      const cmd = b.u8[off];
      const plen = dv.getInt32(1, true);
      const seq = dv.getUint16(5, true);
      const flags = dv.getUint16(7, true);
      if (cmd <= 0 || cmd > 255 || plen < 0 || plen > 1000000) break;
      if (b.u8.length - off < 9 + plen) break;
      const payload = b.u8.slice(off + 9, off + 9 + plen);
      send({event:'SEND_FRAME', sock, cmd, seq, flags, plen, payloadHex: hexBytes(payload)});
      off += 9 + plen;
    }
    if (off > 0) b.u8 = b.u8.slice(off);
    if (b.u8.length > 1000000) b.u8 = new Uint8Array(0);
  }
  function append(sock, u8) {
    let b = sockBufs[sock];
    if (!b) b = sockBufs[sock] = {u8: new Uint8Array(0)};
    const merged = new Uint8Array(b.u8.length + u8.length);
    merged.set(b.u8, 0); merged.set(u8, b.u8.length);
    b.u8 = merged;
    tryParse(sock, b);
  }
  function hookWinsock() {
    const ws2 = Process.findModuleByName('ws2_32.dll');
    if (!ws2) { send({event:'ws2_missing'}); return; }
    function exportAddr(name) {
      try { if (typeof ws2.findExportByName === 'function') return ws2.findExportByName(name); } catch (e) {}
      try { if (typeof ws2.getExportByName === 'function') return ws2.getExportByName(name); } catch (e) {}
      try { if (typeof Module.getExportByName === 'function') return Module.getExportByName('ws2_32.dll', name); } catch (e) {}
      return null;
    }
    const sendAddr = exportAddr('send');
    if (sendAddr) {
      Interceptor.attach(sendAddr, {
        onEnter(args) {
          const sock = args[0].toString();
          const p = args[1]; const len = args[2].toInt32();
          if (len <= 0 || len > 2000000) return;
          safe(() => append(sock, new Uint8Array(p.readByteArray(len))));
        }
      });
      send({event:'send_hooked', addr:sendAddr.toString()});
    } else send({event:'send_hook_missing'});
    const wsaAddr = exportAddr('WSASend');
    if (wsaAddr) {
      Interceptor.attach(wsaAddr, {
        onEnter(args) {
          const sock = args[0].toString();
          const bufs = args[1]; const count = args[2].toInt32();
          if (count <= 0 || count > 64) return;
          const parts = [];
          for (let i = 0; i < count; i++) {
            try {
              const len = bufs.add(i * 16).readU32();
              const p = bufs.add(i * 16 + 8).readPointer();
              if (len > 0 && len <= 2000000) parts.push(new Uint8Array(p.readByteArray(len)));
            } catch (e) {}
          }
          if (!parts.length) return;
          let total = 0; for (const p of parts) total += p.length;
          const merged = new Uint8Array(total); let off = 0;
          for (const p of parts) { merged.set(p, off); off += p.length; }
          safe(() => append(sock, merged));
        }
      });
      send({event:'wsasend_hooked', addr:wsaAddr.toString()});
    } else send({event:'wsasend_hook_missing'});
  }
  hookWinsock();
  Interceptor.attach(base.add(0xfa1520), {
    onEnter(args) {
      const ctx = this.context;
      this.buf = ctx.rcx; this.len = ctx.rdx.toInt32();
      this.isS252 = (this.len > 1000);
      this.isS251 = (this.len === 102);
      this.isSmall = (this.len === 128 || this.len === 268);
      if (this.isSmall) this.inHex = hexAt(this.buf, this.len);
    },
    onLeave(retval) {
      if (this.isS252) {
        send({event:'S252', tid:Process.getCurrentThreadId(), len:this.len,
              sessionKey:hexAt(this.buf.add(480),256), preF:hexAt(this.buf.add(788),128),
              s252Hex:hexAt(this.buf,this.len)});
      }
      if (this.isS251) {
        send({event:'S251', tid:Process.getCurrentThreadId(), len:this.len,
              s251Hex:hexAt(this.buf,102)});
      }
      if (this.isSmall) {
        send({event:'T_SMALL', tid:Process.getCurrentThreadId(), len:this.len,
              inHex:this.inHex, outHex:hexAt(this.buf,this.len)});
      }
    }
  });
  Interceptor.attach(base.add(0xfa1810), {
    onEnter(args) {
      const ctx = this.context;
      const buf = ctx.rcx, len = ctx.rdx.toInt32(), keyLen = ctx.r9.toInt32();
      this.tid = Process.getCurrentThreadId(); this.buf = buf; this.len = len;
      this.isKdf = (len === 128 && keyLen === 32);
      if (this.isKdf) send({event:'F_KDF_IN', tid:this.tid, buf:buf.toString(), len,
                            keyHex:hexAt(ctx.r8,32), preF:hexAt(buf,128)});
    },
    onLeave(retval) {
      if (this.isKdf) send({event:'F_KDF_OUT', tid:this.tid, R128:hexAt(this.buf,this.len)});
    }
  });
  Interceptor.attach(base.add(0xfa2040), {
    onEnter(args) {
      const ctx = this.context;
      const keyLen = ctx.rdx.toInt32(), msgLen = ctx.r9.toInt32();
      this.capture = (keyLen === 0x320 && msgLen === 0x20);
      this.out = safe(() => ctx.rsp.add(0x28).readPointer());
      this.tid = Process.getCurrentThreadId();
      if (this.capture) send({event:'HMAC_IN', tid:this.tid, keyLen, msgLen,
                              recordHex:hexAt(ctx.rcx,800), source32Hex:hexAt(ctx.r8,32),
                              outPtr:this.out ? this.out.toString() : null});
    },
    onLeave(retval) {
      if (this.capture) send({event:'HMAC_OUT', tid:this.tid, sigHex:this.out ? hexAt(this.out,32) : null});
    }
  });
  Interceptor.attach(base.add(0xfa16f0), {
    onEnter(args) {
      const ctx = this.context;
      this.buf = ctx.rcx; this.len = ctx.rdx.toInt32();
      this.isSmall = (this.len === 128 || this.len === 268);
      if (this.isSmall) this.inHex = hexAt(this.buf, this.len);
    },
    onLeave() {
      if (this.isSmall) {
        send({event:'T16_SMALL', tid:Process.getCurrentThreadId(), len:this.len,
              inHex:this.inHex, outHex:hexAt(this.buf,this.len)});
      }
    }
  });
  send({event:'frame_probe_ready'});
}
