'use strict';
const MODULE_NAME = 'terminal64.exe';
const S1_PATH = 'D:\\Projects\\bridge_analysis\\native_test\\native_s1.bin';
function fileExists(path) {
  try { const f = new File(path, 'rb'); f.close(); return true; } catch (e) { return false; }
}
function readS1() {
  try {
    const f = new File(S1_PATH, 'rb');
    const bytes = new Uint8Array(f.readBytes(16));
    f.close();
    return bytes.length === 16 ? bytes : null;
  } catch (e) { return null; }
}
function waitForS1(timeoutMs) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (fileExists(S1_PATH)) return true;
    try { if (typeof Thread.sleep === 'function') Thread.sleep(0.05); } catch (e) {}
  }
  return fileExists(S1_PATH);
}
function hexAt(p, n) { try { return Array.from(new Uint8Array(p.readByteArray(n))).map(b=>b.toString(16).padStart(2,'0')).join(''); } catch(e) { return ''; } }
function hexBytes(u8) { return Array.from(u8).map(b=>b.toString(16).padStart(2,'0')).join(''); }
const mod = Process.enumerateModules().find(m => m.name.toLowerCase() === MODULE_NAME);
if (!mod) { send({event:'fatal', msg:'module not found'}); }
else {
  const base = mod.base;
  send({event:'init'});
  Interceptor.attach(base.add(0xfa1520), {
    onEnter(args) {
      this.buf = this.context.rcx; this.len = this.context.rdx.toInt32();
    },
    onLeave() {
      if (this.len !== 102) return;
      try {
        if (!waitForS1(10000)) { send({event:'S251_PATCH_FAIL', err:'native_s1 timeout'}); return; }
        const patch = readS1();
        if (!patch) { send({event:'S251_PATCH_FAIL', err:'bad native_s1'}); return; }
        this.buf.add(14).writeByteArray(patch);
        send({event:'S251_PATCHED', len:this.len, patch:hexBytes(patch)});
      } catch (e) { send({event:'S251_PATCH_FAIL', err:e.toString()}); }
    }
  });
  function checkAuthBuffer(sock, bufPtr, len, context) {
    if (len < 9) return;
    try {
      const cmd = bufPtr.readU8();
      if (cmd === 251) {
        const plen = bufPtr.add(1).readS32();
        if (plen === 128 && 9 + plen <= len) {
          send({event:'HELLO_FRAME', sock, plen, payloadHex:hexAt(bufPtr.add(9), plen)});
        }
        return;
      }
      if (cmd !== 252) return;
      const plen = bufPtr.add(1).readS32();
      if (plen < 0 || plen > 1000000 || 9 + plen > len) return;
      let bt = [];
      try { if (context) bt = Thread.backtrace(context, Backtracer.ACCURATE).slice(0,16).map(a => DebugSymbol.fromAddress(a).toString()); } catch (e) {}
      send({event:'AUTH_FRAME', sock, plen, payloadHex:hexAt(bufPtr.add(9), plen), bt});
    } catch (e) {}
  }
  const ws2 = Process.findModuleByName('ws2_32.dll');
  if (ws2) {
    function exportAddr(name) {
      try { if (typeof ws2.findExportByName === 'function') return ws2.findExportByName(name); } catch(e) {}
      try { if (typeof ws2.getExportByName === 'function') return ws2.getExportByName(name); } catch(e) {}
      try { if (typeof Module.getExportByName === 'function') return Module.getExportByName('ws2_32.dll', name); } catch(e) {}
      return null;
    }
    const sendAddr = exportAddr('send');
    if (sendAddr) Interceptor.attach(sendAddr, { onEnter(args) { try { checkAuthBuffer(args[0].toString(), args[1], args[2].toInt32(), this.context); } catch(e) {} } });
    const wsaAddr = exportAddr('WSASend');
    if (wsaAddr) Interceptor.attach(wsaAddr, { onEnter(args) { try {
      const bufs = args[1], count = args[2].toInt32();
      for (let i=0; i<count; i++) {
        const len = bufs.add(i*16).readU32();
        const p = bufs.add(i*16+8).readPointer();
        checkAuthBuffer(args[0].toString(), p, len, this.context);
      }
    } catch(e) {} } });
  }
  send({event:'ready'});
}
