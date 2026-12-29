'use strict';
const TARGET_IP = '116.62.120.28';
const TARGET_PORT = 2050;
const PROXY_PORT = 19600;
function hookConnect(name) {
  const ws2 = Process.findModuleByName('ws2_32.dll');
  if (!ws2) { send({event:'redirect_no_ws2'}); return; }
  let addr = null;
  try { if (typeof ws2.findExportByName === 'function') addr = ws2.findExportByName(name); } catch (e) {}
  try { if (!addr && typeof ws2.getExportByName === 'function') addr = ws2.getExportByName(name); } catch (e) {}
  try { if (!addr && typeof Module.getExportByName === 'function') addr = Module.getExportByName('ws2_32.dll', name); } catch (e) {}
  if (!addr) return;
  Interceptor.attach(addr, {
    onEnter(args) {
      try {
        const sa = args[1];
        const len = args[2].toInt32();
        if (len < 16 || sa.readU8() !== 2) return;
        const pb = new Uint8Array(sa.add(2).readByteArray(2));
        const port = pb[0] * 256 + pb[1];
        const ipb = new Uint8Array(sa.add(4).readByteArray(4));
        const ip = ipb.join('.');
        if (port === TARGET_PORT) {
          sa.add(2).writeByteArray([Math.floor(PROXY_PORT / 256), PROXY_PORT % 256]);
          sa.add(4).writeByteArray([127, 0, 0, 1]);
          send({event:'CONNECT_REDIRECT', ip, port, to_port: PROXY_PORT});
        } else if (port === 443) {
          // Force the probe terminal to fall back from build-6418 443 access points to AS1 1950.
          sa.add(2).writeByteArray([0, 1]);
          sa.add(4).writeByteArray([127, 0, 0, 1]);
          send({event:'CONNECT_BLOCK443', ip, port});
        }
      } catch (e) { send({event:'CONNECT_HOOK_ERROR', err:e.toString()}); }
    }
  });
  send({event:'connect_hooked', name, addr:addr.toString()});
}
function hookConnectExFromWSAIoctl() {
  const ws2 = Process.findModuleByName('ws2_32.dll');
  if (!ws2) return;
  let wsa = null;
  try { wsa = ws2.findExportByName('WSAIoctl'); } catch (e) {}
  if (!wsa) return;
  let installed = {};
  Interceptor.attach(wsa, {
    onEnter(args) {
      try {
        this.code = args[1].toUInt32();
        this.inBuf = args[2]; this.inLen = args[3].toInt32();
        this.out = args[4]; this.outLen = args[5].toInt32();
        this.guid = '';
        if (this.code === 0xC8000006 && this.inBuf && this.inLen >= 16) {
          this.guid = Array.from(new Uint8Array(this.inBuf.readByteArray(16))).map(x => x.toString(16).padStart(2, '0')).join('');
        }
      } catch (e) {}
    },
    onLeave(retval) {
      try {
        if (this.code === 0xC8000006 || (this.code >>> 24) === 0xC8) {
          send({event:'WSAIOCTL', code: '0x' + (this.code >>> 0).toString(16), ret: retval.toInt32()});
        }
        if (retval.toInt32() === 0 && this.code === 0xC8000006 && this.out && this.outLen >= 8) {
          const fn = this.out.readPointer();
          let guid = this.guid || '';
          try {
            if (!guid && this.inBuf && this.inLen >= 16) {
              guid = Array.from(new Uint8Array(this.inBuf.readByteArray(16))).map(x => x.toString(16).padStart(2, '0')).join('');
            }
          } catch (e) {}
          send({event:'EXT_PTR', guid, ptr: fn.toString()});
          // WSAID_CONNECTEX = {25a20711-7975-42a7-a2cf-d7c6e2f3e7b2}
          // WSAID_CONNECTEX = {25a207b9-ddf3-4660-8ee9-76e58c74063e}
          if (guid === 'b907a225f3dd60468ee976e58c74063e' && !installed[fn.toString()]) {
            installed[fn.toString()] = true;
            send({event:'CONNECTEX_PTR', ptr: fn.toString()});
            Interceptor.attach(fn, {
              onEnter(args) {
                try {
                  const sa = args[1]; const len = args[2].toInt32();
                  if (len < 16 || sa.readU8() !== 2) return;
                  const pb = new Uint8Array(sa.add(2).readByteArray(2));
                  const port = pb[0] * 256 + pb[1];
                  const ipb = new Uint8Array(sa.add(4).readByteArray(4));
                  const ip = ipb.join('.');
                  if (port === TARGET_PORT) {
                    sa.add(2).writeByteArray([Math.floor(PROXY_PORT / 256), PROXY_PORT % 256]);
                    sa.add(4).writeByteArray([127, 0, 0, 1]);
                    send({event:'CONNECTEX_REDIRECT', ip, port});
                  } else if (port === 443) {
                    sa.add(2).writeByteArray([0, 1]);
                    sa.add(4).writeByteArray([127, 0, 0, 1]);
                    send({event:'CONNECTEX_BLOCK443', ip, port});
                  } else {
                    send({event:'CONNECTEX', ip, port});
                  }
                } catch (e) { send({event:'CONNECTEX_HOOK_ERROR', err:e.toString()}); }
              }
            });
          }
        }
      } catch (e) { send({event:'WSAIOCTL_HOOK_ERROR', err:e.toString()}); }
    }
  });
  send({event:'wsaiotl_hooked'});
}
function hookConnectByList() {
  const ws2 = Process.findModuleByName('ws2_32.dll');
  if (!ws2) return;
  let addr = null;
  try { addr = ws2.findExportByName('WSAConnectByList'); } catch (e) {}
  if (!addr) return;
  Interceptor.attach(addr, {
    onEnter(args) {
      const list = args[1];
      if (!list) return;
      const count = list.readInt();
      const ev = {event:'CONNECT_BY_LIST', count};
      const addrs = [];
      for (let i = 0; i < count && i < 8; i++) {
        try {
          const item = list.add(8 + i * 16);
          const sa = item.readPointer();
          const len = item.add(8).readInt();
          if (len < 2) continue;
          const fam = sa.readU8();
          if (fam === 2 && len >= 16) {
            const pb = new Uint8Array(sa.add(2).readByteArray(2));
            const port = pb[0] * 256 + pb[1];
            const ipb = new Uint8Array(sa.add(4).readByteArray(4));
            const ip = ipb.join('.');
            addrs.push(ip + ':' + port);
            if (port === TARGET_PORT) {
              sa.add(2).writeByteArray([Math.floor(PROXY_PORT / 256), PROXY_PORT % 256]);
              sa.add(4).writeByteArray([127, 0, 0, 1]);
            } else if (port === 443) {
              sa.add(2).writeByteArray([0, 1]);
              sa.add(4).writeByteArray([127, 0, 0, 1]);
            }
          } else {
            addrs.push('fam' + fam + ':len' + len);
          }
        } catch (e) { addrs.push('err:' + e.toString()); }
      }
      ev.addrs = addrs;
      send(ev);
    }
  });
  send({event:'connect_by_list_hooked', addr:addr.toString()});
}
function hookConnectByName() {
  const ws2 = Process.findModuleByName('ws2_32.dll');
  if (!ws2) return;
  for (const nm of ['WSAConnectByNameW', 'WSAConnectByNameA']) {
    let addr = null;
    try { addr = ws2.findExportByName(nm); } catch (e) {}
    if (!addr) continue;
    Interceptor.attach(addr, {
      onEnter(args) {
        try {
          const node = nm.endsWith('W') ? args[1].readUtf16String() : args[1].readAnsiString();
          const service = nm.endsWith('W') ? args[2].readUtf16String() : args[2].readAnsiString();
          send({event:'CONNECT_BY_NAME', api:nm, node, service});
        } catch (e) { send({event:'CONNECT_BY_NAME_ERROR', err:e.toString()}); }
      }
    });
    send({event:'connect_by_name_hooked', name:nm, addr:addr.toString()});
  }
}
hookConnect('connect');
hookConnect('WSAConnect');
hookConnectExFromWSAIoctl();
hookConnectByList();
hookConnectByName();
send({event:'redirect_ready'});
