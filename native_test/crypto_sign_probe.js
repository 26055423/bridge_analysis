 'use strict';
function hookSigns(modName, names) {
  const mod = Process.findModuleByName(modName);
  if (!mod) { send({event:'SIGN_NO_MOD', mod:modName}); return; }
  for (const name of names) {
    let addr = null;
    try { addr = mod.findExportByName(name); } catch (e) {}
    if (!addr) continue;
    Interceptor.attach(addr, {
      onEnter(args) {
        try {
          let bt = [];
          try { bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0,8).map(x => DebugSymbol.fromAddress(x).toString()); } catch (e) {}
          send({event:'SIGN_CALL', api:modName + '!' + name, tid:Process.getCurrentThreadId(), bt});
        } catch (e) {}
      }
    });
    send({event:'SIGN_HOOKED', api:modName + '!' + name, addr:addr.toString()});
  }
}
hookSigns('bcrypt.dll', ['BCryptSignHash']);
hookSigns('ncrypt.dll', ['NCryptSignHash']);
hookSigns('advapi32.dll', ['CryptSignHashW','CryptSignHashA','CryptSignMessage','CryptSignMessageWithKey']);
send({event:'sign_probe_ready'});
