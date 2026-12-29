 'use strict';
function hookMod(modName, names) {
  const mod = Process.findModuleByName(modName);
  if (!mod) { send({event:'CRYPTO_NO_MOD', mod:modName}); return; }
  for (const name of names) {
    let addr = null;
    try { addr = mod.findExportByName(name); } catch (e) {}
    if (!addr) continue;
    Interceptor.attach(addr, {
      onEnter(args) {
        try {
          let bt = [];
          try { bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0,6).map(x => DebugSymbol.fromAddress(x).toString()); } catch (e) {}
          send({event:'CRYPTO_CALL', api:modName + '!' + name, tid:Process.getCurrentThreadId(), bt});
        } catch (e) { send({event:'CRYPTO_HOOK_ERR', err:e.toString()}); }
      }
    });
    send({event:'CRYPTO_HOOKED', api:modName + '!' + name, addr:addr.toString()});
  }
}
hookMod('bcrypt.dll', ['BCryptSignHash','BCryptVerifySignature','BCryptImportKeyPair','BCryptGenerateSymmetricKey','BCryptEncrypt','BCryptDecrypt']);
hookMod('ncrypt.dll', ['NCryptSignHash','NCryptVerifySignature']);
hookMod('advapi32.dll', ['CryptSignHashW','CryptSignHashA','CryptVerifySignatureW','CryptEncrypt','CryptDecrypt']);
send({event:'crypto_probe_ready'});
