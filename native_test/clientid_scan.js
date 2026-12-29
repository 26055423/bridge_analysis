 'use strict';
const CLIENT_ID = '52ec3978fac915737cad7a5e3e0b52ce';
function scan(tag) {
  const hits = [];
  const ranges = Process.enumerateRanges({protection:'rw-', coalesce:true});
  for (const r of ranges) {
    try {
      const m = Memory.scanSync(r.base, r.size, CLIENT_ID);
      for (const x of m) hits.push({addr:x.address.toString(), rbase:r.base.toString(), rsize:r.size, prot:r.protection, file:(r.file&&r.file.path)||null});
    } catch (e) {}
  }
  send({event:'CLIENTID_SCAN', tag, hitCount:hits.length, hits});
}
setTimeout(()=>{ try{ scan('t=3s'); }catch(e){ send({event:'SCAN_ERR',err:e.toString()}); } }, 3000);
setTimeout(()=>{ try{ scan('t=8s'); }catch(e){ send({event:'SCAN_ERR',err:e.toString()}); } }, 8000);
send({event:'clientid_scan_ready'});
