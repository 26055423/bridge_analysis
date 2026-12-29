 'use strict';
const CLIENT_ID='52ec3978fac915737cad7a5e3e0b52ce';
function scan(tag){const hits=[];for(const r of Process.enumerateRanges({protection:'rw-',coalesce:true})){try{const m=Memory.scanSync(r.base,r.size,CLIENT_ID);for(const x of m)hits.push(x.address.toString());}catch(e){}}send({event:'CLIENTID_EARLY',tag,hits});}
[200,500,1000,1500,2000,3000].forEach(ms=>setTimeout(()=>{try{scan(ms+'ms');}catch(e){send({event:'SCAN_ERR',ms,err:e.toString()});}},ms));
send({event:'clientid_early_ready'});
