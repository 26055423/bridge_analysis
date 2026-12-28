"""Native login with terminal-fresh hello/auth/sync (722-byte sync), then real-LZO 108.

The auth test alone did not change the server-close result. This test also uses
the terminal's current 722-byte command-12 sync request instead of the stale
1028-byte profile sync. The in-memory login method is adjusted only to accept
the 722-byte template; Tongpin is not modified.
"""
import base64
import hashlib
import hmac
import inspect
import json
import re
import struct
import sys
import time

sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native

# Capture terminal hello/auth/sync plaintext from the XAUUSD terminal session.
s252 = None
hello_enc = auth_enc = sync_enc = None
for line in open(r'D:\Projects\bridge_analysis\native_test\frames_xauusd.log', encoding='utf-8'):
    try:
        obj = json.loads(line)
    except Exception:
        continue
    if obj.get('event') == 'S252':
        s252 = obj
    elif obj.get('event') == 'SEND_FRAME':
        if obj.get('cmd') == 251 and obj.get('seq') == 0:
            hello_enc = bytes.fromhex(obj['payloadHex'])
        elif obj.get('cmd') == 252 and obj.get('seq') == 1:
            auth_enc = bytes.fromhex(obj['payloadHex'])
        elif obj.get('cmd') == 12 and obj.get('seq') == 2:
            sync_enc = bytes.fromhex(obj['payloadHex'])
if not s252 or not hello_enc or not auth_enc or not sync_enc:
    raise SystemExit('terminal template frames not found')
hello_plain = mt5native.startup_decrypt(hello_enc)
auth_plain = mt5native.startup_decrypt(auth_enc)
sync_plain = mt5native.SessionCipher(bytes.fromhex(s252['sessionKey'])).decrypt(sync_enc)
print('fresh terminal template lengths', len(hello_plain), len(auth_plain), len(sync_plain))
open(r'D:\Projects\bridge_analysis\native_test\terminal_xauusd_sync.bin', 'wb').write(sync_plain)

profile = json.load(open(r'D:\Projects\Tongpin\bridge\native_mt5\native_profile_6416.json', encoding='utf-8'))
template = dict(profile['v2_template'])
template['hello_b64'] = base64.b64encode(hello_plain).decode('ascii')
template['auth_b64'] = base64.b64encode(auth_plain).decode('ascii')
template['sync_b64'] = base64.b64encode(sync_plain).decode('ascii')

# In-memory only: allow the terminal's 722-byte sync template instead of 1028.
src = inspect.getsource(mt5native.MT5Session._login_v2)
src = src.replace('len(sync) != 1028', 'len(sync) != 722')
import textwrap
src = textwrap.dedent(src)
ns = dict(mt5native.__dict__)
exec(src, ns)
mt5native.MT5Session._login_v2 = ns['_login_v2']

plain = open(r'D:\Projects\bridge_analysis\native_test\terminal_aapl_108_0.bin', 'rb').read()
env = open(r'D:\Projects\bridge_analysis\native_test\terminal_aapl_108_0_enc.bin', 'rb').read()
record = plain[1:801]
old_sig = plain[-32:]
tlv = plain[801:806]
old_rid = record[:4]

text = open(r'D:\Projects\bridge_analysis\pw.txt', encoding='utf-8', errors='replace').read()
cred = None
for block in re.split(r'\n\s*\n', text):
    d = {}
    for line in block.splitlines():
        if ':' in line:
            k, v = line.split(':', 1)
            d[k.strip().lower()] = v.strip()
    if d.get('login') == '10014273545':
        cred = d
        break
s = mt5native.MT5Session('116.62.120.28', 1950, int(cred['login']), cred['password'],
                         6416, 6416, 'MetaQuotes-Demo', profile['environment'], timeout=60.0)
s.v2_template = template
try:
    s.login()
    print('login_ok', True, 'source32', s.trade_key.hex()[:16])
    new_rid = int(time.time() * 1000) % 2_000_000_000 or 1
    new_record = bytearray(record)
    struct.pack_into('<i', new_record, 0, new_rid)
    new_record = bytes(new_record)
    sig = hmac.new(s.trade_key, new_record, hashlib.sha256).digest()
    new_plain = b'\x00' + new_record + tlv + sig
    patched = bytearray(env)
    sig_pos = bytes(patched).find(old_sig)
    if sig_pos < 0:
        raise SystemExit('signature not literal')
    patched[sig_pos:sig_pos + 32] = sig
    rid_pos = bytes(patched).find(old_rid)
    if rid_pos < 0:
        raise SystemExit('request_id not literal')
    patched[rid_pos:rid_pos + 4] = new_record[:4]
    if mt5native.decompress_payload(bytes(patched)) != new_plain:
        raise SystemExit('patched LZO mismatch')
    print('sending real-LZO fresh-template 108', {'rid': new_rid, 'env_len': len(patched)})
    seq = s._take_sequence()
    s.sock.sendall(bytes([108]) + struct.pack('<iHH', len(patched), seq, mt5native.FINAL | mt5native.COMPRESSED) +
                   s.tx.encrypt(bytes(patched)))
    result = s.wait_trade_result(new_rid, timeout=30)
    print('trade_result', {k: result.get(k) for k in
                           ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')})
    print('positions_after', len(s.state.get('positions', [])), 'orders_after', len(s.state.get('orders', [])))
except Exception as exc:
    print('test_failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
