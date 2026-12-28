"""Native login using the terminal's fresh hello/auth, then real-LZO signed 108.

This tests whether the stale v2_template auth is what leaves the native session
unable to trade. Sync template remains the profile's 1028-byte template.
"""
import base64
import hashlib
import hmac
import json
import re
import struct
import sys
import time

sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native

# Fresh terminal hello/auth (plaintext) from the captured XAUUSD terminal login.
hello_enc = auth_enc = None
for line in open(r'D:\Projects\bridge_analysis\native_test\frames_xauusd.log', encoding='utf-8'):
    try:
        obj = json.loads(line)
    except Exception:
        continue
    if obj.get('event') != 'SEND_FRAME':
        continue
    if obj.get('cmd') == 251 and obj.get('seq') == 0:
        hello_enc = bytes.fromhex(obj['payloadHex'])
    elif obj.get('cmd') == 252 and obj.get('seq') == 1:
        auth_enc = bytes.fromhex(obj['payloadHex'])
if hello_enc is None or auth_enc is None:
    raise SystemExit('terminal hello/auth not found')
hello_plain = mt5native.startup_decrypt(hello_enc)
auth_plain = mt5native.startup_decrypt(auth_enc)
print('fresh terminal hello/auth lengths', len(hello_plain), len(auth_plain))

profile = json.load(open(r'D:\Projects\Tongpin\bridge\native_mt5\native_profile_6416.json', encoding='utf-8'))
template = dict(profile['v2_template'])
template['hello_b64'] = base64.b64encode(hello_plain).decode('ascii')
template['auth_b64'] = base64.b64encode(auth_plain).decode('ascii')
# Keep the profile's 1028-byte sync template for the first test.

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
    if old_sig not in patched:
        raise SystemExit('terminal signature not literal in compressed envelope')
    patched[bytes(patched).find(old_sig):bytes(patched).find(old_sig) + 32] = sig
    if old_rid not in patched:
        raise SystemExit('terminal request_id not literal in compressed envelope')
    patched[bytes(patched).find(old_rid):bytes(patched).find(old_rid) + 4] = new_record[:4]
    if mt5native.decompress_payload(bytes(patched)) != new_plain:
        raise SystemExit('patched LZO does not decompress to expected payload')
    print('sending real-LZO fresh-auth 108', {'rid': new_rid, 'env_len': len(patched)})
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
