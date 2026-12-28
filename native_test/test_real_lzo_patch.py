"""Test whether the native 108 rejection is due to LZO-store compression.

We take a terminal-valid AAPL Market-closed 108 plaintext/compressed envelope,
replace the signature with one computed with the native session's source32,
optionally replace the request_id, and send the patched real-LZO envelope
through the native session.
"""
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

plain = open(r'D:\Projects\bridge_analysis\native_test\terminal_aapl_108_0.bin', 'rb').read()
env = open(r'D:\Projects\bridge_analysis\native_test\terminal_aapl_108_0_enc.bin', 'rb').read()
if len(plain) != 838:
    raise SystemExit('unexpected terminal plaintext length')
record = plain[1:801]
old_sig = plain[-32:]
tlv = plain[801:806]
print('terminal record request', struct.unpack_from('<i', record, 0)[0],
      'record sig', old_sig.hex()[:16], 'env', len(env))
print('signature literal in env', old_sig in env)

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
profile = json.load(open(r'D:\Projects\Tongpin\bridge\native_mt5\native_profile_6416.json', encoding='utf-8'))
s = mt5native.MT5Session('116.62.120.28', 1950, int(cred['login']), cred['password'],
                         6416, 6416, 'MetaQuotes-Demo', profile['environment'], timeout=60.0)
s.v2_template = profile['v2_template']
try:
    s.login()
    print('login_ok', True, 'source32', s.trade_key.hex()[:16])
    new_rid = int(time.time() * 1000) % 2_000_000_000 or 1
    for use_new_rid in (True, False):
        new_record = bytearray(record)
        if use_new_rid:
            struct.pack_into('<i', new_record, 0, new_rid)
        new_record = bytes(new_record)
        sig = hmac.new(s.trade_key, new_record, hashlib.sha256).digest()
        new_plain = b'\x00' + new_record + tlv + sig
        patched = bytearray(env)
        # Patch literal bytes in the LZO stream. The signature is literal in this frame.
        if old_sig not in patched:
            print('signature not literal; cannot patch'); break
        sig_pos = bytes(patched).find(old_sig)
        patched[sig_pos:sig_pos + 32] = sig
        if use_new_rid:
            old_rid_bytes = record[:4]
            rid_pos = bytes(patched).find(old_rid_bytes)
            if rid_pos < 0:
                print('request_id not literal; skip new id'); continue
            patched[rid_pos:rid_pos + 4] = new_record[:4]
        try:
            decoded = mt5native.decompress_payload(bytes(patched))
        except Exception as exc:
            print('patched decompress failed', use_new_rid, exc); continue
        if decoded != new_plain:
            print('patched decompress mismatch', use_new_rid, len(decoded), len(new_plain)); continue
        rid = new_rid if use_new_rid else struct.unpack_from('<i', record, 0)[0]
        print('sending patched real-LZO 108', {'new_request_id': use_new_rid, 'rid': rid,
                                              'env_len': len(patched)})
        seq = s._take_sequence()
        s.sock.sendall(bytes([108]) + struct.pack('<iHH', len(patched), seq, mt5native.FINAL | mt5native.COMPRESSED) +
                       s.tx.encrypt(bytes(patched)))
        try:
            result = s.wait_trade_result(rid, timeout=30)
            print('trade_result', {k: result.get(k) for k in
                                   ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')})
            print('positions_after', len(s.state.get('positions', [])), 'orders_after', len(s.state.get('orders', [])))
            break
        except Exception as exc:
            print('send/wait failed', type(exc).__name__, str(exc)[:300])
            break
except Exception as exc:
    print('test_failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
