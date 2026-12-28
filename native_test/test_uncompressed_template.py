"""Same terminal-valid record, corrected HMAC, but send cmd108 uncompressed."""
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


def corrected_make_signed_trade_payload(record: bytes, trade_key: bytes) -> bytes:
    sig = hmac.new(trade_key, record, hashlib.sha256).digest()
    return b'\x00' + record + bytes([85]) + struct.pack('<i', len(sig)) + sig


mt5native.make_signed_trade_payload = corrected_make_signed_trade_payload

terminal_record = None
for line in open(r'D:\Projects\bridge_analysis\native_test\hmac_probe.log', encoding='utf-8'):
    try:
        obj = json.loads(line)
    except Exception:
        continue
    if obj.get('event') == 'HMAC_IN':
        terminal_record = bytes.fromhex(obj['keyHex'])
        break
if terminal_record is None or len(terminal_record) != 800:
    raise SystemExit('terminal record not found')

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
s = mt5native.MT5Session('194.164.179.214', 443, int(cred['login']), cred['password'],
                         6416, 6416, 'MetaQuotes-Demo', profile['environment'], timeout=60.0)
s.v2_template = profile['v2_template']
try:
    s.login()
    print('login_ok', True)
    record = bytearray(terminal_record)
    rid = int(time.time() * 1000) % 2_000_000_000 or 1
    struct.pack_into('<i', record, 0, rid)
    signed = mt5native.make_signed_trade_payload(bytes(record), s.trade_key)
    print('sending_uncompressed_108', {'signed_len': len(signed), 'request_id': rid})
    seq = s.send_request(108, signed)
    print('sent', seq)
    result = s.wait_trade_result(rid, timeout=30)
    print('trade_result', {k: result.get(k) for k in
                           ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')})
except Exception as exc:
    print('test_failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
