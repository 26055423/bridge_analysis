"""Send the terminal-valid 800B record template through a native session.

This isolates whether the corrected HMAC direction is enough or whether the
native record builder is missing fields populated by the terminal.
The source32 changes per login, so the HMAC is recomputed for this session.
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


def corrected_make_signed_trade_payload(record: bytes, trade_key: bytes) -> bytes:
    if len(record) != 800:
        raise ValueError('trade record must be exactly 800 bytes')
    sig = hmac.new(trade_key, record, hashlib.sha256).digest()
    return b'\x00' + record + bytes([85]) + struct.pack('<i', len(sig)) + sig


mt5native.make_signed_trade_payload = corrected_make_signed_trade_payload

# Terminal-valid record captured from the isolated terminal.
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
if cred is None:
    raise SystemExit('credential block not found')
profile = json.load(open(r'D:\Projects\Tongpin\bridge\native_mt5\native_profile_6416.json', encoding='utf-8'))
s = mt5native.MT5Session(
    '194.164.179.214', 443, int(cred['login']), cred['password'],
    6416, 6416, 'MetaQuotes-Demo', profile['environment'], timeout=60.0,
)
s.v2_template = profile['v2_template']
try:
    s.login()
    print('login_ok', True)
    record = bytearray(terminal_record)
    rid = int(time.time() * 1000) % 2_000_000_000 or 1
    struct.pack_into('<i', record, 0, rid)
    print('template_request_id', rid, 'symbol', record[288:320].decode('utf-16le', errors='replace').rstrip('\x00'))
    s.send_trade(bytes(record))
    result = s.wait_trade_result(rid, timeout=30)
    print('trade_result', {k: result.get(k) for k in
                           ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')})
    print('positions_after', len(s.state['positions']), 'orders_after', len(s.state['orders']))
except Exception as exc:
    print('test_failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
