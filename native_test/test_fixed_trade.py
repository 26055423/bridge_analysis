"""Verify the cmd108 HMAC orientation without modifying the Tongpin tree.

The terminal capture in native_test/hmac_probe.log shows:
    signature = HMAC-SHA256(key=32-byte source32, msg=800-byte record)
not the opposite direction.  This script monkey-patches only the in-process
builder and sends a market-closed AAPL order to get a server TradeResult.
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
    print(json.dumps(s.summary(), ensure_ascii=False))
    sym = s.find_symbol('AAPL')
    if sym is None:
        raise SystemExit('AAPL not found')
    rid = int(time.time() * 1000) % 2_000_000_000 or 1
    rec = mt5native.build_trade_record(
        request_id=rid,
        login=s.login_id,
        trade_type=sym['execution_mode'] + 1,
        symbol=sym['name'],
        digits=sym['digits'],
        volume_units=sym['volume_min'],
        order_type=0,
        fill_policy=0,
        price=0.0,
        comment='bridge-analysis-hmac-orientation-test',
    )
    print('sending_corrected_108', {'symbol': sym['name'], 'volume_units': sym['volume_min'],
                                    'trade_type': sym['execution_mode'] + 1})
    s.send_trade(rec)
    result = s.wait_trade_result(rid, timeout=30)
    print('trade_result', {k: result.get(k) for k in
                           ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')})
    print('positions_after', len(s.state['positions']), 'orders_after', len(s.state['orders']))
except Exception as exc:
    print('test_failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
