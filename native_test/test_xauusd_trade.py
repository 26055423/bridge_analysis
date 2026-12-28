"""Try XAUUSD on the build-6416 access point with corrected HMAC.

The 194.164.179.214:443 endpoint now advertises build 6418; the terminal's
116.62.120.28:1950 endpoint still advertises build 6416, so use that.
This sends one minimum-lot demo market order and closes it if it fills.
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
    sig = hmac.new(trade_key, record, hashlib.sha256).digest()
    return b'\x00' + record + bytes([85]) + struct.pack('<i', len(sig)) + sig


mt5native.make_signed_trade_payload = corrected_make_signed_trade_payload


def fill_policy_for(sym: dict, trade_type: int) -> int:
    if trade_type == 5:
        return 2
    if sym['execution_mode'] >= 2 and sym['filling_flags'] & 2:
        return 1
    return 0


def rid() -> int:
    return int(time.time() * 1000) % 2_000_000_000 or 1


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
    print('login_ok', True)
    print(json.dumps(s.summary(), ensure_ascii=False))
    sym = s.find_symbol('XAUUSD')
    tt = sym['execution_mode'] + 1
    print('xauusd', {k: sym.get(k) for k in ('name', 'digits', 'execution_mode', 'filling_flags',
                                             'volume_min', 'volume_step')}, 'trade_type', tt,
          'fill_policy', fill_policy_for(sym, tt))
    request = rid()
    record = mt5native.build_trade_record(
        request_id=request, login=s.login_id, trade_type=tt, symbol=sym['name'],
        digits=sym['digits'], volume_units=sym['volume_min'], order_type=0,
        fill_policy=fill_policy_for(sym, tt), placed_type=1, deviation=100,
        expert_id=6416, comment='bridge-analysis-xauusd-test',
    )
    print('sending_market', {'request_id': request, 'volume_units': sym['volume_min']})
    s.send_trade(record)
    result = s.wait_trade_result(request, timeout=30)
    print('trade_result', {k: result.get(k) for k in
                           ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')})
    time.sleep(1)
    positions = [p for p in s.state.get('positions', []) if p.get('symbol') == 'XAUUSD']
    print('positions_after', positions)
    for p in positions:
        close_request = rid()
        close_record = mt5native.build_trade_record(
            request_id=close_request, login=s.login_id, trade_type=tt, symbol=p['symbol'],
            digits=sym['digits'], volume_units=p['volume'], order_type=1 - p['kind'],
            fill_policy=fill_policy_for(sym, tt), position_ticket=p['ticket'],
            placed_type=1, deviation=100, expert_id=6416,
            comment='bridge-analysis-xauusd-close',
        )
        print('sending_close', {'request_id': close_request, 'position_ticket': p['ticket'],
                                'kind': p['kind'], 'volume_units': p['volume']})
        s.send_trade(close_record)
        close_result = s.wait_trade_result(close_request, timeout=30)
        print('close_result', {k: close_result.get(k) for k in
                               ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')})
    time.sleep(1)
    print('final_positions', [(p.get('ticket'), p.get('symbol'), p.get('volume'), p.get('kind'))
                              for p in s.state.get('positions', [])])
    print('final_orders', [(o.get('ticket'), o.get('symbol'), o.get('price'), o.get('volume'))
                           for o in s.state.get('orders', [])])
except Exception as exc:
    print('test_failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
