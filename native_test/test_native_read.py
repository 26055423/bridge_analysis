"""Read-only native-session test: login, sync, quote subscription, history."""
import json
import re
import sys
import time

sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native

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
    print(json.dumps(s.summary(), ensure_ascii=False))
    sym = s.find_symbol('EURUSD')
    print('symbol', sym['name'] if sym else None, 'id', sym['id'] if sym else None)
    if sym:
        s.subscribe([sym['id']])
        deadline = time.monotonic() + 8
        got = None
        while time.monotonic() < deadline:
            m = s.next_message(min(1.0, max(0.05, deadline - time.monotonic())))
            if m is None:
                continue
            if m.command in (50, 51):
                for row in mt5native.decode_quotes(m.payload, m.command):
                    if row['symbol_id'] == sym['id']:
                        got = mt5native.quote_prices(row, sym['digits'])
                        break
                if got:
                    break
        print('quote', got)
    offset = int(s.state.get('server_timezone_minutes') or 0) * 60
    end = int(time.time()) + offset
    rows = s.history_bars('EURUSD', end - 3600, end, max_bars=5)
    print('history_bars', len(rows), rows[-1] if rows else None)
except Exception as exc:
    print('test_failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
