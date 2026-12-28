"""Test auth S2 freshness (plus K1) on the s252 permission/status field."""
import hashlib
import inspect
import json
import re
import sys
import textwrap

sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native

cap = []
orig_decrypt = mt5native.startup_decrypt
def wrap_decrypt(payload, key=None):
    out = orig_decrypt(payload) if key is None else orig_decrypt(payload, key)
    if len(out) in (102, 3561):
        cap.append((len(out), bytes(out)))
    return out
mt5native.startup_decrypt = wrap_decrypt

src = inspect.getsource(mt5native.MT5Session._login_v2)
src = textwrap.dedent(src)
def inject(match):
    ind = match.group(1)
    return (
        f'{ind}self.server_challenge = s251[14:30]\n'
        f'{ind}_d = password_hash_6416(self.login_id, self._password)\n'
        f'{ind}auth[24:40] = hashlib.sha256(_d + self.server_challenge).digest()[:16]\n'
        f'{ind}_s2 = os.urandom(16)\n'
        f'{ind}auth[56:72] = _s2\n'
    )
src = re.sub(r'(?m)^(\s*)self\.server_challenge = s251\[14:30\]$', inject, src, count=1)
ns = dict(mt5native.__dict__)
exec(src, ns)
mt5native.MT5Session._login_v2 = ns['_login_v2']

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
    for ln, b in cap:
        if ln == 3561:
            print('s252 head32', b[:32].hex())
            print('s252 i32@12', int.from_bytes(b[12:16], 'little'))
    print('source32', s.trade_key.hex()[:16])
except Exception as exc:
    print('failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
