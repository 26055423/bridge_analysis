"""Test whether updating auth K1 for the current S1 changes the s252 permission flag.

Terminal auth request layout known from notes: K1 (SHA256(D||S1)[:16]) lives
inside the 268-byte auth request. The static v2_template keeps an old K1, so
the server may grant only a limited session (s252 header field 12 = 0 vs
terminal's 2). This script updates K1 for the current server challenge in memory.
"""
import base64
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
src = re.sub(
    r'(?m)^(\s*)self\.server_challenge = s251\[14:30\]$',
    r'\1self.server_challenge = s251[14:30]\n'
    r'\1_d = password_hash_6416(self.login_id, self._password)\n'
    r'\1auth[24:40] = hashlib.sha256(_d + self.server_challenge).digest()[:16]',
    src,
)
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
            print('s252 i32@12', int.from_bytes(b[12:16], 'little'),
                  'i32@8', int.from_bytes(b[8:12], 'little'))
    print('source32', s.trade_key.hex()[:16])
except Exception as exc:
    print('failed', type(exc).__name__, str(exc)[:500])
finally:
    s.close()
