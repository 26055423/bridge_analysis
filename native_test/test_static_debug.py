"""B case: terminal hello + static profile auth, with challenge/K1/S2 updated. No terminal handoff."""
import base64, hashlib, json, os, re, sys, textwrap
sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native
BASE = os.path.dirname(os.path.abspath(__file__))
text = open(r'D:\Projects\bridge_analysis\pw.txt', encoding='utf-8', errors='replace').read()
cred = None
for block in re.split(r'\n\s*\n', text):
    d = {}
    for line in block.splitlines():
        if ':' in line:
            k, v = line.split(':', 1); d[k.strip().lower()] = v.strip()
    if d.get('login') == '10014273545': cred = d; break
profile = json.load(open(r'D:\Projects\Tongpin\bridge\native_mt5\native_profile_6416.json', encoding='utf-8'))
template = dict(profile['v2_template'])
# custom login: set challenge, K1, S2 from S1; allow dynamic s252.
src = textwrap.dedent(inspect.getsource(mt5native.MT5Session._login_v2)) if False else None
import inspect
src = textwrap.dedent(inspect.getsource(mt5native.MT5Session._login_v2))
def inject(m):
    ind = m.group(1)
    return (f'{ind}self.server_challenge = s251[14:30]\n'
            f'{ind}_d = password_hash_6416(self.login_id, self._password)\n'
            f'{ind}auth[24:56] = hashlib.sha256(_d + self.server_challenge).digest()\n'
            f'{ind}_s2 = os.urandom(16)\n'
            f'{ind}auth[56:72] = _s2\n')
src = re.sub(r'(?m)^(\s*)self\.server_challenge = s251\[14:30\]$', inject, src, count=1)
src = src.replace('if len(s252) != 3561:', 'if len(s252) < 1000:')
src = src.replace('send_frame(sock, 252, 1, FINAL, startup_crypt(bytes(auth)))', "open(r'D:\\Projects\\bridge_analysis\\native_test\\debug_auth.bin', 'wb').write(bytes(auth)); open(r'D:\\Projects\\bridge_analysis\\native_test\\debug_s1.bin', 'wb').write(self.server_challenge); send_frame(sock, 252, 1, FINAL, startup_crypt(bytes(auth)))")
ns = dict(mt5native.__dict__)
exec(src, ns)
mt5native.MT5Session._login_v2 = ns['_login_v2']
cap = []
orig = mt5native.startup_decrypt
def wrap(payload, key=None):
    out = orig(payload) if key is None else orig(payload, key)
    if len(out) == 102 or len(out) > 1000: cap.append((len(out), bytes(out)))
    return out
mt5native.startup_decrypt = wrap
s = mt5native.MT5Session('116.62.120.28', 1950, int(cred['login']), cred['password'],
                         6416, 6416, 'MetaQuotes-Demo', profile['environment'], timeout=60.0)
s.v2_template = template
print('case', 'A2: profile_hello + static_auth + full SHA256(D||S1)[24:56] + random S2', flush=True)
try:
    s.login(); print('login_ok', True, flush=True)
except Exception as e:
    print('failed', type(e).__name__, str(e)[:300], flush=True)
finally:
    for ln, b in cap:
        if ln > 1000:
            print('s252_len', ln, 'flag12', int.from_bytes(b[12:16], 'little'), 'head32', b[:32].hex(), flush=True)
    try: s.close()
    except Exception: pass
