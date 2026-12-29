"""Test native 6416 login/trade for account 5060920701 using the old template patched for the new login."""
import base64
import hashlib
import hmac
import inspect
import json
import os
import re
import struct
import sys
import textwrap
import time

sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native

BASE = os.path.dirname(os.path.abspath(__file__))
CRED_PATH = r'D:\Projects\mt5_6416_probe\mt5_demo3.ini'
cred = {}
for line in open(CRED_PATH, encoding='utf-8', errors='replace'):
    if '=' in line:
        k, v = line.split('=', 1)
        cred[k.strip().lower()] = v.strip()
login = int(cred['login'])
password = cred['password']
if login != 5060920701:
    raise SystemExit('unexpected demo3 login')

profile = json.load(open(r'D:\Projects\Tongpin\bridge\native_mt5\native_profile_6416.json', encoding='utf-8'))
# Patch the account login in the fixed v2 hello (offset 16 is the login LE8).
hello = bytearray(base64.b64decode(profile['v2_template']['hello_b64']))
struct.pack_into('<Q', hello, 16, login)
template = dict(profile['v2_template'])
template['hello_b64'] = base64.b64encode(bytes(hello)).decode('ascii')
template['auth_b64'] = base64.b64encode(base64.b64decode(profile['v2_template']['auth_b64'])).decode('ascii')
print('hello login field', struct.unpack_from('<Q', hello, 16)[0], flush=True)

# Custom login: patch K1 and S2 for the new account's D/S1; allow any s252 > 1000.
src = inspect.getsource(mt5native.MT5Session._login_v2)
src = textwrap.dedent(src)
def inject(m):
    ind = m.group(1)
    return (
        f'{ind}self.server_challenge = s251[14:30]\n'
        f'{ind}_d = password_hash_6416(self.login_id, self._password)\n'
        f'{ind}auth[24:40] = hashlib.sha256(_d + self.server_challenge).digest()[:16]\n'
        f'{ind}_s2 = os.urandom(16)\n'
        f'{ind}auth[56:72] = _s2\n'
    )
src = re.sub(r'(?m)^(\s*)self\.server_challenge = s251\[14:30\]$', inject, src, count=1)
src = src.replace('if len(s252) != 3561:', 'if len(s252) < 1000:')
ns = dict(mt5native.__dict__)
exec(src, ns)
mt5native.MT5Session._login_v2 = ns['_login_v2']

cap = []
orig_decrypt = mt5native.startup_decrypt
def wrap_decrypt(payload, key=None):
    out = orig_decrypt(payload) if key is None else orig_decrypt(payload, key)
    if len(out) == 102 or len(out) > 1000:
        cap.append((len(out), bytes(out)))
    return out
mt5native.startup_decrypt = wrap_decrypt

s = mt5native.MT5Session('116.62.120.28', 1950, login, password,
                         6416, 6416, 'MetaQuotes-Demo', profile['environment'], timeout=60.0)
s.v2_template = template
try:
    s.login()
    print('login_ok', True, flush=True)
    for ln, b in cap:
        if ln > 1000:
            print('s252_len', ln, 'flag12', int.from_bytes(b[12:16], 'little'),
                  'head32', b[:32].hex(), flush=True)
    print('source32', s.trade_key.hex()[:16], 'summary', json.dumps(s.summary(), ensure_ascii=False), flush=True)

    plain = open(os.path.join(BASE, 'terminal_aapl_108_0.bin'), 'rb').read()
    env = open(os.path.join(BASE, 'terminal_aapl_108_0_enc.bin'), 'rb').read()
    record = bytearray(plain[1:801])
    # Account login field in the trade record.
    struct.pack_into('<Q', record, 72, login)
    new_rid = int(time.time() * 1000) % 2_000_000_000 or 1
    struct.pack_into('<i', record, 0, new_rid)
    old_sig = plain[-32:]
    tlv = plain[801:806]
    sig = hmac.new(s.trade_key, bytes(record), hashlib.sha256).digest()
    new_plain = b'\x00' + bytes(record) + tlv + sig
    patched = bytearray(env)
    # Patch the literal login, request_id, and signature in the compressed LZO stream.
    old_login = struct.pack('<Q', 10014273545)
    for old, new in ((old_login, struct.pack('<Q', login)),
                     (plain[1:5], record[:4]),
                     (old_sig, sig)):
        pos = bytes(patched).find(old)
        if pos < 0:
            raise SystemExit('literal not found for patch')
        patched[pos:pos + len(old)] = new
    if mt5native.decompress_payload(bytes(patched)) != new_plain:
        raise SystemExit('patched LZO mismatch')
    seq = s._take_sequence()
    s.sock.sendall(bytes([108]) + struct.pack('<iHH', len(patched), seq, mt5native.FINAL | mt5native.COMPRESSED) +
                   s.tx.encrypt(bytes(patched)))
    result = s.wait_trade_result(new_rid, timeout=30)
    print('trade_result', {k: result.get(k) for k in
                           ('request_id', 'status', 'deal', 'ticket', 'volume', 'price', 'comment')}, flush=True)
    print('positions_after', len(s.state.get('positions', [])), 'orders_after', len(s.state.get('orders', [])), flush=True)
except Exception as exc:
    print('failed', type(exc).__name__, str(exc)[:500], flush=True)
    for ln, b in cap:
        if ln > 1000:
            print('unexpected_s252', ln, 'flag12', int.from_bytes(b[12:16], 'little'), 'head32', b[:32].hex(), flush=True)
finally:
    s.close()
