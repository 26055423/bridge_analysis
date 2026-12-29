"""Native 6416 login/trade test with account 5060920701's own captured template."""
import hashlib
import hmac
import base64
import inspect
import json
import os
import re
import struct
import socket
import platform
import sys
import textwrap
import time

sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native

BASE = os.path.dirname(os.path.abspath(__file__))
from extract_terminal_constants import extract as extract_terminal
_TERM = extract_terminal(r'D:\Projects\mt5_6416_probe\terminal64.exe')
cred = {}
for line in open(r'D:\Projects\mt5_6416_probe\mt5_demo3.ini', encoding='utf-8', errors='replace'):
    if '=' in line:
        k, v = line.split('=', 1)
        cred[k.strip().lower()] = v.strip()
login = int(cred['login']); password = cred['password']
try:
    import winreg
    _k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows NT\CurrentVersion')
    _os_id = str(winreg.QueryValueEx(_k, 'ProductId')[0])
except Exception:
    _os_id = ''
def _fit(value, width):
    text = str(value)
    return (text + 'X' * width)[:width]
_os_ver = _fit(f'Windows {platform.release()} build {sys.getwindowsversion().build:05d}', 22)
_os_id = _fit(_os_id, 23)
_computer = _fit(socket.gethostname().upper(), 10)
_cert_company = _fit(_TERM['cert_company'], 15)
_cert_issuer = _fit(_TERM['cert_issuer'], 34)
_cert_serial = _TERM['cert_serial']
_env_text = (f'file={_TERM["file_name"]}\tversion={_TERM["version"]}\tcert_company={_cert_company}\t'
             f'cert_issuer={_cert_issuer}\t'
             f'cert_serial={_cert_serial}\t'
             f'os_ver={_os_ver}\tos_id={_os_id}\tcomputer={_computer}\t')
_env = (_env_text + '\x00').encode('utf-16le')
if len(_env) != 474:
    raise SystemExit(f'unexpected generated environment length {len(_env)}')
print('dynamic_env_len', len(_env), flush=True)
_hello = bytearray(os.urandom(128))
_hello[8] = 0
_hello[10:14] = bytes.fromhex(_TERM['hello_fixed_10194d51_hex'])
_hello[16:24] = struct.pack('<Q', login)
_hello[24:32] = b'\x00' * 8
_cid = bytearray(os.urandom(16))
_cid[0] = sum(_cid[1:]) & 0xff
_hello[32:48] = bytes(_cid)
print('generated_client_id', bytes(_cid).hex(), flush=True)
_auth = bytearray(os.urandom(268))
_auth[80:96] = b'\x00' * 16
def _tlv(tag, value):
    return bytes([tag]) + struct.pack('<i', len(value)) + value
_items = [
 (34, os.urandom(8)), (39, os.urandom(4)), (108, os.urandom(8)),
 (139, struct.pack('<Q', login) + b'\x00'*8), (25, b'\x00'*4),
 (22, os.urandom(9)), (24, os.urandom(8)),
 (132, b''), (127, _env), (7, b'\x00'*44),
 (40, os.urandom(28)), (103, b'\x00'*12),
 (17, os.urandom(16)), (88, b'\x00'*8), (134, b'\x00'*8),
]
_built_sync = b''.join(_tlv(t,v) for t,v in _items)
template = {
 'hello_b64': base64.b64encode(bytes(_hello)).decode('ascii'),
 'auth_b64': base64.b64encode(bytes(_auth)).decode('ascii'),
 'sync_b64': base64.b64encode(_built_sync).decode('ascii'),
}
print('built_sync_len', len(_built_sync), flush=True)

cap = []
orig_decrypt = mt5native.startup_decrypt
def wrap_decrypt(payload, key=None):
    out = orig_decrypt(payload) if key is None else orig_decrypt(payload, key)
    if len(out) == 102 or len(out) > 1000:
        cap.append((len(out), bytes(out)))
    return out
mt5native.startup_decrypt = wrap_decrypt

src = inspect.getsource(mt5native.MT5Session._login_v2)
src = textwrap.dedent(src)
src = src.replace('if len(s252) != 3561:', 'if len(s252) < 1000:')
src = src.replace('self.server_challenge = s251[14:30]', 'self.server_challenge = s251[14:30]\n        _d = password_hash_6416(self.login_id, self._password)\n        auth[24:56] = hashlib.sha256(_d + self.server_challenge).digest()\n        auth[56:72] = os.urandom(16)')
src = src.replace('auth[56:72] = os.urandom(16)', 'auth[56:72] = os.urandom(16)\n        auth[0:8] = os.urandom(8)\n        auth[72:80] = os.urandom(8)\n        auth[96:268] = os.urandom(172)')
src = src.replace('len(sync) != 1028', 'len(sync) != 722')
ns = dict(mt5native.__dict__)
ns['_J_WRAP_V2'] = mt5native._J_WRAP_V2 ^ 0x44
_orig_lvw = ns['login_value_wrapper_v2']
def _lvw_tag134(login, cb, sb, chall, f28, f35):
    l, e = _orig_lvw(login, cb, sb, chall, f28, f35)
    return l, e ^ 0x44
ns['login_value_wrapper_v2'] = _lvw_tag134
exec(src, ns)
mt5native.MT5Session._login_v2 = ns['_login_v2']

s = mt5native.MT5Session('116.62.120.28', 1950, login, password,
                         6416, 6416, 'MetaQuotes-Demo', _env_text, timeout=60.0)
s.v2_template = template
try:
    s.login()
    print('login_ok', True, flush=True)
    for ln, b in cap:
        if ln > 1000:
            print('s252_len', ln, 'flag12', int.from_bytes(b[12:16], 'little'), 'head32', b[:32].hex(), flush=True)
    print('source32', s.trade_key.hex()[:16], 'summary', json.dumps(s.summary(), ensure_ascii=False), flush=True)

    sym = s.find_symbol('XAUUSD')
    print('xauusd_symbol', {k: sym.get(k) for k in ('name','digits','execution_mode','volume_min')} if sym else None, flush=True)
    if not sym:
        raise SystemExit('XAUUSD missing')
    tt = sym['execution_mode'] + 1
    r = int(time.time()*1000) % 2000000000 or 1
    rec = mt5native.build_trade_record(request_id=r, login=s.login_id, trade_type=tt, symbol='XAUUSD', digits=sym['digits'], volume_units=sym['volume_min'], order_type=0, fill_policy=1, placed_type=1, deviation=100, expert_id=6416, price=0.0, comment='bridge-static-xauusd-open')
    sig=hmac.new(s.trade_key, rec, hashlib.sha256).digest(); plain=b'\x00'+rec+bytes([85])+struct.pack('<i',32)+sig; env=mt5native.make_compressed_payload(plain)
    seq=s._take_sequence(); s.sock.sendall(bytes([108])+struct.pack('<iHH',len(env),seq,mt5native.FINAL|mt5native.COMPRESSED)+s.tx.encrypt(env))
    res=s.wait_trade_result(r, timeout=30); print('xauusd_open_result', json.dumps(res, ensure_ascii=False), flush=True)
    pos=int(res.get('ticket') or 0)
    if not pos:
        for p in s.state.get('positions', []):
            if p.get('symbol')=='XAUUSD': pos=int(p.get('ticket') or 0); break
    if not pos:
        raise SystemExit('no XAUUSD position ticket')
    r2=int(time.time()*1000) % 2000000000 or 1
    rec2=mt5native.build_trade_record(request_id=r2, login=s.login_id, trade_type=tt, symbol='XAUUSD', digits=sym['digits'], volume_units=sym['volume_min'], order_type=1, fill_policy=1, placed_type=1, deviation=100, expert_id=6416, position_ticket=pos, price=0.0, comment='bridge-static-xauusd-close')
    sig2=hmac.new(s.trade_key, rec2, hashlib.sha256).digest(); plain2=b'\x00'+rec2+bytes([85])+struct.pack('<i',32)+sig2; env2=mt5native.make_compressed_payload(plain2)
    seq=s._take_sequence(); s.sock.sendall(bytes([108])+struct.pack('<iHH',len(env2),seq,mt5native.FINAL|mt5native.COMPRESSED)+s.tx.encrypt(env2))
    res2=s.wait_trade_result(r2, timeout=30); print('xauusd_close_result', json.dumps(res2, ensure_ascii=False), flush=True)
    print('positions_after', s.state.get('positions', []), flush=True); print('orders_after', s.state.get('orders', []), flush=True)
except Exception as exc:
    print('failed', type(exc).__name__, str(exc)[:500], flush=True)
    for ln, b in cap:
        if ln > 1000:
            print('unexpected_s252', ln, 'flag12', int.from_bytes(b[12:16], 'little'), 'head32', b[:32].hex(), flush=True)
finally:
    s.close()
