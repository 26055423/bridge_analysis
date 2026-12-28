import sys, json, hashlib, hmac, struct, itertools, os
sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
import mt5native
from mt5native import solve_challenge

BASE = os.path.dirname(os.path.abspath(__file__))
S = json.load(open(os.path.join(BASE, 'session_20261229_0353.json')))
D = bytes.fromhex(S['D']); S1 = bytes.fromhex(S['S1']); S2 = bytes.fromhex(S['S2'])
K1 = bytes.fromhex(S['K1']); K2 = bytes.fromhex(S['K2'])
preF = bytes.fromhex(S['preF']); R128 = bytes.fromhex(S['R128'])
sess = bytes.fromhex(S['session_key']); src32 = bytes.fromhex(S['source32'])
f28 = int(S['f28'], 16); f35 = int(S['f35'], 16)
cap = json.load(open(os.path.join(BASE, 's252_programs_capture1.json')))
tlvs = {t: bytes.fromhex(h) for t, n, h in cap['tlvs']}
p28 = tlvs[28]; p35 = tlvs[35]
STARTUP = bytes.fromhex('41b67f58380cf02d7b3908fe21bb4158')
assert len(D)==32 and len(S1)==16 and len(S2)==16 and len(K1)==16 and len(K2)==16
assert len(preF)==128 and len(R128)==128 and len(sess)==256 and len(src32)==32
assert K1 == hashlib.sha256(D+S1).digest()[:16]
assert K2 == hashlib.sha256(D+S2).digest()[:16]

def sdec(data, key):
    out = bytearray(); prev = 0; n = len(key)
    for i, c in enumerate(data):
        out.append(c ^ ((prev + key[i % n]) & 0xff))
        prev = c
    return bytes(out)

def senc(data, key):
    out = bytearray(); prev = 0; n = len(key)
    for i, p in enumerate(data):
        c = p ^ ((prev + key[i % n]) & 0xff)
        out.append(c); prev = c
    return bytes(out)

assert sdec(preF, D) == R128, 'F_D(preF) != R128'
assert senc(R128, D) == preF, 'T_D(R128) != preF'
assert hashlib.sha256(R128 + D).digest() == src32, 'sha256(R128||D) != source32'
print('basic relations verified: F_D is a single 128-byte call, key=D (32B)')
print('D', D.hex())
print('preF', preF.hex())
print('R128', R128.hex())
print('session_key', sess.hex())

hits = []
def check(label, data, targets=('preF','R128')):
    tmap = {'preF': preF, 'R128': R128}
    for tn in targets:
        if len(data) == 128 and data == tmap[tn]:
            hits.append((label, tn)); print('HIT', label, tn)
    # also test F_D(candidate) == R128
    if len(data) == 128 and sdec(data, D) == R128:
        hits.append((label, 'F_D->R128')); print('HIT', label, 'F_D->R128')

# ---- session-key relation tests ----
halves = {'sk0': sess[:128], 'sk1': sess[128:], 'skxor': bytes(a^b for a,b in zip(sess[:128], sess[128:]))}
keys = {'D':D, 'S1':S1, 'S2':S2, 'K1':K1, 'K2':K2, 'STARTUP':STARTUP,
        'f28f35': f28.to_bytes(8,'little')+f35.to_bytes(8,'little'),
        'f28f35be': f28.to_bytes(8,'big')+f35.to_bytes(8,'big'),
        'sk0_16': sess[:16], 'sk0_32': sess[:32], 'sk1_16': sess[-16:], 'sk1_32': sess[-32:]}
for hn, h in halves.items():
    check('raw:'+hn, h)
    for kn,k in keys.items():
        check(f'T[{kn}]({hn})', senc(h,k))
        check(f'F[{kn}]({hn})', sdec(h,k))
        check(f'T[{kn}]({hn})->R', senc(h,k))
# search raw preF/R128 in session key
for name,val in (('preF',preF),('R128',R128)):
    print('raw',name,'in session_key:', sess.find(val))
    for sublen in (16,32,64):
        for i in range(0,128,16):
            pass
# hash session key / slices
for label, data in [('sess',sess),('sk0',sess[:128]),('sk1',sess[128:]),('f28f35', f28.to_bytes(8,'little')+f35.to_bytes(8,'little'))]:
    for hf in (hashlib.sha256, hashlib.sha512, hashlib.sha1, hashlib.md5):
        check(f'{hf().name}({label})', hf(data).digest())

# ---- challenge solver outputs with candidate seeds ----
bases = {
    '0':0, 'loginseed': mt5native.LOGIN_SEED,
    'f28': f28, 'f35': f35, 'f28^f35': f28^f35,
    'f28f35le': int.from_bytes(f28.to_bytes(8,'little')+f35.to_bytes(8,'little'),'little'),
    'D0': int.from_bytes(D[:8],'little'), 'D4': int.from_bytes(D[:4],'little'),
    'D1': int.from_bytes(D[8:16],'little'), 'D2': int.from_bytes(D[16:24],'little'),
    'D3': int.from_bytes(D[24:32],'little'),
    'S1': int.from_bytes(S1,'little'), 'S1hi': int.from_bytes(S1[8:],'little'),
    'S2': int.from_bytes(S2,'little'), 'S2hi': int.from_bytes(S2[8:],'little'),
    'K1': int.from_bytes(K1,'little'), 'K2': int.from_bytes(K2,'little'),
    'sk0': int.from_bytes(sess[:8],'little'), 'sk1': int.from_bytes(sess[8:16],'little'),
    'sk2': int.from_bytes(sess[16:24],'little'), 'sk3': int.from_bytes(sess[24:32],'little'),
    'skend': int.from_bytes(sess[-8:],'little'),
    'src32': int.from_bytes(src32,'little'),
    'D^f28': int.from_bytes(D[:8],'little')^f28,
    'S1^f28': int.from_bytes(S1,'little')^f28,
    'S2^f35': int.from_bytes(S2,'little')^f35,
    'K1^f28': int.from_bytes(K1,'little')^f28,
    'K2^f35': int.from_bytes(K2,'little')^f35,
    'login': 10014273545,
}
# more bases from words of D/S1/S2/K1/K2/session
for name,val in (('D',D),('S1',S1),('S2',S2),('K1',K1),('K2',K2),('sk',sess)):
    for off in range(0, min(len(val),32)-7, 8):
        bases[f'{name}{off}']=int.from_bytes(val[off:off+8],'little')
# seed sequences and packing orders
for bname, base in bases.items():
    for form, seeds in (
        ('add', [ (base+i)&0xffffffffffffffff for i in range(8) ]),
        ('xor', [ base ^ i for i in range(8) ]),
        ('add32hi', [ (base + (i<<32))&0xffffffffffffffff for i in range(8) ]),
        ('add16', [ (base + (i<<16))&0xffffffffffffffff for i in range(8) ]),
    ):
        o28=[solve_challenge(28,p28,s) for s in seeds]
        o35=[solve_challenge(35,p35,s) for s in seeds]
        # interleaved blocks of 16B
        inter=b''.join(o28[i].to_bytes(8,'little')+o35[i].to_bytes(8,'little') for i in range(8))
        inter_rev=b''.join(o35[i].to_bytes(8,'little')+o28[i].to_bytes(8,'little') for i in range(8))
        grouped=b''.join(x.to_bytes(8,'little') for x in o28)+b''.join(x.to_bytes(8,'little') for x in o35)
        check(f'solve inter {bname} {form}', inter)
        check(f'solve interrev {bname} {form}', inter_rev)
        check(f'solve grouped {bname} {form}', grouped)
        # big-endian packings
        interbe=b''.join(o28[i].to_bytes(8,'big')+o35[i].to_bytes(8,'big') for i in range(8))
        check(f'solve interbe {bname} {form}', interbe)
        # 16 consecutive outputs (two programs alternating)
        o28_16=[solve_challenge(28,p28,(base+i)&0xffffffffffffffff) for i in range(16)]
        o35_16=[solve_challenge(35,p35,(base+i)&0xffffffffffffffff) for i in range(16)]
        alt=b''.join((o28_16[i] if i%2==0 else o35_16[i]).to_bytes(8,'little') for i in range(16))
        check(f'solve alt16 {bname} {form}', alt)
print('solver tests done')
print('hits', hits[:20], 'total', len(hits))
