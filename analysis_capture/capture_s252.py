import sys, json, configparser, os
sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
import mt5native

BASE = r'D:\Projects\mt5_6416_probe'
cfg = configparser.ConfigParser()
cfg.read(os.path.join(BASE, 'mt5_probe.ini'))
login = int(cfg['Common']['Login'])
password = cfg['Common']['Password']
server = cfg['Common']['Server']
profile = json.load(open(r'D:\Projects\Tongpin\bridge\native_mt5\native_profile_6416.json', encoding='utf-8'))

s = mt5native.MT5Session(
    'web.metatrader.app', 443, login, password,
    int(profile['client_build']), int(profile['server_build']),
    server, profile['environment'], timeout=30.0)
s.v2_template = profile['v2_template']
print('logging in...', flush=True)
s.login()
print('login ok', flush=True)
out = {
    'server_challenge': s.server_challenge.hex(),
    'digest': s.digest.hex(),
    'session_key': s.session_key.hex(),
    'tlvs': [(t, len(v), v.hex()) for t, v in s.tlvs],
    'f28': mt5native.solve_challenge(28, [v for t, v in s.tlvs if t == 28][0]),
    'f35': mt5native.solve_challenge(35, [v for t, v in s.tlvs if t == 35][0]),
    'auth_template': s.v2_template['auth_b64'],
}
json.dump(out, open(os.path.join(BASE, 's252_capture.json'), 'w'), indent=1)
for t, n, _ in out['tlvs']:
    print('TLV', t, n, flush=True)
print('f28', hex(out['f28']), 'f35', hex(out['f35']), flush=True)
s.close()
print('closed', flush=True)
