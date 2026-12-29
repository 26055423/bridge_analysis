"""Local MT5 proxy for the terminal: forward until auth, replace s252, capture sync.

The terminal's connect to 116.62.120.28:1950 is redirected here by Frida.
After the terminal sends its 252 auth request, this proxy stops forwarding
server frames and injects the native full-auth s252 from native_s252_for_terminal.bin.
It then captures the terminal's resultant command-12 sync request.
"""
import os, socket, struct, sys, threading, time
sys.path.insert(0, r'D:\Projects\Tongpin\bridge\native_mt5')
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
import mt5native

BASE = os.path.dirname(os.path.abspath(__file__))
LISTEN = ('127.0.0.1', 19600)
UPSTREAM = ('116.62.120.28', 1950)
S252_IN = os.path.join(BASE, 'native_s252_for_terminal.bin')
SYNC_OUT = os.path.join(BASE, 'terminal_sync_for_native.bin')
LOG = os.path.join(BASE, 'proxy_s252_sync.log')
for p in (S252_IN, SYNC_OUT):
    try: os.remove(p)
    except FileNotFoundError: pass

def log(obj):
    with open(LOG, 'a', encoding='utf-8') as f:
        f.write(str(obj) + '\n')

class FrameReader:
    def __init__(self): self.buf = bytearray()
    def feed(self, data, fn):
        self.buf.extend(data)
        while len(self.buf) >= 9:
            cmd = self.buf[0]
            plen = struct.unpack_from('<i', self.buf, 1)[0]
            if plen < 0 or plen > 1000000:
                log('bad_frame_len ' + str(plen)); self.buf.clear(); return
            if len(self.buf) < 9 + plen: return
            seq, flags = struct.unpack_from('<HH', self.buf, 5)
            payload = bytes(self.buf[9:9 + plen])
            del self.buf[:9 + plen]
            fn(cmd, seq, flags, payload)

class Proxy:
    def __init__(self):
        self.auth_seen = False
        self.injected = False
        self.captured = False
        self.sync_key = None
    def run(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(LISTEN); server.listen(8)
        log('LISTEN ' + str(LISTEN))
        while True:
            client, addr = server.accept()
            log('ACCEPT ' + str(addr))
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()
    def handle(self, client):
        try:
            upstream = socket.create_connection(UPSTREAM, timeout=15)
        except Exception as e:
            log('UPSTREAM_FAIL ' + str(e)); client.close(); return
        log('CONNECTED_UPSTREAM')
        c2s_reader = FrameReader(); s2c_reader = FrameReader()
        def client_to_server():
            try:
                while True:
                    data = client.recv(65536)
                    if not data: break
                    c2s_reader.feed(data, lambda cmd, seq, flags, payload: self.on_client_frame(cmd, seq, flags, payload, upstream, client))
            except Exception as e:
                log('C2S_END ' + type(e).__name__ + ' ' + str(e))
        def server_to_client():
            try:
                while True:
                    data = upstream.recv(65536)
                    if not data: break
                    s2c_reader.feed(data, lambda cmd, seq, flags, payload: self.on_server_frame(cmd, seq, flags, payload, client))
            except Exception as e:
                log('S2C_END ' + type(e).__name__ + ' ' + str(e))
        def injector():
            if not self.wait_for_s252(): return
            for _ in range(200):
                if self.auth_seen: break
                time.sleep(0.05)
            if not self.auth_seen:
                log('INJECT_NO_AUTH'); return
            try:
                native = open(S252_IN, 'rb').read()
                enc = mt5native.startup_crypt(native)
                frame = bytes([252]) + struct.pack('<iHH', len(enc), 1, mt5native.FINAL) + enc
                self.sync_key = native[480:736]
                self.injected = True
                client.sendall(frame)
                log('S252_INJECTED len=' + str(len(native)))
            except Exception as e:
                log('INJECT_FAIL ' + type(e).__name__ + ' ' + str(e))
        threading.Thread(target=client_to_server, daemon=True).start()
        threading.Thread(target=server_to_client, daemon=True).start()
        threading.Thread(target=injector, daemon=True).start()
        # Keep the handler alive briefly while threads run.
        time.sleep(60)
        try: client.close()
        except Exception: pass
        try: upstream.close()
        except Exception: pass
    def on_client_frame(self, cmd, seq, flags, payload, upstream, client):
        log('C2S cmd=%d seq=%d flags=%d len=%d' % (cmd, seq, flags, len(payload)))
        if cmd == 252:
            self.auth_seen = True
            log('AUTH_SEEN bytes=' + payload[:16].hex())
        if cmd == 12 and self.injected and self.sync_key and not self.captured:
            try:
                pt = mt5native.SessionCipher(self.sync_key).decrypt(payload)
                if flags & mt5native.COMPRESSED:
                    pt = mt5native.decompress_payload(pt)
                open(SYNC_OUT, 'wb').write(pt)
                self.captured = True
                log('SYNC_CAPTURED len=' + str(len(pt)))
            except Exception as e:
                log('SYNC_DECRYPT_FAIL ' + type(e).__name__ + ' ' + str(e))
        if not self.captured:
            try:
                upstream.sendall(bytes([cmd]) + struct.pack('<iHH', len(payload), seq, flags) + payload)
            except Exception as e:
                log('FORWARD_C2S_FAIL ' + str(e))
    def on_server_frame(self, cmd, seq, flags, payload, client):
        log('S2C cmd=%d seq=%d flags=%d len=%d' % (cmd, seq, flags, len(payload)))
        if self.auth_seen:
            # The terminal auth is for the native S1, not this server's S1;
            # drop the server's auth reply and rely on the injected native s252.
            return
        try:
            client.sendall(bytes([cmd]) + struct.pack('<iHH', len(payload), seq, flags) + payload)
        except Exception as e:
            log('FORWARD_S2C_FAIL ' + str(e))
    def wait_for_s252(self):
        deadline = time.time() + 45
        while time.time() < deadline:
            if os.path.exists(S252_IN):
                try:
                    if os.path.getsize(S252_IN) > 1000: return True
                except OSError: pass
            time.sleep(0.1)
        log('WAIT_S252_TIMEOUT'); return False
    def capture_sync(self, client, native_s252):
        key = native_s252[480:736]
        sync_buf = bytearray(); reader = FrameReader()
        def handle(cmd, seq, flags, payload):
            if cmd == 12:
                try:
                    pt = mt5native.SessionCipher(key).decrypt(payload)
                    if flags & mt5native.COMPRESSED:
                        pt = mt5native.decompress_payload(pt)
                    open(SYNC_OUT, 'wb').write(pt)
                    self.captured = True
                    log('SYNC_CAPTURED len=' + str(len(pt)))
                except Exception as e:
                    log('SYNC_DECRYPT_FAIL ' + type(e).__name__ + ' ' + str(e))
        deadline = time.time() + 30
        try:
            while self.captured is False and time.time() < deadline:
                data = client.recv(65536)
                if not data: break
                reader.feed(data, handle)
        except Exception as e:
            log('CAPTURE_SYNC_END ' + type(e).__name__ + ' ' + str(e))

if __name__ == '__main__':
    Proxy().run()
