#!/usr/bin/env python3
"""EasyTradingOnlineLtd-Server 登录诊断：新版(6416 self-contained) vs 旧版(6182/5830 legacy)。

读同目录 .env（MT5_LOGIN / MT5_PASSWORD / MT5_SERVER / MT5_HOST / MT5_PORT / builds）。
"""
import json
import os
import socket
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import native_client as nc


def load_env():
    env = {}
    for line in (HERE / ".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def main():
    env = load_env()
    login = int(env.get("MT5_LOGIN", "0"))
    password = env.get("MT5_PASSWORD", "")
    server = env.get("MT5_SERVER", "EasyTradingOnlineLtd-Server")
    host = env.get("MT5_HOST", "47.74.38.96")
    port = int(env.get("MT5_PORT", "443"))
    if not password:
        raise SystemExit("MT5_PASSWORD is empty in .env — fill it first")
    print("target", host, port, "login", login, "server", server, flush=True)

    try:
        s = socket.create_connection((host, port), timeout=5); s.close()
        print("tcp ok")
    except OSError as e:
        print("tcp FAIL", e)

    # 1) 新版：默认 6416 self-contained
    print("\n== path A: new default (client_build=6416, self-contained)")
    try:
        s = nc.MT5Session(host, port, login, password, server_name=server)
        s.login()
        print("A OK  summary", s.summary())
        s.close()
    except Exception as e:
        print("A EXC:", repr(e)[:500])

    # 2) 旧版：profile 的 6182/5830 environment
    print("\n== path B: legacy 6182/5830 + profile environment")
    prof = None
    for cand in (HERE / "native_profile.json",
                 Path("/Users/macema/Project/SyncNote/bridge/native_mt5/native_profile.json")):
        if cand.exists():
            try:
                prof = json.loads(cand.read_text(encoding="utf-8"))
                break
            except Exception:
                pass
    if prof:
        print("profile:", {k: prof.get(k) for k in ("client_build", "server_build")})
        env_text = prof.get("environment", "")
        cb = int(env.get("MT5_CLIENT_BUILD") or prof.get("client_build", 6182))
        sb = int(env.get("MT5_SERVER_BUILD") or prof.get("server_build", 5830))
        try:
            s = nc.MT5Session(host, port, login, password, cb, sb, server, env_text)
            s.login()
            print("B OK  summary", s.summary())
            s.close()
        except Exception as e:
            print("B EXC:", repr(e)[:500])
    else:
        print("no profile found")


if __name__ == "__main__":
    main()
