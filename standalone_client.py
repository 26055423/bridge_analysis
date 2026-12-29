#!/usr/bin/env python3
"""Minimal standalone build-6416 native client using the local native_client API.

Credentials are read from MT5_LOGIN / MT5_PASSWORD environment variables.
No terminal, template, profile, or terminal executable file is read.
"""
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import native_client as nc


def main():
    login = int(os.environ.get("MT5_LOGIN", "0") or "0")
    password = os.environ.get("MT5_PASSWORD", "")
    if not login or not password:
        raise SystemExit("set MT5_LOGIN and MT5_PASSWORD")
    host = os.environ.get("MT5_HOST", "116.62.120.28")
    port = int(os.environ.get("MT5_PORT", "1950"))
    server = os.environ.get("MT5_SERVER", "MetaQuotes-Demo")

    session = nc.MT5Session(host, port, login, password, server_name=server)
    session.login()
    print("login_ok", True, flush=True)
    print("login_summary", json.dumps(session.summary(), ensure_ascii=False), flush=True)
    print("trade_key_prefix", session.trade_key.hex()[:16], flush=True)

    symbol = session.find_symbol("XAUUSD")
    if not symbol:
        raise SystemExit("XAUUSD missing")
    print("symbol", {k: symbol.get(k) for k in ("name", "digits", "execution_mode", "volume_min")}, flush=True)
    trade_type = symbol["execution_mode"] + 1

    req = int(time.time() * 1000) % 2_000_000_000 or 1
    open_record = nc.build_trade_record(
        request_id=req, login=session.login_id, trade_type=trade_type,
        symbol="XAUUSD", digits=symbol["digits"], volume_units=symbol["volume_min"],
        order_type=0, fill_policy=1, placed_type=1, deviation=100,
        expert_id=6416, price=0.0, comment="native-standalone-open",
    )
    opened = session.trade(open_record, timeout=30)
    print("open_result", json.dumps(opened, ensure_ascii=False), flush=True)
    position = int(opened.get("ticket") or 0)
    if not position:
        for item in session.state.get("positions", []):
            if item.get("symbol") == "XAUUSD":
                position = int(item.get("ticket") or 0)
                break
    if not position:
        raise SystemExit("no XAUUSD position ticket")

    req = int(time.time() * 1000) % 2_000_000_000 or 1
    close_record = nc.build_trade_record(
        request_id=req, login=session.login_id, trade_type=trade_type,
        symbol="XAUUSD", digits=symbol["digits"], volume_units=symbol["volume_min"],
        order_type=1, fill_policy=1, placed_type=1, deviation=100,
        expert_id=6416, position_ticket=position, price=0.0,
        comment="native-standalone-close",
    )
    closed = session.trade(close_record, timeout=30)
    print("close_result", json.dumps(closed, ensure_ascii=False), flush=True)
    print("positions_after", session.state.get("positions", []), flush=True)
    print("orders_after", session.state.get("orders", []), flush=True)
    session.close()


if __name__ == "__main__":
    main()
