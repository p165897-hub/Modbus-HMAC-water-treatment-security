"""
plc_slave.py

Simulates the PLC controlling a water-treatment valve. Listens for
Modbus/TCP 'Write Single Coil' commands and updates the simulated valve
state accordingly.

Two modes:
  --mode secure  : expects HMAC-wrapped messages (ADU + 32-byte tag).
                   Verifies the tag before executing any command.
  --mode legacy  : expects plain Modbus ADUs with no authentication
                   (this is how real, unprotected Modbus/TCP behaves --
                   used as the baseline to demonstrate the vulnerability).

Usage:
    python3 plc_slave.py --mode secure
    python3 plc_slave.py --mode legacy
"""

import argparse
import socket
import sys
import time

from common import config
from common.protocol import parse_write_coil_adu, unwrap, AuthenticationError, ModbusFormatError

# Simulated physical valve state
valve_state = {"open": False}


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] [PLC] {msg}", flush=True)


def handle_message(raw: bytes, secure: bool):
    """
    Processes one incoming message. Returns a short status string used
    for logging / performance measurement.
    """
    try:
        if secure:
            adu = unwrap(raw, config.SHARED_KEY)
        else:
            adu = raw

        fields = parse_write_coil_adu(adu)

    except AuthenticationError as e:
        log(f"REJECTED (auth failure): {e}")
        return "rejected_auth"
    except ModbusFormatError as e:
        log(f"REJECTED (malformed): {e}")
        return "rejected_format"

    valve_state["open"] = fields["turn_on"]
    state_str = "OPEN" if fields["turn_on"] else "CLOSED"
    log(f"Executed command -> valve is now {state_str} (coil {fields['coil_address']})")
    return "executed"


def run_server(mode: str):
    secure = (mode == "secure")
    log(f"Starting PLC slave in '{mode}' mode on {config.HOST}:{config.PLC_PORT}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((config.HOST, config.PLC_PORT))
    sock.listen(128)

    try:
        while True:
            conn, addr = sock.accept()
            with conn:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    handle_message(data, secure)
    except KeyboardInterrupt:
        log("Shutting down.")
    finally:
        sock.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulated PLC / valve controller")
    parser.add_argument("--mode", choices=["secure", "legacy"], default="secure",
                         help="secure = HMAC-verified commands, legacy = no authentication")
    args = parser.parse_args()
    run_server(args.mode)
