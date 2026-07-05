"""
hmi_master.py

Simulates the HMI/SCADA master issuing valve control commands to the PLC
over Modbus/TCP. Can target the PLC directly, or the MITM proxy (to
demonstrate the attack).

Usage:
    python3 hmi_master.py --mode secure --target plc  --command open
    python3 hmi_master.py --mode legacy --target proxy --command close
"""

import argparse
import socket
import time

from common import config
from common.protocol import build_write_coil_adu, wrap


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] [HMI] {msg}", flush=True)


def send_command(secure: bool, target: str, turn_on: bool, transaction_id: int = 1):
    port = config.PLC_PORT if target == "plc" else config.PROXY_PORT

    adu = build_write_coil_adu(
        transaction_id=transaction_id,
        unit_id=config.UNIT_ID,
        coil_address=config.VALVE_COIL_ADDRESS,
        turn_on=turn_on,
    )

    message = wrap(adu, config.SHARED_KEY) if secure else adu

    action = "OPEN" if turn_on else "CLOSE"
    log(f"Sending '{action} VALVE' command to {config.HOST}:{port} "
        f"(mode={'secure' if secure else 'legacy'}, via={target})")

    start = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((config.HOST, port))
        sock.sendall(message)
    elapsed_ms = (time.perf_counter() - start) * 1000
    log(f"Command sent in {elapsed_ms:.3f} ms")
    return elapsed_ms


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulated HMI / SCADA master")
    parser.add_argument("--mode", choices=["secure", "legacy"], default="secure")
    parser.add_argument("--target", choices=["plc", "proxy"], default="plc",
                         help="'plc' = send directly, 'proxy' = route through attacker proxy")
    parser.add_argument("--command", choices=["open", "close"], required=True)
    args = parser.parse_args()

    send_command(
        secure=(args.mode == "secure"),
        target=args.target,
        turn_on=(args.command == "open"),
    )
