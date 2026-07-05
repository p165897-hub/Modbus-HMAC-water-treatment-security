"""
config.py

Shared configuration for the demo. In a real deployment the shared key
would be provisioned securely (e.g., via a hardware security module or
secure key exchange), never hardcoded. It is hardcoded here only because
this is a lab/simulation environment.
"""

# --- Network layout ---
# HMI (master)  --port PLC_PORT-->        PLC (slave)                 [direct / no attacker]
# HMI (master)  --port PROXY_PORT-->  MITM proxy  --port PLC_PORT-->  PLC (slave)  [attack scenario]

HOST = "127.0.0.1"
PLC_PORT = 5502      # real PLC (slave) listens here
PROXY_PORT = 5503    # attacker's proxy listens here (HMI is pointed here during the attack demo)

# --- Shared secret key for HMAC-SHA256 ---
# 32 bytes, would be provisioned out-of-band in a real deployment.
SHARED_KEY = b"industrial-hmac-demo-shared-key"

UNIT_ID = 1
VALVE_COIL_ADDRESS = 0x0001
