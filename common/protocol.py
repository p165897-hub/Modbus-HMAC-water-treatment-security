"""
protocol.py

Custom lightweight Modbus/TCP-style Protocol Data Unit (PDU) encoder/decoder,
plus an HMAC-SHA256 based authentication wrapper.

This is a from-scratch implementation (not using an off-the-shelf Modbus
library's authentication features) built specifically for this project so
that the HMAC "wrapper" is a genuine custom protocol layer, not a
configuration flag on an existing library.

Modbus/TCP ADU layout (real spec, simplified to what this project needs):

    MBAP Header (7 bytes)
        Transaction ID   : 2 bytes
        Protocol ID      : 2 bytes  (always 0x0000 for Modbus)
        Length           : 2 bytes  (number of following bytes: unit id + PDU)
        Unit ID          : 1 byte
    PDU
        Function Code    : 1 byte   (0x05 = Write Single Coil)
        Data             : Address (2 bytes) + Value (2 bytes)

HMAC wrapper:

    Wrapped message = ADU (as above) || HMAC-SHA256(ADU, shared_key)  [32 bytes]

The receiver recomputes the HMAC over the received ADU bytes and compares it
(constant-time) against the trailing 32 bytes. If they don't match, the
command is rejected -- this is what defeats a MITM attacker who can modify
the ADU in transit but does not know the shared secret key.
"""

import hmac
import hashlib
import struct

PROTOCOL_ID = 0x0000
HMAC_DIGEST_SIZE = 32  # SHA-256 output size in bytes

# Modbus function codes relevant to this project
FUNC_WRITE_SINGLE_COIL = 0x05

COIL_ON = 0xFF00
COIL_OFF = 0x0000


class ModbusFormatError(Exception):
    """Raised when an ADU is structurally invalid."""


class AuthenticationError(Exception):
    """Raised when the HMAC tag does not match -- possible tampering."""


def build_write_coil_adu(transaction_id: int, unit_id: int, coil_address: int, turn_on: bool) -> bytes:
    """
    Builds a Modbus/TCP ADU for a 'Write Single Coil' command (Function Code 0x05).
    This is the command type used to open/close the simulated valve.
    """
    value = COIL_ON if turn_on else COIL_OFF
    pdu = struct.pack(">BHH", FUNC_WRITE_SINGLE_COIL, coil_address, value)
    unit_and_pdu = struct.pack(">B", unit_id) + pdu
    length = len(unit_and_pdu)
    mbap = struct.pack(">HHH", transaction_id, PROTOCOL_ID, length)
    return mbap + unit_and_pdu


def parse_write_coil_adu(adu: bytes) -> dict:
    """
    Parses a Modbus/TCP ADU and returns its fields as a dict.
    Only supports Write Single Coil (0x05), which is all this project needs.
    """
    if len(adu) < 12:
        raise ModbusFormatError(f"ADU too short: {len(adu)} bytes")

    transaction_id, protocol_id, length = struct.unpack(">HHH", adu[0:6])
    unit_id = adu[6]
    function_code = adu[7]

    if protocol_id != PROTOCOL_ID:
        raise ModbusFormatError(f"Unexpected protocol id: {protocol_id}")
    if function_code != FUNC_WRITE_SINGLE_COIL:
        raise ModbusFormatError(f"Unsupported function code: {function_code:#x}")

    coil_address, value = struct.unpack(">HH", adu[8:12])

    return {
        "transaction_id": transaction_id,
        "unit_id": unit_id,
        "function_code": function_code,
        "coil_address": coil_address,
        "value": value,
        "turn_on": value == COIL_ON,
    }


def sign(adu: bytes, key: bytes) -> bytes:
    """Computes the HMAC-SHA256 tag for an ADU under the given shared key."""
    return hmac.new(key, adu, hashlib.sha256).digest()


def wrap(adu: bytes, key: bytes) -> bytes:
    """Appends an HMAC-SHA256 tag to an ADU. This is what goes on the wire."""
    tag = sign(adu, key)
    return adu + tag


def unwrap(message: bytes, key: bytes) -> bytes:
    """
    Splits a wrapped message into ADU + tag, verifies the tag, and returns
    the ADU if valid. Raises AuthenticationError if the tag does not match,
    which is the signal that the message was tampered with in transit.
    """
    if len(message) < HMAC_DIGEST_SIZE + 1:
        raise ModbusFormatError("Message too short to contain a valid HMAC tag")

    adu = message[:-HMAC_DIGEST_SIZE]
    received_tag = message[-HMAC_DIGEST_SIZE:]
    expected_tag = sign(adu, key)

    # constant-time comparison to avoid timing side-channels
    if not hmac.compare_digest(received_tag, expected_tag):
        raise AuthenticationError("HMAC verification failed: message may have been tampered with")

    return adu
