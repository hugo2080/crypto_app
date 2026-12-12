"""UART text/JSON framing and IEEE 802.3 CRC-32 helpers shared by CLI and GUI."""

from typing import Any
import json
import zlib

CRC32_HEX_LEN = 8
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class ProtocolError(RuntimeError):
    """Raised when an MCU UART response frame violates framing or JSON syntax."""


class CrcMismatchError(ProtocolError):
    """Raised when a received '@<JSON>|<CRC>' frame fails CRC-32 verification."""

    def __init__(self, expected_crc: int, received_crc: int, raw_line: str) -> None:
        self.expected_crc = expected_crc
        self.received_crc = received_crc
        self.raw_line = raw_line
        super().__init__(
            f"Błąd sumy kontrolnej CRC! Oczekiwano {expected_crc:08X}, otrzymano {received_crc:08X}"
        )


def calc_crc32(data: bytes) -> int:
    """Compute unsigned IEEE 802.3 CRC-32 matching STM32 hardware CRC after XOROUT."""
    return zlib.crc32(data) & 0xFFFFFFFF


def pack_command(cmd: str) -> tuple[bytes, str]:
    """Trim command, extract expected_cmd token, and append '|<CRC32_HEX8>\\n'."""
    clean_cmd = cmd.strip()
    if not clean_cmd:
        raise ValueError("Komenda nie może być pusta.")
    if "\n" in clean_cmd or "\r" in clean_cmd:
        raise ValueError("Komenda UART musi mieścić się w jednej linii.")

    # Resolve expected_cmd before appending '|<CRC>' because single-word commands have no spaces.
    expected_cmd = clean_cmd.split()[0].lower()
    crc = calc_crc32(clean_cmd.encode("ascii"))
    frame = f"{clean_cmd}|{crc:08X}\n".encode("ascii")
    return frame, expected_cmd


def unpack_response(line: str) -> dict[str, Any]:
    """Strip '@', verify trailing '|<CRC32_HEX8>', and decode the JSON object."""
    if not line.startswith("@"):
        raise ValueError(f"Oczekiwano ramki z prefiksem '@': {line!r}")

    body = line[1:]
    # Split from the right so any '|' inside error/log strings does not break framing.
    parts = body.rsplit("|", 1)
    if len(parts) != 2:
        raise ProtocolError(
            f"Brak separatora CRC '|' w odpowiedzi (sprawdź wgrany firmware): {line!r}"
        )

    json_str, crc_hex = parts

    # Check raw hex digits explicitly so int(..., 16) cannot accept '+', '-', '_', or spaces.
    if len(crc_hex) != CRC32_HEX_LEN or any(ch not in HEX_DIGITS for ch in crc_hex):
        raise ProtocolError(
            f"Nieprawidłowy format CRC (oczekiwano 8 znaków HEX): {crc_hex!r}"
        )

    received_crc = int(crc_hex, 16)
    calculated_crc = calc_crc32(json_str.encode("utf-8"))
    if calculated_crc != received_crc:
        raise CrcMismatchError(calculated_crc, received_crc, line)

    # Parse JSON only after frame checksum integrity is confirmed.
    try:
        return json.loads(json_str)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"Uszkodzony JSON z MCU: {line}") from exc
