"""UI-agnostic Alice (STM32/offline) -> UART -> Bob/Eve AEAD demo backend."""

from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime
import math
import os
import random
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from crypto_core.protocol import ProtocolError

FAULT_NONE = "NONE"
FAULT_FAIL_OPEN = "FAIL_OPEN"
FAULT_ZERO_KEY = "ZERO_KEY"
FAULT_REUSE_IV = "REUSE_IV"
DEMO_FAULTS: tuple[str, ...] = (
    FAULT_NONE,
    FAULT_FAIL_OPEN,
    FAULT_ZERO_KEY,
    FAULT_REUSE_IV,
)

DEMO_IV_LEN = 12
DEMO_TAG_LEN = 16
DEMO_KEY_SIZES: dict[str, int] = {
    "AES128_GCM": 16,
    "AES256_GCM": 32,
    "CHACHA20_POLY1305": 32,
}
KNOWN_TELEMETRY_PREFIX = b'{"src":"STM32","temp_c":'


@dataclass(frozen=True)
class WirePacket:
    """One telemetry frame observed on the transmission channel (UART or offline simulation)."""

    source: str  # "STM32" | "OFFLINE"
    seq: int
    encrypted: bool
    algo: str
    mode: str
    fault: str
    temp_c: float
    vdda_mv: int
    raw_temp: int
    raw_vref: int
    cyc: int
    us: int
    iv: bytes
    aad: bytes
    ct: bytes
    tag: bytes
    received_at: str


@dataclass(frozen=True)
class BobResult:
    """Authorized receiver (Bob) verification and decryption outcome using key K."""

    ok: bool
    authenticated: bool
    status_text: str
    plaintext: bytes | None
    decoded_text: str
    detail: str


@dataclass(frozen=True)
class EveResult:
    """Unauthorized eavesdropper (Eve) observation without key K."""

    can_read_directly: bool
    cracked_by_zero_key: bool
    recovered_text: str | None
    raw_text_preview: str
    xor_with_prev: bytes | None
    leading_zero_xor_bytes: int
    summary: str


@dataclass(frozen=True)
class BitStats:
    """Bit and byte distribution statistics used by the histogram view."""

    total_bytes: int
    total_bits: int
    zeros: int
    ones: int
    zero_pct: float
    one_pct: float
    entropy_bits: float
    bins_16: list[int]


def generate_demo_key(algo: str) -> bytes:
    """Return a cryptographically random session key matching the chosen algorithm."""
    key_len = DEMO_KEY_SIZES.get(algo, 16)
    return os.urandom(key_len)


def format_hex_grouped(data: bytes, group: int = 2) -> str:
    """Format bytes as uppercase hex grouped by whitespace for display."""
    if not data:
        return "—"
    hx = data.hex().upper()
    step = group * 2
    return " ".join(hx[i : i + step] for i in range(0, len(hx), step))


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Return pairwise XOR of two byte strings truncated to the shorter length."""
    return bytes(x ^ y for x, y in zip(a, b))


def _make_aead(algo: str, key: bytes):
    if algo in ("AES128_GCM", "AES256_GCM"):
        return AESGCM(key)
    if algo == "CHACHA20_POLY1305":
        return ChaCha20Poly1305(key)
    raise ValueError(f"Nieobsługiwany algorytm demo: {algo}")


def _safe_ascii_preview(data: bytes) -> str:
    """Render arbitrary bytes safely without control chars breaking Tkinter text widgets."""
    chars: list[str] = []
    for b in data:
        if 32 <= b <= 126:
            chars.append(chr(b))
        else:
            chars.append("·")
    return "".join(chars)


def packet_from_mcu_response(res: dict[str, Any]) -> WirePacket:
    """Parse a verified STM32 DEMO JSON response into a WirePacket."""
    if res.get("status") != "ok":
        raise ProtocolError(f"Błąd odpowiedzi DEMO z MCU: {res}")

    return WirePacket(
        source="STM32",
        seq=int(res["seq"]),
        encrypted=bool(res["encrypted"]),
        algo=str(res["algo"]),
        mode=str(res["mode"]),
        fault=str(res.get("fault", FAULT_NONE)),
        temp_c=int(res.get("temp_x10", 0)) / 10.0,
        vdda_mv=int(res.get("vdda_mv", 3000)),
        raw_temp=int(res.get("raw_temp", 0)),
        raw_vref=int(res.get("raw_vref", 0)),
        cyc=int(res.get("cyc", 0)),
        us=int(res.get("us", 0)),
        iv=bytes.fromhex(res.get("iv", "")),
        aad=bytes.fromhex(res.get("aad", "")),
        ct=bytes.fromhex(res.get("ct", "")),
        tag=bytes.fromhex(res.get("tag", "")),
        received_at=datetime.now().strftime("%H:%M:%S"),
    )


def build_offline_packet(
    encrypted: bool,
    algo: str,
    mode: str,
    fault: str,
    key: bytes,
    seq: int,
    prev_temp_c: float | None = None,
    sysclk_hz: int = 96_000_000,
) -> WirePacket:
    """Generate a realistic offline Vsense telemetry packet using cryptography."""
    base_temp = prev_temp_c if prev_temp_c is not None else 27.4
    temp_c = round(max(18.0, min(65.0, base_temp + random.uniform(-0.4, 0.5))), 1)
    vdda_mv = 3296 + random.randint(-6, 6)
    raw_temp = int(round(1380 + (temp_c - 25.0) * 4.1))
    raw_vref = 1528 + random.randint(-2, 2)

    pt_str = (
        f'{{"src":"STM32","temp_c":{temp_c:.1f},'
        f'"vdda_mv":{vdda_mv},"raw":{raw_temp},"seq":{seq}}}'
    )
    pt = pt_str.encode("utf-8")
    aad = f"DEV=STM32U385;SEQ={seq}".encode("utf-8")

    if not encrypted or fault == FAULT_FAIL_OPEN:
        return WirePacket(
            source="OFFLINE",
            seq=seq,
            encrypted=False,
            algo=algo,
            mode=mode,
            fault=fault,
            temp_c=temp_c,
            vdda_mv=vdda_mv,
            raw_temp=raw_temp,
            raw_vref=raw_vref,
            cyc=0,
            us=0,
            iv=b"",
            aad=aad,
            ct=pt,
            tag=b"",
            received_at=datetime.now().strftime("%H:%M:%S"),
        )

    expected_len = DEMO_KEY_SIZES[algo]
    eff_key = bytes(expected_len) if fault == FAULT_ZERO_KEY else key
    if len(eff_key) != expected_len:
        raise ValueError(f"Klucz dla {algo} musi mieć długość {expected_len} B.")

    iv = bytes(DEMO_IV_LEN) if fault == FAULT_REUSE_IV else os.urandom(DEMO_IV_LEN)
    aead = _make_aead(algo, eff_key)
    t0 = time.perf_counter_ns()
    ct_and_tag = aead.encrypt(iv, pt, aad)
    elapsed_ns = max(0, time.perf_counter_ns() - t0)
    ct = ct_and_tag[:-DEMO_TAG_LEN]
    tag = ct_and_tag[-DEMO_TAG_LEN:]
    us = round(elapsed_ns / 1000.0)
    cyc = round((elapsed_ns / 1_000_000_000.0) * sysclk_hz)

    return WirePacket(
        source="OFFLINE",
        seq=seq,
        encrypted=True,
        algo=algo,
        mode=mode,
        fault=fault,
        temp_c=temp_c,
        vdda_mv=vdda_mv,
        raw_temp=raw_temp,
        raw_vref=raw_vref,
        cyc=cyc,
        us=us,
        iv=iv,
        aad=aad,
        ct=ct,
        tag=tag,
        received_at=datetime.now().strftime("%H:%M:%S"),
    )


def _flip_one_bit(data: bytes, index: int) -> bytes:
    if not data:
        return data
    idx = max(0, min(len(data) - 1, index))
    buf = bytearray(data)
    buf[idx] ^= 0x01
    return bytes(buf)


def tamper_packet(pkt: WirePacket, target: str) -> WirePacket:
    """Return a copy of pkt with one bit flipped in CT, TAG, or AAD."""
    t = target.upper()
    if t == "CT":
        # Flip near the payload middle (temperature digits / text) for clear plain-mode demo.
        idx = min(len(pkt.ct) - 1, 25) if len(pkt.ct) > 25 else len(pkt.ct) // 2
        return replace(pkt, ct=_flip_one_bit(pkt.ct, idx))
    if t == "TAG":
        return replace(pkt, tag=_flip_one_bit(pkt.tag, 0))
    if t == "AAD":
        return replace(pkt, aad=_flip_one_bit(pkt.aad, len(pkt.aad) - 1))
    raise ValueError(f"Nieznany cel modyfikacji: {target}")


def bob_receive(pkt: WirePacket, key: bytes) -> BobResult:
    """Decode (plain) or verify + decrypt (AEAD) a received WirePacket using Bob's key K."""
    if not pkt.encrypted:
        text = pkt.ct.decode("utf-8", errors="replace")
        detail = (
            "Odebrano jako tekst jawny (brak szyfrowania i tagu uwierzytelniającego). "
            "Ewentualna zmiana bitów w torze nie jest wykrywana."
        )
        if pkt.fault == FAULT_FAIL_OPEN:
            detail = (
                "UWAGA: Nadawca zaliczył błąd inicjalizacji (fail-open) i wysłał dane jawnie "
                "bez szyfrowania ani uwierzytelniania!"
            )
        return BobResult(
            ok=True,
            authenticated=False,
            status_text="ODEBRANO JAWNIE (brak auth)",
            plaintext=pkt.ct,
            decoded_text=text,
            detail=detail,
        )

    expected_len = DEMO_KEY_SIZES.get(pkt.algo, len(key))
    if len(key) != expected_len:
        return BobResult(
            ok=False,
            authenticated=False,
            status_text="BŁĄD KLUCZA",
            plaintext=None,
            decoded_text="",
            detail=f"Oczekiwano klucza {expected_len} B dla {pkt.algo}, podano {len(key)} B.",
        )

    try:
        aead = _make_aead(pkt.algo, key)
        pt = aead.decrypt(pkt.iv, pkt.ct + pkt.tag, pkt.aad)
        return BobResult(
            ok=True,
            authenticated=True,
            status_text="OK — odszyfrowano i zweryfikowano tag",
            plaintext=pt,
            decoded_text=pt.decode("utf-8", errors="replace"),
            detail=f"Autentyczność i poufność potwierdzone ({pkt.algo}, cryptography).",
        )
    except InvalidTag:
        return BobResult(
            ok=False,
            authenticated=False,
            status_text="ODRZUCONO — błąd uwierzytelniania (InvalidTag)",
            plaintext=None,
            decoded_text="",
            detail=(
                "Integralność pakietu została naruszona (zmieniony szyfrogram, tag lub AAD) "
                "albo użyto niezgodnego klucza — Bob odrzuca ramkę."
            ),
        )


def eve_intercept(
    pkt: WirePacket,
    prev_same_iv: WirePacket | None = None,
    known_prefix: bytes = KNOWN_TELEMETRY_PREFIX,
) -> EveResult:
    """Analyze what an eavesdropper without key K can extract from the wire packet."""
    preview = _safe_ascii_preview(pkt.ct)

    if not pkt.encrypted:
        reason = (
            "Błąd fail-open po stronie nadawcy! "
            if pkt.fault == FAULT_FAIL_OPEN
            else "Transmisja nieszyfrowana — "
        )
        return EveResult(
            can_read_directly=True,
            cracked_by_zero_key=False,
            recovered_text=pkt.ct.decode("utf-8", errors="replace"),
            raw_text_preview=preview,
            xor_with_prev=None,
            leading_zero_xor_bytes=0,
            summary=f"{reason}Eve odczytuje pełną wiadomość wprost z toru UART!",
        )

    # Active attack 1: try uninitialized all-zero key.
    zero_key = bytes(DEMO_KEY_SIZES.get(pkt.algo, 16))
    try:
        aead = _make_aead(pkt.algo, zero_key)
        pt = aead.decrypt(pkt.iv, pkt.ct + pkt.tag, pkt.aad)
        return EveResult(
            can_read_directly=False,
            cracked_by_zero_key=True,
            recovered_text=pt.decode("utf-8", errors="replace"),
            raw_text_preview=preview,
            xor_with_prev=None,
            leading_zero_xor_bytes=0,
            summary=(
                "ZŁAMANO KLUCZEM ZEROWYM (0x00...)! Nadawca nie zainicjalizował klucza — "
                "mimo losowego wyglądu histogramu Eve odczytuje całą wiadomość."
            ),
        )
    except InvalidTag:
        pass

    # Active attack 2: detect IV/nonce reuse across consecutive packets (C1 XOR C2 = P1 XOR P2).
    if (
        prev_same_iv is not None
        and prev_same_iv.encrypted
        and prev_same_iv.algo == pkt.algo
        and prev_same_iv.iv == pkt.iv
        and len(prev_same_iv.ct) > 0
    ):
        xored = xor_bytes(prev_same_iv.ct, pkt.ct)
        leading_zeros = 0
        for b in xored:
            if b == 0:
                leading_zeros += 1
            else:
                break
        prefix_hit = leading_zeros >= min(8, len(known_prefix))
        if prefix_hit:
            summary = (
                f"WYKRYTO PONOWNE UŻYCIE IV/Nonce! C1 ⊕ C2 = P1 ⊕ P2 ma {leading_zeros} "
                f"początkowych bajtów 0x00 — strumień klucza powtórzył się. "
                f"Znając prefiks lub jedną ramkę P1, Eve odzyskuje kolejne dane bez klucza K."
            )
        else:
            summary = (
                f"WYKRYTO PONOWNE UŻYCIE IV/Nonce ({pkt.iv.hex().upper()})! "
                f"C1 ⊕ C2 usuwa strumień klucza (przełącz histogram na widok C1 ⊕ C2)."
            )
        return EveResult(
            can_read_directly=False,
            cracked_by_zero_key=False,
            recovered_text=None,
            raw_text_preview=preview,
            xor_with_prev=xored,
            leading_zero_xor_bytes=leading_zeros,
            summary=summary,
        )

    aad_note = f" Widzi jedynie jawny nagłówek AAD ({pkt.aad.decode('utf-8', errors='replace')})." if pkt.aad else ""
    if pkt.fault == FAULT_REUSE_IV:
        return EveResult(
            can_read_directly=False,
            cracked_by_zero_key=False,
            recovered_text=None,
            raw_text_preview=preview,
            xor_with_prev=None,
            leading_zero_xor_bytes=0,
            summary=(
                "Wyślij jeszcze jedną ramkę z tym samym IV=00..00, "
                "aby zobaczyć atak C1 ⊕ C2 = P1 ⊕ P2." + aad_note
            ),
        )

    return EveResult(
        can_read_directly=False,
        cracked_by_zero_key=False,
        recovered_text=None,
        raw_text_preview=preview,
        xor_with_prev=None,
        leading_zero_xor_bytes=0,
        summary=f"Dane poufne — Eve bez klucza K widzi tylko losowo wyglądający szyfrogram.{aad_note}",
    )


def compute_bit_stats(data: bytes) -> BitStats:
    """Compute 0/1 bit counts, percentages, Shannon entropy (bits/byte), and 16 hex-range bins."""
    total_bytes = len(data)
    total_bits = total_bytes * 8
    if total_bytes == 0:
        return BitStats(
            total_bytes=0,
            total_bits=0,
            zeros=0,
            ones=0,
            zero_pct=0.0,
            one_pct=0.0,
            entropy_bits=0.0,
            bins_16=[0] * 16,
        )

    ones = sum(b.bit_count() for b in data)
    zeros = total_bits - ones
    zero_pct = (zeros / total_bits) * 100.0
    one_pct = (ones / total_bits) * 100.0

    counts = Counter(data)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / total_bytes
        entropy -= p * math.log2(p)

    bins_16 = [0] * 16
    for b in data:
        bins_16[b >> 4] += 1

    return BitStats(
        total_bytes=total_bytes,
        total_bits=total_bits,
        zeros=zeros,
        ones=ones,
        zero_pct=zero_pct,
        one_pct=one_pct,
        entropy_bits=entropy,
        bins_16=bins_16,
    )
