"""Trenza-KEM: encapsulación de clave híbrida de tres familias.

    X25519        curvas elípticas      (clásico)
    ML-KEM-768    retículos             (FIPS 203)
    HQC-192       códigos correctores

Los tres secretos se mezclan con SHA3-256 junto con el texto cifrado y la
clave pública completos. La intención de diseño: la clave resultante se
mantiene secreta mientras AL MENOS UNO de los tres componentes resista.
Esa propiedad NO está demostrada formalmente para este combinador.
"""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from pqcrypto.kem import hqc_192, ml_kem_768

LABEL = b"Trenza-KEM-v1/X25519+ML-KEM-768+HQC-192"

_X_PK = _X_SK = _X_CT = 32
_M_PK, _M_SK, _M_CT = (
    ml_kem_768.PUBLIC_KEY_SIZE,
    ml_kem_768.SECRET_KEY_SIZE,
    ml_kem_768.CIPHERTEXT_SIZE,
)
_H_PK, _H_SK, _H_CT = (
    hqc_192.PUBLIC_KEY_SIZE,
    hqc_192.SECRET_KEY_SIZE,
    hqc_192.CIPHERTEXT_SIZE,
)

PUBLIC_KEY_SIZE = _X_PK + _M_PK + _H_PK
CIPHERTEXT_SIZE = _X_CT + _M_CT + _H_CT
# La clave secreta lleva una copia de la pública: el combinador la necesita.
SECRET_KEY_SIZE = _X_SK + _M_SK + _H_SK + PUBLIC_KEY_SIZE
SHARED_SECRET_SIZE = 32

_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class DecapsulationError(Exception):
    """El texto cifrado es inválido para el componente X25519."""


def _split(data: bytes, *sizes: int) -> list[bytes]:
    parts, offset = [], 0
    for size in sizes:
        parts.append(data[offset : offset + size])
        offset += size
    return parts


def _lp(data: bytes) -> bytes:
    """Prefijo de longitud: evita ambigüedad al concatenar campos."""
    return len(data).to_bytes(4, "big") + data


def combine(ss_x: bytes, ss_m: bytes, ss_h: bytes, *, ct: bytes, pk: bytes) -> bytes:
    """Mezcla los tres secretos en una sola clave de 32 bytes."""
    h = hashlib.sha3_256()
    h.update(_lp(LABEL))
    h.update(_lp(ss_x))
    h.update(_lp(ss_m))
    h.update(_lp(ss_h))
    h.update(hashlib.sha3_256(ct).digest())
    h.update(hashlib.sha3_256(pk).digest())
    return h.digest()


def keygen() -> tuple[bytes, bytes]:
    x_priv = X25519PrivateKey.generate()
    x_pk = x_priv.public_key().public_bytes(*_RAW)
    x_sk = x_priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    m_pk, m_sk = ml_kem_768.keygen()
    h_pk, h_sk = hqc_192.keygen()
    pk = x_pk + m_pk + h_pk
    return pk, x_sk + m_sk + h_sk + pk


def encaps(pk: bytes) -> tuple[bytes, bytes]:
    if len(pk) != PUBLIC_KEY_SIZE:
        raise ValueError(f"la clave pública debe medir {PUBLIC_KEY_SIZE} bytes")
    x_pk, m_pk, h_pk = _split(pk, _X_PK, _M_PK, _H_PK)

    eph = X25519PrivateKey.generate()
    x_ct = eph.public_key().public_bytes(*_RAW)
    try:
        ss_x = eph.exchange(X25519PublicKey.from_public_bytes(x_pk))
    except ValueError as exc:
        raise ValueError("clave pública X25519 inválida") from exc
    m_ct, ss_m = ml_kem_768.encaps(m_pk)
    h_ct, ss_h = hqc_192.encaps(h_pk)

    ct = x_ct + m_ct + h_ct
    return ct, combine(ss_x, ss_m, ss_h, ct=ct, pk=pk)


def decaps(sk: bytes, ct: bytes) -> bytes:
    if len(sk) != SECRET_KEY_SIZE:
        raise ValueError(f"la clave secreta debe medir {SECRET_KEY_SIZE} bytes")
    if len(ct) != CIPHERTEXT_SIZE:
        raise ValueError(f"el texto cifrado debe medir {CIPHERTEXT_SIZE} bytes")
    x_sk, m_sk, h_sk, pk = _split(sk, _X_SK, _M_SK, _H_SK, PUBLIC_KEY_SIZE)
    x_ct, m_ct, h_ct = _split(ct, _X_CT, _M_CT, _H_CT)

    try:
        ss_x = X25519PrivateKey.from_private_bytes(x_sk).exchange(
            X25519PublicKey.from_public_bytes(x_ct)
        )
    except ValueError as exc:
        raise DecapsulationError("componente X25519 inválido") from exc
    ss_m = ml_kem_768.decaps(m_sk, m_ct)
    ss_h = hqc_192.decaps(h_sk, h_ct)
    return combine(ss_x, ss_m, ss_h, ct=ct, pk=pk)
