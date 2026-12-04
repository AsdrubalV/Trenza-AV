"""Trenza-KEM: encapsulación de clave híbrida de tres familias.

    X25519        curvas elípticas      (clásico)
    ML-KEM        retículos             (FIPS 203)
    HQC           códigos correctores

Los parámetros concretos los fija la suite (ver suites.py). Los tres
secretos se mezclan con SHA3-256 junto con el texto cifrado y la clave
pública completos. La intención de diseño: la clave resultante se mantiene
secreta mientras AL MENOS UNO de los tres componentes resista. Esa
propiedad NO está demostrada formalmente para este combinador.
"""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from .suites import DEFAULT, X25519_SIZE, Suite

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


def combine(
    ss_x: bytes,
    ss_m: bytes,
    ss_h: bytes,
    *,
    ct: bytes,
    pk: bytes,
    suite: Suite = DEFAULT,
) -> bytes:
    """Mezcla los tres secretos en una sola clave de 32 bytes."""
    h = hashlib.sha3_256()
    h.update(_lp(suite.kem_label))
    h.update(_lp(ss_x))
    h.update(_lp(ss_m))
    h.update(_lp(ss_h))
    h.update(hashlib.sha3_256(ct).digest())
    h.update(hashlib.sha3_256(pk).digest())
    return h.digest()


def keygen(*, suite: Suite = DEFAULT) -> tuple[bytes, bytes]:
    x_priv = X25519PrivateKey.generate()
    x_pk = x_priv.public_key().public_bytes(*_RAW)
    x_sk = x_priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    m_pk, m_sk = suite.mlkem.keygen()
    h_pk, h_sk = suite.hqc.keygen()
    pk = x_pk + m_pk + h_pk
    return pk, x_sk + m_sk + h_sk + pk


def encaps(pk: bytes, *, suite: Suite = DEFAULT) -> tuple[bytes, bytes]:
    if len(pk) != suite.kem_public_key_size:
        raise ValueError(
            f"la clave pública debe medir {suite.kem_public_key_size} bytes"
        )
    x_pk, m_pk, h_pk = _split(
        pk, X25519_SIZE, suite.mlkem.PUBLIC_KEY_SIZE, suite.hqc.PUBLIC_KEY_SIZE
    )

    eph = X25519PrivateKey.generate()
    x_ct = eph.public_key().public_bytes(*_RAW)
    try:
        ss_x = eph.exchange(X25519PublicKey.from_public_bytes(x_pk))
    except ValueError as exc:
        raise ValueError("clave pública X25519 inválida") from exc
    m_ct, ss_m = suite.mlkem.encaps(m_pk)
    h_ct, ss_h = suite.hqc.encaps(h_pk)

    ct = x_ct + m_ct + h_ct
    return ct, combine(ss_x, ss_m, ss_h, ct=ct, pk=pk, suite=suite)


def decaps(sk: bytes, ct: bytes, *, suite: Suite = DEFAULT) -> bytes:
    if len(sk) != suite.kem_secret_key_size:
        raise ValueError(
            f"la clave secreta debe medir {suite.kem_secret_key_size} bytes"
        )
    if len(ct) != suite.kem_ciphertext_size:
        raise ValueError(
            f"el texto cifrado debe medir {suite.kem_ciphertext_size} bytes"
        )
    x_sk, m_sk, h_sk, pk = _split(
        sk,
        X25519_SIZE,
        suite.mlkem.SECRET_KEY_SIZE,
        suite.hqc.SECRET_KEY_SIZE,
        suite.kem_public_key_size,
    )
    x_ct, m_ct, h_ct = _split(
        ct, X25519_SIZE, suite.mlkem.CIPHERTEXT_SIZE, suite.hqc.CIPHERTEXT_SIZE
    )

    try:
        ss_x = X25519PrivateKey.from_private_bytes(x_sk).exchange(
            X25519PublicKey.from_public_bytes(x_ct)
        )
    except ValueError as exc:
        raise DecapsulationError("componente X25519 inválido") from exc
    ss_m = suite.mlkem.decaps(m_sk, m_ct)
    ss_h = suite.hqc.decaps(h_sk, h_ct)
    return combine(ss_x, ss_m, ss_h, ct=ct, pk=pk, suite=suite)
