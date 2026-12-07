"""Trenza-KEM: encapsulación de clave híbrida de tres familias.

    X448          curvas elípticas      (clásico, ~224 bits)
    ML-KEM        retículos             (FIPS 203)
    HQC           códigos correctores

Los parámetros concretos los fija la suite (ver suites.py).

Combinador
----------
Sigue la forma de NIST SP 800-227, sección 4.6, ecuación (15), extendida de
dos a tres componentes:

    K = SHA3-256( K1, K2, K3, c1, c2, c3, ek1, ek2, ek3, domain_sep )

donde Ki son los secretos de cada componente, ci sus textos cifrados, eki
sus claves públicas y domain_sep identifica el esquema compuesto. Las comas
significan que cada entrada se codifica por separado: aquí, con un prefijo
de longitud de 4 bytes (big-endian) delante de cada una.

Para el componente X448, que es un intercambio Diffie-Hellman y no un KEM,
el "texto cifrado" es la clave pública efímera del emisor y la "clave
pública" es la del receptor.

La intención de diseño es que la clave resultante se mantenga secreta
mientras AL MENOS UNO de los tres componentes resista. La demostración
citada por la norma cubre dos componentes KEM en el modelo de oráculo
aleatorio; esta extensión a tres, con un componente Diffie-Hellman, NO
tiene demostración propia.
"""
from __future__ import annotations

import hashlib
from collections.abc import Sequence

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x448 import (
    X448PrivateKey,
    X448PublicKey,
)

from .suites import DEFAULT, X448_SIZE, Suite

SHARED_SECRET_SIZE = 32

_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class DecapsulationError(Exception):
    """El texto cifrado es inválido para el componente X448."""


def _split(data: bytes, *sizes: int) -> tuple[bytes, ...]:
    parts, offset = [], 0
    for size in sizes:
        parts.append(data[offset : offset + size])
        offset += size
    return tuple(parts)


def _lp(data: bytes) -> bytes:
    """Codifica una entrada por separado: longitud (4 bytes) + contenido."""
    return len(data).to_bytes(4, "big") + data


def _split_public_key(pk: bytes, suite: Suite) -> tuple[bytes, ...]:
    return _split(
        pk, X448_SIZE, suite.mlkem.PUBLIC_KEY_SIZE, suite.hqc.PUBLIC_KEY_SIZE
    )


def _split_ciphertext(ct: bytes, suite: Suite) -> tuple[bytes, ...]:
    return _split(
        ct, X448_SIZE, suite.mlkem.CIPHERTEXT_SIZE, suite.hqc.CIPHERTEXT_SIZE
    )


def combine(
    secrets: Sequence[bytes],
    ciphertexts: Sequence[bytes],
    public_keys: Sequence[bytes],
    *,
    suite: Suite = DEFAULT,
) -> bytes:
    """SP 800-227 ec. (15): H(K1,K2,K3, c1,c2,c3, ek1,ek2,ek3, domain_sep).

    El orden de los componentes es siempre X448, ML-KEM, HQC.
    """
    if not (len(secrets) == len(ciphertexts) == len(public_keys) == 3):
        raise ValueError("el combinador necesita exactamente tres componentes")
    h = hashlib.sha3_256()
    for value in (*secrets, *ciphertexts, *public_keys, suite.kem_domain_separator):
        h.update(_lp(value))
    return h.digest()


def keygen(*, suite: Suite = DEFAULT) -> tuple[bytes, bytes]:
    x_priv = X448PrivateKey.generate()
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
    x_pk, m_pk, h_pk = _split_public_key(pk, suite)

    eph = X448PrivateKey.generate()
    x_ct = eph.public_key().public_bytes(*_RAW)
    try:
        ss_x = eph.exchange(X448PublicKey.from_public_bytes(x_pk))
    except ValueError as exc:
        raise ValueError("clave pública X448 inválida") from exc
    m_ct, ss_m = suite.mlkem.encaps(m_pk)
    h_ct, ss_h = suite.hqc.encaps(h_pk)

    key = combine(
        (ss_x, ss_m, ss_h), (x_ct, m_ct, h_ct), (x_pk, m_pk, h_pk), suite=suite
    )
    return x_ct + m_ct + h_ct, key


def component_secrets(
    sk: bytes, ct: bytes, *, suite: Suite = DEFAULT
) -> tuple[bytes, bytes, bytes]:
    """Desencapsula cada componente por separado (X448, ML-KEM, HQC)."""
    if len(sk) != suite.kem_secret_key_size:
        raise ValueError(
            f"la clave secreta debe medir {suite.kem_secret_key_size} bytes"
        )
    if len(ct) != suite.kem_ciphertext_size:
        raise ValueError(
            f"el texto cifrado debe medir {suite.kem_ciphertext_size} bytes"
        )
    x_sk, m_sk, h_sk, _pk = _split(
        sk,
        X448_SIZE,
        suite.mlkem.SECRET_KEY_SIZE,
        suite.hqc.SECRET_KEY_SIZE,
        suite.kem_public_key_size,
    )
    x_ct, m_ct, h_ct = _split_ciphertext(ct, suite)

    try:
        ss_x = X448PrivateKey.from_private_bytes(x_sk).exchange(
            X448PublicKey.from_public_bytes(x_ct)
        )
    except ValueError as exc:
        raise DecapsulationError("componente X448 inválido") from exc
    return ss_x, suite.mlkem.decaps(m_sk, m_ct), suite.hqc.decaps(h_sk, h_ct)


def decaps(sk: bytes, ct: bytes, *, suite: Suite = DEFAULT) -> bytes:
    secrets = component_secrets(sk, ct, suite=suite)
    pk = sk[-suite.kem_public_key_size :]
    return combine(
        secrets,
        _split_ciphertext(ct, suite),
        _split_public_key(pk, suite),
        suite=suite,
    )
