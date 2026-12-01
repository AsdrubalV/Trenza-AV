"""Trenza-Sig: firma doble. Las DOS mitades deben validar.

    ML-DSA-65             retículos   (FIPS 204)
    SLH-DSA-SHA2-192s     hash        (FIPS 205)

Para falsificar hay que romper ambas. Cada mitad firma el mensaje precedido
por el hash de la clave pública compuesta, de modo que las mitades de dos
firmantes distintos no se pueden recombinar.
"""
from __future__ import annotations

import hashlib

from pqcrypto import InvalidSignatureError
from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_192s

_CTX_D = b"Trenza-Sig-v1/ML-DSA-65"
_CTX_S = b"Trenza-Sig-v1/SLH-DSA-SHA2-192s"

_D_PK, _D_SK, _D_SIG = (
    ml_dsa_65.PUBLIC_KEY_SIZE,
    ml_dsa_65.SECRET_KEY_SIZE,
    ml_dsa_65.SIGNATURE_SIZE,
)
_S_PK, _S_SK, _S_SIG = (
    slh_dsa_sha2_192s.PUBLIC_KEY_SIZE,
    slh_dsa_sha2_192s.SECRET_KEY_SIZE,
    slh_dsa_sha2_192s.SIGNATURE_SIZE,
)

PUBLIC_KEY_SIZE = _D_PK + _S_PK
SIGNATURE_SIZE = _D_SIG + _S_SIG
# La clave secreta lleva una copia de la pública para atar la firma a ella.
SECRET_KEY_SIZE = _D_SK + _S_SK + PUBLIC_KEY_SIZE


class InvalidSignature(Exception):
    """La firma no es válida para este mensaje y esta clave."""


def _bound(pk: bytes, message: bytes) -> bytes:
    return hashlib.sha3_256(pk).digest() + message


def keygen() -> tuple[bytes, bytes]:
    d_pk, d_sk = ml_dsa_65.keygen()
    s_pk, s_sk = slh_dsa_sha2_192s.keygen()
    pk = d_pk + s_pk
    return pk, d_sk + s_sk + pk


def sign(sk: bytes, message: bytes) -> bytes:
    if len(sk) != SECRET_KEY_SIZE:
        raise ValueError(f"la clave secreta debe medir {SECRET_KEY_SIZE} bytes")
    d_sk = sk[:_D_SK]
    s_sk = sk[_D_SK : _D_SK + _S_SK]
    pk = sk[_D_SK + _S_SK :]
    m = _bound(pk, message)
    return ml_dsa_65.sign(d_sk, m, _CTX_D) + slh_dsa_sha2_192s.sign(s_sk, m, _CTX_S)


def verify(pk: bytes, message: bytes, signature: bytes) -> None:
    """No devuelve nada si la firma es válida; lanza InvalidSignature si no."""
    if len(pk) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
        raise InvalidSignature("tamaño de clave o firma incorrecto")
    m = _bound(pk, message)
    # Se verifican siempre las dos mitades, sin cortar al primer fallo.
    ok = True
    for alg, key, part, ctx in (
        (ml_dsa_65, pk[:_D_PK], signature[:_D_SIG], _CTX_D),
        (slh_dsa_sha2_192s, pk[_D_PK:], signature[_D_SIG:], _CTX_S),
    ):
        try:
            alg.verify(key, m, part, ctx)
        except (InvalidSignatureError, ValueError):
            ok = False
    if not ok:
        raise InvalidSignature("la firma no valida en ambos esquemas")
