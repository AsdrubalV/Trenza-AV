"""Trenza-Sig: firma triple. Las TRES partes deben validar.

    Ed25519       curvas elípticas   (clásico)
    ML-DSA        retículos          (FIPS 204)
    SLH-DSA       funciones hash     (FIPS 205, variante SHAKE)

Los parámetros concretos los fija la suite (ver suites.py). Para falsificar
hay que romper las tres. Cada parte firma el mensaje precedido por el hash
de la clave pública compuesta, bajo un contexto propio, de modo que las
partes de dos firmantes distintos no se pueden recombinar.
"""
from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature as _EdInvalid
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pqcrypto import InvalidSignatureError

from .suites import (
    DEFAULT,
    ED25519_PUBLIC_KEY_SIZE as _E_PK,
    ED25519_SECRET_KEY_SIZE as _E_SK,
    ED25519_SIGNATURE_SIZE as _E_SIG,
    Suite,
)


class InvalidSignature(Exception):
    """La firma no es válida para este mensaje y esta clave."""


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _bound(pk: bytes, message: bytes) -> bytes:
    return hashlib.sha3_256(pk).digest() + message


def _ed_input(suite: Suite, bound: bytes) -> bytes:
    # Ed25519 puro no admite contexto: se antepone al mensaje.
    return _lp(suite.sig_context("Ed25519")) + bound


def keygen(*, suite: Suite = DEFAULT) -> tuple[bytes, bytes]:
    e_priv = Ed25519PrivateKey.generate()
    e_pk = e_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    e_sk = e_priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    d_pk, d_sk = suite.mldsa.keygen()
    s_pk, s_sk = suite.slh.keygen()
    pk = e_pk + d_pk + s_pk
    return pk, e_sk + d_sk + s_sk + pk


def sign(sk: bytes, message: bytes, *, suite: Suite = DEFAULT) -> bytes:
    if len(sk) != suite.sig_secret_key_size:
        raise ValueError(
            f"la clave secreta debe medir {suite.sig_secret_key_size} bytes"
        )
    d_end = _E_SK + suite.mldsa.SECRET_KEY_SIZE
    s_end = d_end + suite.slh.SECRET_KEY_SIZE
    e_sk, d_sk, s_sk, pk = sk[:_E_SK], sk[_E_SK:d_end], sk[d_end:s_end], sk[s_end:]

    m = _bound(pk, message)
    return (
        Ed25519PrivateKey.from_private_bytes(e_sk).sign(_ed_input(suite, m))
        + suite.mldsa.sign(d_sk, m, suite.sig_context(suite.mldsa_name))
        + suite.slh.sign(s_sk, m, suite.sig_context(suite.slh_name))
    )


def verify(
    pk: bytes, message: bytes, signature: bytes, *, suite: Suite = DEFAULT
) -> None:
    """No devuelve nada si la firma es válida; lanza InvalidSignature si no."""
    if (
        len(pk) != suite.sig_public_key_size
        or len(signature) != suite.sig_signature_size
    ):
        raise InvalidSignature("tamaño de clave o firma incorrecto para la suite")

    d_pk_end = _E_PK + suite.mldsa.PUBLIC_KEY_SIZE
    d_sig_end = _E_SIG + suite.mldsa.SIGNATURE_SIZE
    m = _bound(pk, message)

    # Se verifican siempre las tres partes, sin cortar al primer fallo.
    ok = True
    try:
        Ed25519PublicKey.from_public_bytes(pk[:_E_PK]).verify(
            signature[:_E_SIG], _ed_input(suite, m)
        )
    except (_EdInvalid, ValueError):
        ok = False
    for alg, key, part, name in (
        (suite.mldsa, pk[_E_PK:d_pk_end], signature[_E_SIG:d_sig_end], suite.mldsa_name),
        (suite.slh, pk[d_pk_end:], signature[d_sig_end:], suite.slh_name),
    ):
        try:
            alg.verify(key, m, part, suite.sig_context(name))
        except (InvalidSignatureError, ValueError):
            ok = False
    if not ok:
        raise InvalidSignature("la firma no valida en los tres esquemas")
