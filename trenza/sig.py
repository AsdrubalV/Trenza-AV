"""Trenza-Sig: SLH-DSA (FIPS 205, variante SHAKE) sin modificar.

No hay construcción propia. La firma es la que produce el algoritmo
estándar, con la cadena de contexto de la suite como única particularidad,
de modo que sus propiedades de seguridad son las de FIPS 205 y no las de
una composición sin analizar.

Las versiones 0.1 y 0.2 combinaban varias firmas. Se abandonó: las firmas
compuestas son un área inmadura y una combinación propia puede debilitar
las propiedades de los algoritmos que combina.

Regla de uso: una clave de firma de Trenza-AV no debe usarse para firmar en
ningún otro protocolo ni contexto.
"""
from __future__ import annotations

from pqcrypto import InvalidSignatureError

from .suites import DEFAULT, Suite


class InvalidSignature(Exception):
    """La firma no es válida para este mensaje y esta clave."""


def keygen(*, suite: Suite = DEFAULT) -> tuple[bytes, bytes]:
    return suite.slh.keygen()


def sign(sk: bytes, message: bytes, *, suite: Suite = DEFAULT) -> bytes:
    if len(sk) != suite.sig_secret_key_size:
        raise ValueError(
            f"la clave secreta debe medir {suite.sig_secret_key_size} bytes"
        )
    return suite.slh.sign(sk, message, suite.sig_context)


def verify(
    pk: bytes, message: bytes, signature: bytes, *, suite: Suite = DEFAULT
) -> None:
    """No devuelve nada si la firma es válida; lanza InvalidSignature si no."""
    if (
        len(pk) != suite.sig_public_key_size
        or len(signature) != suite.sig_signature_size
    ):
        raise InvalidSignature("tamaño de clave o firma incorrecto para la suite")
    try:
        suite.slh.verify(pk, message, signature, suite.sig_context)
    except (InvalidSignatureError, ValueError) as exc:
        raise InvalidSignature("la firma no es válida") from exc
