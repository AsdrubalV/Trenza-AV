"""Handshake Trenza: el cliente verifica al servidor y acuerdan claves de sesión.

Equivale al papel de RSA en HTTPS. Tres mensajes:

    1. ClientHello     versión | suite | aleatorio | clave KEM efímera
    2. ServerHello     versión | suite | aleatorio | texto cifrado KEM
                       | confirmación | firma doble
    3. ClientFinished  confirmación

- La clave KEM del cliente es efímera: nueva en cada sesión.
- La firma cubre todo lo intercambiado, incluida la suite: un intermediario
  no puede alterar nada ni forzar una suite distinta sin invalidarla.
- El cliente ya debe conocer la clave de identidad del servidor (aquí se
  entrega a mano; en un sistema real vendría en un certificado).
- No autentica al cliente: igual que en HTTPS, eso ocurre después, dentro
  del canal cifrado.
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import kem, sig
from .channel import Channel

VERSION = 0x01
# Identificador de suite: permite reemplazar componentes sin rediseñar.
# 0x01 = X25519 + ML-KEM-768 + HQC-192 | ML-DSA-65 + SLH-DSA-SHA2-192s
#        | AES-256-GCM | SHA3-256
SUITE = 0x01

_LABEL = b"Trenza-HS-v1"
_RANDOM = 32
_TAG = 32
_HEADER = 2 + _RANDOM

CLIENT_HELLO_SIZE = _HEADER + kem.PUBLIC_KEY_SIZE
SERVER_HELLO_SIZE = _HEADER + kem.CIPHERTEXT_SIZE + _TAG + sig.SIGNATURE_SIZE
CLIENT_FINISHED_SIZE = _TAG


class HandshakeError(Exception):
    """El handshake falló: no se debe usar ninguna clave derivada de él."""


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _transcript(client_hello: bytes, server_core: bytes, identity: bytes) -> bytes:
    h = hashlib.sha3_256()
    for part in (_LABEL, client_hello, server_core, identity):
        h.update(_lp(part))
    return h.digest()


def _derive(shared: bytes, transcript: bytes, label: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA3_256(),
        length=32,
        salt=transcript,
        info=_LABEL + b" " + label,
    ).derive(shared)


def _mac(key: bytes, label: bytes, data: bytes) -> bytes:
    return hmac.new(key, label + data, hashlib.sha3_256).digest()


def _check_header(message: bytes) -> None:
    if message[0] != VERSION:
        raise HandshakeError("versión no soportada")
    if message[1] != SUITE:
        raise HandshakeError("suite desconocida")


class _Keys:
    def __init__(self, shared: bytes, transcript: bytes) -> None:
        self.c2s = _derive(shared, transcript, b"client to server")
        self.s2c = _derive(shared, transcript, b"server to client")
        self.confirm_s = _derive(shared, transcript, b"server confirm")
        self.confirm_c = _derive(shared, transcript, b"client confirm")


class Client:
    def __init__(self, *, server_identity: bytes) -> None:
        if len(server_identity) != sig.PUBLIC_KEY_SIZE:
            raise ValueError("clave de identidad del servidor de tamaño incorrecto")
        self._identity = server_identity
        self._hello: bytes | None = None
        self._kem_sk: bytes | None = None

    def hello(self) -> bytes:
        kem_pk, self._kem_sk = kem.keygen()
        self._hello = bytes([VERSION, SUITE]) + os.urandom(_RANDOM) + kem_pk
        return self._hello

    def finish(self, server_hello: bytes) -> tuple[bytes, Channel]:
        if self._hello is None or self._kem_sk is None:
            raise HandshakeError("hay que llamar a hello() primero")
        if len(server_hello) != SERVER_HELLO_SIZE:
            raise HandshakeError("ServerHello de tamaño incorrecto")
        _check_header(server_hello)

        core_end = _HEADER + kem.CIPHERTEXT_SIZE
        core = server_hello[:core_end]
        tag = server_hello[core_end : core_end + _TAG]
        signature = server_hello[core_end + _TAG :]
        transcript = _transcript(self._hello, core, self._identity)

        # Primero la identidad: nada se descifra para un servidor no verificado.
        try:
            sig.verify(self._identity, transcript, signature)
        except sig.InvalidSignature as exc:
            raise HandshakeError("el servidor no demostró su identidad") from exc

        try:
            shared = kem.decaps(self._kem_sk, core[_HEADER:])
        except kem.DecapsulationError as exc:
            raise HandshakeError("texto cifrado KEM inválido") from exc
        finally:
            self._kem_sk = None  # la clave efímera se usa una sola vez

        keys = _Keys(shared, transcript)
        if not hmac.compare_digest(tag, _mac(keys.confirm_s, b"server", transcript)):
            raise HandshakeError("el servidor no confirmó la clave de sesión")

        final = hashlib.sha3_256(transcript + tag + signature).digest()
        finished = _mac(keys.confirm_c, b"client", final)
        return finished, Channel(send_key=keys.c2s, recv_key=keys.s2c)


class Server:
    def __init__(self, identity_pk: bytes, identity_sk: bytes) -> None:
        self._pk = identity_pk
        self._sk = identity_sk
        self._keys: _Keys | None = None
        self._final: bytes | None = None

    def respond(self, client_hello: bytes) -> bytes:
        if len(client_hello) != CLIENT_HELLO_SIZE:
            raise HandshakeError("ClientHello de tamaño incorrecto")
        _check_header(client_hello)

        try:
            ct, shared = kem.encaps(client_hello[_HEADER:])
        except ValueError as exc:
            raise HandshakeError("clave KEM del cliente inválida") from exc

        core = bytes([VERSION, SUITE]) + os.urandom(_RANDOM) + ct
        transcript = _transcript(client_hello, core, self._pk)
        signature = sig.sign(self._sk, transcript)
        self._keys = _Keys(shared, transcript)
        tag = _mac(self._keys.confirm_s, b"server", transcript)
        self._final = hashlib.sha3_256(transcript + tag + signature).digest()
        return core + tag + signature

    def complete(self, client_finished: bytes) -> Channel:
        if self._keys is None or self._final is None:
            raise HandshakeError("hay que llamar a respond() primero")
        expected = _mac(self._keys.confirm_c, b"client", self._final)
        if not hmac.compare_digest(client_finished, expected):
            raise HandshakeError("el cliente no confirmó la clave de sesión")
        keys, self._keys = self._keys, None
        return Channel(send_key=keys.s2c, recv_key=keys.c2s)
