"""Handshake de DEMOSTRACIÓN: el cliente verifica al servidor y acuerdan claves.

    ESTE PROTOCOLO NO HA SIDO ANALIZADO. Existe solo para que la demo
    funcione de extremo a extremo. No se hace ninguna afirmación de
    seguridad sobre él. El lugar correcto para el acuerdo de clave de
    Trenza-AV es un protocolo ya estudiado, como TLS 1.3.

Tres mensajes:

    1. ClientHello     versión | suite | aleatorio | clave KEM efímera
    2. ServerHello     versión | suite | aleatorio | texto cifrado KEM
                       | confirmación | firma
    3. ClientFinished  confirmación

- La clave KEM del cliente es efímera: nueva en cada sesión.
- La firma cubre todo lo intercambiado, incluida la suite. Se firma la
  transcripción completa, no un resumen calculado antes: firmar un resumen
  de 32 bytes limitaría la firma a la resistencia a colisiones de ese
  resumen (128 bits), por debajo de los niveles 3 y 5.
- Las claves de sesión y las confirmaciones dependen de un resumen SHA3-512
  de la misma transcripción.
- Cada extremo se configura con UNA suite y rechaza cualquier otra; no hay
  negociación.
- El cliente ya debe conocer la clave de identidad del servidor (aquí se
  entrega a mano; en un sistema real vendría en un certificado).
- No autentica al cliente con una clave propia. En las suites con clave
  precompartida (PSK), solo quien la conoce puede confirmar la clave de
  sesión, en cualquiera de los dos extremos.
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import kem, sig, suites
from .channel import Channel
from .suites import DEFAULT, Suite

VERSION = 0x02

_LABEL = b"Trenza-HS-v2"
_RANDOM = 32
_TAG = 32
_HEADER = 2 + _RANDOM

CLIENT_FINISHED_SIZE = _TAG


def client_hello_size(suite: Suite = DEFAULT) -> int:
    return _HEADER + suite.kem_public_key_size


def server_hello_size(suite: Suite = DEFAULT) -> int:
    return _HEADER + suite.kem_ciphertext_size + _TAG + suite.sig_signature_size


class HandshakeError(Exception):
    """El handshake falló: no se debe usar ninguna clave derivada de él."""


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _transcript(client_hello: bytes, server_core: bytes, identity: bytes) -> bytes:
    """Transcripción completa. Es el mensaje que firma el servidor."""
    return b"".join(
        _lp(part) for part in (_LABEL, client_hello, server_core, identity)
    )


def _digest(data: bytes) -> bytes:
    """Resumen de 512 bits para el calendario de claves y las confirmaciones."""
    return hashlib.sha3_512(data).digest()


def _derive(shared: bytes, transcript: bytes, label: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA3_256(),
        length=32,
        salt=transcript,
        info=_LABEL + b" " + label,
    ).derive(shared)


def _mac(key: bytes, label: bytes, data: bytes) -> bytes:
    return hmac.new(key, label + data, hashlib.sha3_256).digest()


def _check_header(message: bytes, suite: Suite) -> None:
    if len(message) < 2:
        raise HandshakeError("mensaje demasiado corto")
    if message[0] != VERSION:
        raise HandshakeError("versión no soportada")
    suite_id = message[1]
    if suite_id in suites.RETIRED:
        raise HandshakeError(f"suite 0x{suite_id:02x} retirada")
    if suite_id not in suites.BY_ID:
        raise HandshakeError(f"suite 0x{suite_id:02x} desconocida")
    if suite_id != suite.id:
        raise HandshakeError(
            f"la suite 0x{suite_id:02x} no coincide con la configurada "
            f"(0x{suite.id:02x})"
        )


class _Keys:
    def __init__(self, shared: bytes, transcript: bytes) -> None:
        self.c2s = _derive(shared, transcript, b"client to server")
        self.s2c = _derive(shared, transcript, b"server to client")
        self.confirm_s = _derive(shared, transcript, b"server confirm")
        self.confirm_c = _derive(shared, transcript, b"client confirm")


class Client:
    def __init__(
        self,
        *,
        server_identity: bytes,
        suite: Suite = DEFAULT,
        psk: bytes | None = None,
    ) -> None:
        if len(server_identity) != suite.sig_public_key_size:
            raise ValueError(
                "la clave de identidad del servidor no corresponde a la suite"
            )
        kem.check_psk(suite, psk)
        self._psk = psk
        self._suite = suite
        self._identity = server_identity
        self._hello: bytes | None = None
        self._kem_sk: bytes | None = None

    def hello(self) -> bytes:
        kem_pk, self._kem_sk = kem.keygen(suite=self._suite)
        self._hello = bytes([VERSION, self._suite.id]) + os.urandom(_RANDOM) + kem_pk
        return self._hello

    def finish(self, server_hello: bytes) -> tuple[bytes, Channel]:
        suite = self._suite
        if self._hello is None or self._kem_sk is None:
            raise HandshakeError("hay que llamar a hello() primero")
        _check_header(server_hello, suite)
        if len(server_hello) != server_hello_size(suite):
            raise HandshakeError("ServerHello de tamaño incorrecto")

        core_end = _HEADER + suite.kem_ciphertext_size
        core = server_hello[:core_end]
        tag = server_hello[core_end : core_end + _TAG]
        signature = server_hello[core_end + _TAG :]
        transcript = _transcript(self._hello, core, self._identity)

        # Primero la identidad: nada se descifra para un servidor no verificado.
        try:
            sig.verify(self._identity, transcript, signature, suite=suite)
        except sig.InvalidSignature as exc:
            raise HandshakeError("el servidor no demostró su identidad") from exc

        try:
            shared = kem.decaps(
                self._kem_sk, core[_HEADER:], suite=suite, psk=self._psk
            )
        except kem.DecapsulationError as exc:
            raise HandshakeError("texto cifrado KEM inválido") from exc
        finally:
            self._kem_sk = None  # la clave efímera se usa una sola vez

        bound = _digest(transcript)
        keys = _Keys(shared, bound)
        if not hmac.compare_digest(tag, _mac(keys.confirm_s, b"server", bound)):
            raise HandshakeError("el servidor no confirmó la clave de sesión")

        final = _digest(bound + tag + signature)
        finished = _mac(keys.confirm_c, b"client", final)
        return finished, Channel(send_key=keys.c2s, recv_key=keys.s2c)


class Server:
    def __init__(
        self,
        identity_pk: bytes,
        identity_sk: bytes,
        *,
        suite: Suite = DEFAULT,
        psk: bytes | None = None,
    ) -> None:
        if (
            len(identity_pk) != suite.sig_public_key_size
            or len(identity_sk) != suite.sig_secret_key_size
        ):
            raise ValueError("la clave de identidad no corresponde a la suite")
        kem.check_psk(suite, psk)
        self._psk = psk
        self._suite = suite
        self._pk = identity_pk
        self._sk = identity_sk
        self._keys: _Keys | None = None
        self._final: bytes | None = None

    def respond(self, client_hello: bytes) -> bytes:
        suite = self._suite
        _check_header(client_hello, suite)
        if len(client_hello) != client_hello_size(suite):
            raise HandshakeError("ClientHello de tamaño incorrecto")

        try:
            ct, shared = kem.encaps(
                client_hello[_HEADER:], suite=suite, psk=self._psk
            )
        except ValueError as exc:
            raise HandshakeError("clave KEM del cliente inválida") from exc

        core = bytes([VERSION, suite.id]) + os.urandom(_RANDOM) + ct
        transcript = _transcript(client_hello, core, self._pk)
        signature = sig.sign(self._sk, transcript, suite=suite)
        bound = _digest(transcript)
        self._keys = _Keys(shared, bound)
        tag = _mac(self._keys.confirm_s, b"server", bound)
        self._final = _digest(bound + tag + signature)
        return core + tag + signature

    def complete(self, client_finished: bytes) -> Channel:
        if self._keys is None or self._final is None:
            raise HandshakeError("hay que llamar a respond() primero")
        expected = _mac(self._keys.confirm_c, b"client", self._final)
        if not hmac.compare_digest(client_finished, expected):
            raise HandshakeError("el cliente no confirmó la clave de sesión")
        keys, self._keys = self._keys, None
        return Channel(send_key=keys.s2c, recv_key=keys.c2s)
