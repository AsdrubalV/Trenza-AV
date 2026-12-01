"""Canal cifrado: AES-256-GCM, una clave por dirección, contador estricto.

Registro = contador (8 bytes) || texto cifrado con etiqueta de autenticación.
El receptor solo acepta el contador que espera, lo que descarta registros
repetidos, reordenados u omitidos.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32
_SEQ = 8
_MAX_SEQ = 2**64 - 1


class ChannelError(Exception):
    """Registro alterado, repetido, fuera de orden o de otra sesión."""


class Channel:
    def __init__(self, *, send_key: bytes, recv_key: bytes) -> None:
        if len(send_key) != KEY_SIZE or len(recv_key) != KEY_SIZE:
            raise ValueError("las claves deben medir 32 bytes (256 bits)")
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._send_seq = 0
        self._recv_seq = 0

    @staticmethod
    def _nonce(seq: int) -> bytes:
        return b"\x00\x00\x00\x00" + seq.to_bytes(_SEQ, "big")

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        if self._send_seq >= _MAX_SEQ:
            raise ChannelError("contador agotado: hay que renegociar la sesión")
        header = self._send_seq.to_bytes(_SEQ, "big")
        body = self._send.encrypt(self._nonce(self._send_seq), plaintext, header + aad)
        self._send_seq += 1
        return header + body

    def open(self, record: bytes, aad: bytes = b"") -> bytes:
        if len(record) < _SEQ + 16:
            raise ChannelError("registro demasiado corto")
        header, body = record[:_SEQ], record[_SEQ:]
        if int.from_bytes(header, "big") != self._recv_seq:
            raise ChannelError("registro repetido o fuera de orden")
        try:
            plaintext = self._recv.decrypt(self._nonce(self._recv_seq), body, header + aad)
        except InvalidTag as exc:
            raise ChannelError("registro alterado o clave incorrecta") from exc
        self._recv_seq += 1
        return plaintext
