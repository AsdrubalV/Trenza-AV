"""Handshake: el cliente verifica al servidor y ambos acuerdan claves de sesión."""
import pytest

from trenza import handshake, kem, sig

HELLO_HEADER = 1 + 1 + 32  # versión + suite + aleatorio


@pytest.fixture(scope="module")
def bank():
    return sig.keygen()


@pytest.fixture(scope="module")
def impostor():
    return sig.keygen()


def run(client, server):
    server_hello = server.respond(client.hello())
    finished, client_channel = client.finish(server_hello)
    server_channel = server.complete(finished)
    return client_channel, server_channel


def test_both_sides_can_talk_after_handshake(bank):
    pk, sk = bank
    c, s = run(handshake.Client(server_identity=pk), handshake.Server(pk, sk))
    assert s.open(c.seal(b"saldo?")) == b"saldo?"
    assert c.open(s.seal(b"1.000.000")) == b"1.000.000"


def test_impostor_without_identity_key_is_rejected(bank, impostor):
    bank_pk, _ = bank
    fake_pk, fake_sk = impostor
    client = handshake.Client(server_identity=bank_pk)
    # El impostor copia la clave pública del banco pero firma con la suya.
    fake_server = handshake.Server(bank_pk, fake_sk)
    with pytest.raises(handshake.HandshakeError):
        client.finish(fake_server.respond(client.hello()))


def test_tampered_server_hello_is_rejected(bank):
    pk, sk = bank
    client = handshake.Client(server_identity=pk)
    hello = bytearray(handshake.Server(pk, sk).respond(client.hello()))
    hello[HELLO_HEADER + 40] ^= 0x01  # dentro del texto cifrado del KEM
    with pytest.raises(handshake.HandshakeError):
        client.finish(bytes(hello))


def test_man_in_the_middle_swapping_client_key_is_detected(bank):
    """Un intermediario reemplaza la clave efímera del cliente por la suya."""
    pk, sk = bank
    client = handshake.Client(server_identity=pk)
    original = client.hello()
    attacker_pk, _ = kem.keygen()
    forged = original[:HELLO_HEADER] + attacker_pk
    server_hello = handshake.Server(pk, sk).respond(forged)
    with pytest.raises(handshake.HandshakeError):
        client.finish(server_hello)


def test_unknown_suite_is_rejected(bank):
    pk, sk = bank
    hello = bytearray(handshake.Client(server_identity=pk).hello())
    hello[1] = 0x7F
    with pytest.raises(handshake.HandshakeError):
        handshake.Server(pk, sk).respond(bytes(hello))


def test_forged_client_finished_is_rejected(bank):
    pk, sk = bank
    client, server = handshake.Client(server_identity=pk), handshake.Server(pk, sk)
    finished, _ = client.finish(server.respond(client.hello()))
    bad = bytes([finished[0] ^ 0x01]) + finished[1:]
    with pytest.raises(handshake.HandshakeError):
        server.complete(bad)


def test_each_session_uses_different_keys(bank):
    pk, sk = bank
    c1, _ = run(handshake.Client(server_identity=pk), handshake.Server(pk, sk))
    _, s2 = run(handshake.Client(server_identity=pk), handshake.Server(pk, sk))
    with pytest.raises(Exception):
        s2.open(c1.seal(b"hola"))


def test_truncated_messages_are_rejected(bank):
    pk, sk = bank
    client = handshake.Client(server_identity=pk)
    with pytest.raises(handshake.HandshakeError):
        handshake.Server(pk, sk).respond(client.hello()[:-1])
    server_hello = handshake.Server(pk, sk).respond(client.hello())
    with pytest.raises(handshake.HandshakeError):
        client.finish(server_hello[:-1])
