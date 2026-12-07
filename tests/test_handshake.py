"""Handshake: el cliente verifica al servidor y ambos acuerdan claves de sesión."""
import pytest

from trenza import handshake, kem

HELLO_HEADER = 1 + 1 + 32  # versión + suite + aleatorio


@pytest.fixture(scope="module")
def bank(identities, suite):
    return identities[suite.id][0]


@pytest.fixture(scope="module")
def impostor(identities, suite):
    return identities[suite.id][1]


def _pair(bank, suite):
    pk, sk = bank
    return (
        handshake.Client(server_identity=pk, suite=suite),
        handshake.Server(pk, sk, suite=suite),
    )


def run(client, server):
    server_hello = server.respond(client.hello())
    finished, client_channel = client.finish(server_hello)
    server_channel = server.complete(finished)
    return client_channel, server_channel


def test_both_sides_can_talk_after_handshake(bank, suite):
    c, s = run(*_pair(bank, suite))
    assert s.open(c.seal(b"saldo?")) == b"saldo?"
    assert c.open(s.seal(b"1.000.000")) == b"1.000.000"


def test_hello_carries_the_suite_identifier(bank, suite):
    client, _ = _pair(bank, suite)
    assert client.hello()[1] == suite.id


def test_impostor_without_identity_key_is_rejected(bank, impostor, suite):
    bank_pk, _ = bank
    _, fake_sk = impostor
    client = handshake.Client(server_identity=bank_pk, suite=suite)
    # El impostor copia la clave pública del banco pero firma con la suya.
    fake_server = handshake.Server(bank_pk, fake_sk, suite=suite)
    with pytest.raises(handshake.HandshakeError):
        client.finish(fake_server.respond(client.hello()))


def test_tampered_server_hello_is_rejected(bank, suite):
    client, server = _pair(bank, suite)
    hello = bytearray(server.respond(client.hello()))
    hello[HELLO_HEADER + 100] ^= 0x01  # dentro del texto cifrado de ML-KEM
    with pytest.raises(handshake.HandshakeError):
        client.finish(bytes(hello))


def test_man_in_the_middle_swapping_client_key_is_detected(bank, suite):
    """Un intermediario reemplaza la clave efímera del cliente por la suya."""
    client, server = _pair(bank, suite)
    original = client.hello()
    attacker_pk, _ = kem.keygen(suite=suite)
    forged = original[:HELLO_HEADER] + attacker_pk
    server_hello = server.respond(forged)
    with pytest.raises(handshake.HandshakeError):
        client.finish(server_hello)


def test_unknown_suite_is_rejected(bank, suite):
    client, server = _pair(bank, suite)
    hello = bytearray(client.hello())
    hello[1] = 0x7F
    with pytest.raises(handshake.HandshakeError, match="desconocida"):
        server.respond(bytes(hello))


@pytest.mark.parametrize("retired", [0x01, 0x02, 0x03])
def test_retired_suites_are_rejected(bank, suite, retired):
    client, server = _pair(bank, suite)
    hello = bytearray(client.hello())
    hello[1] = retired
    with pytest.raises(handshake.HandshakeError, match="retirada"):
        server.respond(bytes(hello))


def test_client_of_another_suite_is_rejected(bank, identities, suite, other_suite):
    _, server = _pair(bank, suite)
    other_pk, _ = identities[other_suite.id][0]
    foreign_client = handshake.Client(server_identity=other_pk, suite=other_suite)
    with pytest.raises(handshake.HandshakeError, match="no coincide"):
        server.respond(foreign_client.hello())


def test_identity_key_of_another_suite_is_refused_at_setup(identities, suite, other_suite):
    other_pk, other_sk = identities[other_suite.id][0]
    with pytest.raises(ValueError):
        handshake.Client(server_identity=other_pk, suite=suite)
    with pytest.raises(ValueError):
        handshake.Server(other_pk, other_sk, suite=suite)


def test_forged_client_finished_is_rejected(bank, suite):
    client, server = _pair(bank, suite)
    finished, _ = client.finish(server.respond(client.hello()))
    bad = bytes([finished[0] ^ 0x01]) + finished[1:]
    with pytest.raises(handshake.HandshakeError):
        server.complete(bad)


def test_each_session_uses_different_keys(bank, suite):
    c1, _ = run(*_pair(bank, suite))
    _, s2 = run(*_pair(bank, suite))
    with pytest.raises(Exception):
        s2.open(c1.seal(b"hola"))


def test_truncated_messages_are_rejected(bank, suite):
    client, server = _pair(bank, suite)
    with pytest.raises(handshake.HandshakeError):
        server.respond(client.hello()[:-1])
    server_hello = server.respond(client.hello())
    with pytest.raises(handshake.HandshakeError):
        client.finish(server_hello[:-1])
