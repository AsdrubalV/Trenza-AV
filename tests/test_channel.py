"""Canal cifrado AES-256-GCM con claves por dirección y contador anti-repetición."""
import os

import pytest

from trenza import channel


@pytest.fixture
def pair():
    k1, k2 = os.urandom(32), os.urandom(32)
    client = channel.Channel(send_key=k1, recv_key=k2)
    server = channel.Channel(send_key=k2, recv_key=k1)
    return client, server


def test_roundtrip_both_directions(pair):
    client, server = pair
    assert server.open(client.seal(b"saldo?")) == b"saldo?"
    assert client.open(server.seal(b"1.000.000")) == b"1.000.000"


def test_ciphertext_does_not_contain_plaintext(pair):
    client, _ = pair
    assert b"clave secreta" not in client.seal(b"clave secreta")


def test_modified_record_is_rejected(pair):
    client, server = pair
    record = bytearray(client.seal(b"transferir 100"))
    record[-1] ^= 0x01
    with pytest.raises(channel.ChannelError):
        server.open(bytes(record))


def test_replayed_record_is_rejected(pair):
    client, server = pair
    record = client.seal(b"transferir 100")
    server.open(record)
    with pytest.raises(channel.ChannelError):
        server.open(record)


def test_out_of_order_record_is_rejected(pair):
    client, server = pair
    client.seal(b"uno")
    second = client.seal(b"dos")
    with pytest.raises(channel.ChannelError):
        server.open(second)


def test_sender_cannot_open_its_own_record(pair):
    client, _ = pair
    with pytest.raises(channel.ChannelError):
        client.open(client.seal(b"hola"))


def test_matching_associated_data_is_accepted(pair):
    client, server = pair
    record = client.seal(b"hola", aad=b"cuenta-1")
    assert server.open(record, aad=b"cuenta-1") == b"hola"


def test_record_sealed_with_associated_data_needs_it_to_open(pair):
    client, server = pair
    record = client.seal(b"hola", aad=b"cuenta-1")
    with pytest.raises(channel.ChannelError):
        server.open(record)


def test_associated_data_mismatch_is_rejected(pair):
    client, server = pair
    record = client.seal(b"hola", aad=b"cuenta-1")
    with pytest.raises(channel.ChannelError):
        server.open(record, aad=b"cuenta-2")


def test_keys_must_be_256_bits():
    with pytest.raises(ValueError):
        channel.Channel(send_key=b"x" * 16, recv_key=b"y" * 32)
