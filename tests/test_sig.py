"""Trenza-Sig: firma doble (retículos + hash); las dos deben validar."""
import pytest

from trenza import sig

MLDSA_SIG = 3309
MLDSA_PK = 1952


@pytest.fixture(scope="module")
def alice():
    return sig.keygen()


@pytest.fixture(scope="module")
def bob():
    return sig.keygen()


@pytest.fixture(scope="module")
def signed(alice):
    _, sk = alice
    return sig.sign(sk, b"transferir 100 a Ana")


def test_valid_signature_verifies(alice, signed):
    pk, _ = alice
    sig.verify(pk, b"transferir 100 a Ana", signed)


def test_wire_sizes_are_sum_of_both_components(alice, signed):
    pk, _ = alice
    assert len(pk) == sig.PUBLIC_KEY_SIZE == 1952 + 48
    assert len(signed) == sig.SIGNATURE_SIZE == 3309 + 16224


def test_altered_message_is_rejected(alice, signed):
    pk, _ = alice
    with pytest.raises(sig.InvalidSignature):
        sig.verify(pk, b"transferir 900 a Ana", signed)


def test_signature_under_other_key_is_rejected(bob, signed):
    pk, _ = bob
    with pytest.raises(sig.InvalidSignature):
        sig.verify(pk, b"transferir 100 a Ana", signed)


def test_corrupting_only_lattice_half_is_rejected(alice, signed):
    pk, _ = alice
    bad = bytearray(signed)
    bad[10] ^= 0x01
    with pytest.raises(sig.InvalidSignature):
        sig.verify(pk, b"transferir 100 a Ana", bytes(bad))


def test_corrupting_only_hash_half_is_rejected(alice, signed):
    pk, _ = alice
    bad = bytearray(signed)
    bad[-10] ^= 0x01
    with pytest.raises(sig.InvalidSignature):
        sig.verify(pk, b"transferir 100 a Ana", bytes(bad))


def test_halves_from_two_signers_cannot_be_mixed(alice, bob, signed):
    """Clave mixta (mitad de Alice, mitad de Bob) + mitades de firma de cada uno.

    Cada mitad es criptográficamente válida para su componente; debe fallar
    porque cada firma queda atada a la clave pública compuesta completa.
    """
    a_pk, _ = alice
    b_pk, b_sk = bob
    bob_signed = sig.sign(b_sk, b"transferir 100 a Ana")
    mixed_pk = a_pk[:MLDSA_PK] + b_pk[MLDSA_PK:]
    mixed_sig = signed[:MLDSA_SIG] + bob_signed[MLDSA_SIG:]
    with pytest.raises(sig.InvalidSignature):
        sig.verify(mixed_pk, b"transferir 100 a Ana", mixed_sig)


def test_wrong_length_signature_is_rejected(alice, signed):
    pk, _ = alice
    with pytest.raises(sig.InvalidSignature):
        sig.verify(pk, b"transferir 100 a Ana", signed[:-1])
