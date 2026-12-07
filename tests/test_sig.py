"""Trenza-Sig: SLH-DSA-SHAKE sin modificar, bajo el contexto de la suite."""
import pytest

from trenza import sig

MESSAGE = b"transferir 100 a Ana"

EXPECTED_SIZES = {
    0x04: (48, 16224),   # nivel 3: SLH-DSA-SHAKE-192s
    0x05: (64, 29792),   # nivel 5: SLH-DSA-SHAKE-256s
    0x06: (48, 16224),   # nivel 3 + PSK
    0x07: (64, 29792),   # nivel 5 + PSK
}


@pytest.fixture(scope="module")
def alice(identities, suite):
    return identities[suite.id][0]


@pytest.fixture(scope="module")
def bob(identities, suite):
    return identities[suite.id][1]


@pytest.fixture(scope="module")
def signed(alice, suite):
    return sig.sign(alice[1], MESSAGE, suite=suite)


def test_valid_signature_verifies(alice, signed, suite):
    sig.verify(alice[0], MESSAGE, signed, suite=suite)


def test_wire_sizes_are_those_of_plain_slh_dsa(alice, signed, suite):
    assert (len(alice[0]), len(signed)) == EXPECTED_SIZES[suite.id]
    assert len(alice[0]) == suite.sig_public_key_size == suite.slh.PUBLIC_KEY_SIZE
    assert len(signed) == suite.sig_signature_size == suite.slh.SIGNATURE_SIZE
    assert len(alice[1]) == suite.sig_secret_key_size == suite.slh.SECRET_KEY_SIZE


def test_signature_is_standard_slh_dsa_under_the_suite_context(alice, signed, suite):
    """Sin envoltorio propio: la firma la valida directamente el algoritmo
    estándar con el contexto de la suite, y viceversa."""
    suite.slh.verify(alice[0], MESSAGE, signed, suite.sig_context)
    raw = suite.slh.sign(alice[1], MESSAGE, suite.sig_context)
    sig.verify(alice[0], MESSAGE, raw, suite=suite)


def test_signature_made_under_another_context_is_rejected(alice, suite):
    foreign = suite.slh.sign(alice[1], MESSAGE, b"otro-protocolo")
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], MESSAGE, foreign, suite=suite)


def test_context_names_the_suite_and_the_algorithm(suite):
    ctx = suite.sig_context.decode()
    assert f"suite-{suite.id:02x}" in ctx
    assert suite.sig_name in ctx


def test_altered_message_is_rejected(alice, signed, suite):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], b"transferir 900 a Ana", signed, suite=suite)


def test_signature_under_other_key_is_rejected(bob, signed, suite):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(bob[0], MESSAGE, signed, suite=suite)


@pytest.mark.parametrize("where", ["inicio", "mitad", "final"])
def test_corrupted_signature_is_rejected(alice, signed, suite, where):
    index = {"inicio": 3, "mitad": len(signed) // 2, "final": len(signed) - 3}[where]
    bad = bytearray(signed)
    bad[index] ^= 0x01
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], MESSAGE, bytes(bad), suite=suite)


def test_wrong_length_signature_is_rejected(alice, signed, suite):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], MESSAGE, signed[:-1], suite=suite)


def test_wrong_length_secret_key_is_rejected(alice, suite):
    with pytest.raises(ValueError):
        sig.sign(alice[1][:-1], MESSAGE, suite=suite)


def test_signature_from_one_suite_is_rejected_by_the_other(
    alice, signed, suite, other_suite
):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], MESSAGE, signed, suite=other_suite)
