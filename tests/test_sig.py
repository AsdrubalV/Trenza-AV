"""Trenza-Sig: firma triple (clásica + retículos + hash); las tres deben validar."""
import pytest

from trenza import sig

MESSAGE = b"transferir 100 a Ana"
ED_PK, ED_SIG = 32, 64

EXPECTED_SIZES = {
    0x02: (32 + 1952 + 48, 64 + 3309 + 16224),   # nivel 3
    0x03: (32 + 2592 + 64, 64 + 4627 + 29792),   # nivel 5
}


def _bounds(suite):
    """Rangos (clave pública, firma) de cada componente dentro del compuesto."""
    d_pk, d_sig = suite.mldsa.PUBLIC_KEY_SIZE, suite.mldsa.SIGNATURE_SIZE
    return {
        "ed25519": (slice(0, ED_PK), slice(0, ED_SIG)),
        "ml-dsa": (slice(ED_PK, ED_PK + d_pk), slice(ED_SIG, ED_SIG + d_sig)),
        "slh-dsa": (slice(ED_PK + d_pk, None), slice(ED_SIG + d_sig, None)),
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


@pytest.fixture(scope="module")
def bob_signed(bob, suite):
    return sig.sign(bob[1], MESSAGE, suite=suite)


def test_valid_signature_verifies(alice, signed, suite):
    sig.verify(alice[0], MESSAGE, signed, suite=suite)


def test_wire_sizes_are_sum_of_three_components(alice, signed, suite):
    assert (len(alice[0]), len(signed)) == EXPECTED_SIZES[suite.id]
    assert len(alice[0]) == suite.sig_public_key_size
    assert len(signed) == suite.sig_signature_size
    assert len(alice[1]) == suite.sig_secret_key_size


def test_altered_message_is_rejected(alice, signed, suite):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], b"transferir 900 a Ana", signed, suite=suite)


def test_signature_under_other_key_is_rejected(bob, signed, suite):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(bob[0], MESSAGE, signed, suite=suite)


@pytest.mark.parametrize("component", ["ed25519", "ml-dsa", "slh-dsa"])
def test_corrupting_a_single_component_is_rejected(alice, signed, suite, component):
    _, sig_range = _bounds(suite)[component]
    start = sig_range.indices(len(signed))[0]
    bad = bytearray(signed)
    bad[start + 7] ^= 0x01
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], MESSAGE, bytes(bad), suite=suite)


@pytest.mark.parametrize("component", ["ed25519", "ml-dsa", "slh-dsa"])
def test_component_from_another_signer_cannot_be_swapped_in(
    alice, bob, signed, bob_signed, suite, component
):
    """Clave y firma de Alice con UN componente reemplazado por el de Bob.

    El componente de Bob es criptográficamente válido para su trozo de clave;
    debe fallar porque cada firma queda atada a la clave compuesta completa.
    """
    pk_range, sig_range = _bounds(suite)[component]
    mixed_pk = bytearray(alice[0])
    mixed_pk[pk_range] = bob[0][pk_range]
    mixed_sig = bytearray(signed)
    mixed_sig[sig_range] = bob_signed[sig_range]
    with pytest.raises(sig.InvalidSignature):
        sig.verify(bytes(mixed_pk), MESSAGE, bytes(mixed_sig), suite=suite)


def test_wrong_length_signature_is_rejected(alice, signed, suite):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], MESSAGE, signed[:-1], suite=suite)


def test_signature_from_one_suite_is_rejected_by_the_other(
    alice, signed, suite, other_suite
):
    with pytest.raises(sig.InvalidSignature):
        sig.verify(alice[0], MESSAGE, signed, suite=other_suite)
