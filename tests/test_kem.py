"""Trenza-KEM: acuerdo de clave con tres familias (curvas + retículos + códigos)."""
import pytest

from trenza import kem, suites

EXPECTED_SIZES = {
    0x02: (32 + 1184 + 4514, 32 + 1088 + 8978),    # nivel 3
    0x03: (32 + 1568 + 7237, 32 + 1568 + 14421),   # nivel 5
}


@pytest.fixture(scope="module")
def keypair(suite):
    return kem.keygen(suite=suite)


def test_roundtrip_produces_same_32_byte_secret(keypair, suite):
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=suite)
    assert kem.decaps(sk, ct, suite=suite) == ss
    assert len(ss) == 32


def test_wire_sizes_are_sum_of_three_components(keypair, suite):
    pk, sk = keypair
    ct, _ = kem.encaps(pk, suite=suite)
    assert (len(pk), len(ct)) == EXPECTED_SIZES[suite.id]
    assert len(pk) == suite.kem_public_key_size
    assert len(ct) == suite.kem_ciphertext_size
    assert len(sk) == suite.kem_secret_key_size


def test_each_encapsulation_gives_a_fresh_secret(keypair, suite):
    pk, _ = keypair
    assert kem.encaps(pk, suite=suite)[1] != kem.encaps(pk, suite=suite)[1]


def test_other_secret_key_does_not_recover_secret(keypair, suite):
    pk, _ = keypair
    _, other_sk = kem.keygen(suite=suite)
    ct, ss = kem.encaps(pk, suite=suite)
    assert kem.decaps(other_sk, ct, suite=suite) != ss


@pytest.mark.parametrize("component", ["x25519", "ml-kem", "hqc"])
def test_tampering_any_component_ciphertext_changes_secret(keypair, suite, component):
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=suite)
    start = {
        "x25519": 0,
        "ml-kem": 32,
        "hqc": 32 + suite.mlkem.CIPHERTEXT_SIZE,
    }[component]
    bad = bytearray(ct)
    bad[start + 5] ^= 0x01
    try:
        assert kem.decaps(sk, bytes(bad), suite=suite) != ss
    except kem.DecapsulationError:
        pass  # rechazo explícito también es válido


@pytest.mark.parametrize("which", [0, 1, 2], ids=["x25519", "ml-kem", "hqc"])
def test_combiner_output_depends_on_every_component_secret(which, suite):
    secrets = [b"\x01" * 32, b"\x02" * 32, b"\x03" * 32]
    base = kem.combine(*secrets, ct=b"c" * 10, pk=b"p" * 10, suite=suite)
    secrets[which] = b"\xff" * 32
    assert kem.combine(*secrets, ct=b"c" * 10, pk=b"p" * 10, suite=suite) != base


def test_combiner_binds_ciphertext_and_public_key(suite):
    s = (b"\x01" * 32, b"\x02" * 32, b"\x03" * 32)
    base = kem.combine(*s, ct=b"c" * 10, pk=b"p" * 10, suite=suite)
    assert kem.combine(*s, ct=b"C" * 10, pk=b"p" * 10, suite=suite) != base
    assert kem.combine(*s, ct=b"c" * 10, pk=b"P" * 10, suite=suite) != base


def test_combiner_binds_the_suite():
    s = (b"\x01" * 32, b"\x02" * 32, b"\x03" * 32)
    a = kem.combine(*s, ct=b"c" * 10, pk=b"p" * 10, suite=suites.LEVEL3)
    b = kem.combine(*s, ct=b"c" * 10, pk=b"p" * 10, suite=suites.LEVEL5)
    assert a != b


def test_wrong_length_inputs_are_rejected(keypair, suite):
    pk, sk = keypair
    with pytest.raises(ValueError):
        kem.encaps(pk[:-1], suite=suite)
    with pytest.raises(ValueError):
        kem.decaps(sk, b"\x00" * 10, suite=suite)


def test_key_from_one_suite_is_rejected_by_the_other(keypair, suite, other_suite):
    pk, _ = keypair
    with pytest.raises(ValueError):
        kem.encaps(pk, suite=other_suite)
