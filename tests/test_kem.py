"""Trenza-KEM: acuerdo de clave con tres familias (curvas + retículos + códigos)."""
import pytest

from trenza import kem

X_CT = slice(0, 32)                 # X25519
M_CT = slice(32, 32 + 1088)         # ML-KEM-768
H_CT = slice(32 + 1088, None)       # HQC-192


@pytest.fixture(scope="module")
def keypair():
    return kem.keygen()


def test_roundtrip_produces_same_32_byte_secret(keypair):
    pk, sk = keypair
    ct, ss = kem.encaps(pk)
    assert kem.decaps(sk, ct) == ss
    assert len(ss) == 32


def test_wire_sizes_are_sum_of_three_components(keypair):
    pk, sk = keypair
    ct, _ = kem.encaps(pk)
    assert len(pk) == kem.PUBLIC_KEY_SIZE == 32 + 1184 + 4514
    assert len(ct) == kem.CIPHERTEXT_SIZE == 32 + 1088 + 8978
    assert len(sk) == kem.SECRET_KEY_SIZE


def test_each_encapsulation_gives_a_fresh_secret(keypair):
    pk, _ = keypair
    assert kem.encaps(pk)[1] != kem.encaps(pk)[1]


def test_other_secret_key_does_not_recover_secret(keypair):
    pk, _ = keypair
    _, other_sk = kem.keygen()
    ct, ss = kem.encaps(pk)
    assert kem.decaps(other_sk, ct) != ss


@pytest.mark.parametrize("region", [X_CT, M_CT, H_CT], ids=["x25519", "ml-kem", "hqc"])
def test_tampering_any_component_ciphertext_changes_secret(keypair, region):
    pk, sk = keypair
    ct, ss = kem.encaps(pk)
    bad = bytearray(ct)
    start = region.indices(len(ct))[0]
    bad[start + 5] ^= 0x01
    try:
        assert kem.decaps(sk, bytes(bad)) != ss
    except kem.DecapsulationError:
        pass  # rechazo explícito también es válido


@pytest.mark.parametrize("which", [0, 1, 2], ids=["x25519", "ml-kem", "hqc"])
def test_combiner_output_depends_on_every_component_secret(which):
    secrets = [b"\x01" * 32, b"\x02" * 32, b"\x03" * 32]
    base = kem.combine(*secrets, ct=b"c" * 10, pk=b"p" * 10)
    secrets[which] = b"\xff" * 32
    assert kem.combine(*secrets, ct=b"c" * 10, pk=b"p" * 10) != base


def test_combiner_binds_ciphertext_and_public_key():
    s = (b"\x01" * 32, b"\x02" * 32, b"\x03" * 32)
    base = kem.combine(*s, ct=b"c" * 10, pk=b"p" * 10)
    assert kem.combine(*s, ct=b"C" * 10, pk=b"p" * 10) != base
    assert kem.combine(*s, ct=b"c" * 10, pk=b"P" * 10) != base


def test_wrong_length_inputs_are_rejected(keypair):
    pk, sk = keypair
    with pytest.raises(ValueError):
        kem.encaps(pk[:-1])
    with pytest.raises(ValueError):
        kem.decaps(sk, b"\x00" * 10)
