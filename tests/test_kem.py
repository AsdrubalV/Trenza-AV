"""Trenza-KEM: acuerdo de clave con tres familias (curvas + retículos + códigos)."""
import hashlib

import pytest

from trenza import kem, suites

X448 = 56

EXPECTED_SIZES = {
    0x04: (56 + 1184 + 4514, 56 + 1088 + 8978),    # nivel 3
    0x05: (56 + 1568 + 7237, 56 + 1568 + 14421),   # nivel 5
}

SS = (b"\x01" * 56, b"\x02" * 32, b"\x03" * 32)
CT = (b"\x0a" * 56, b"\x0b" * 40, b"\x0c" * 48)
EK = (b"\x1a" * 56, b"\x1b" * 44, b"\x1c" * 52)


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


@pytest.fixture(scope="module")
def keypair(suite):
    return kem.keygen(suite=suite)


# --- comportamiento del KEM completo ---------------------------------------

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


@pytest.mark.parametrize("component", ["x448", "ml-kem", "hqc"])
def test_tampering_any_component_ciphertext_changes_secret(keypair, suite, component):
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=suite)
    start = {
        "x448": 0,
        "ml-kem": X448,
        "hqc": X448 + suite.mlkem.CIPHERTEXT_SIZE,
    }[component]
    bad = bytearray(ct)
    bad[start + 5] ^= 0x01
    try:
        assert kem.decaps(sk, bytes(bad), suite=suite) != ss
    except kem.DecapsulationError:
        pass  # rechazo explícito también es válido


def test_degenerate_x448_ciphertext_is_rejected(keypair, suite):
    pk, sk = keypair
    ct, _ = kem.encaps(pk, suite=suite)
    with pytest.raises(kem.DecapsulationError):
        kem.decaps(sk, bytes(X448) + ct[X448:], suite=suite)


def test_degenerate_x448_public_key_is_rejected(keypair, suite):
    pk, _ = keypair
    with pytest.raises(ValueError):
        kem.encaps(bytes(X448) + pk[X448:], suite=suite)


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


# --- combinador: NIST SP 800-227, ecuación (15) -----------------------------

def test_combiner_follows_sp800_227_equation_15_layout(suite):
    """K = H(K1, K2, K3, c1, c2, c3, ek1, ek2, ek3, domain_sep) con SHA3-256.

    Cada entrada se codifica por separado (prefijo de longitud de 4 bytes) y
    el separador de dominio va al final.
    """
    expected = hashlib.sha3_256(
        b"".join(_lp(x) for x in (*SS, *CT, *EK, suite.kem_domain_separator))
    ).digest()
    assert kem.combine(SS, CT, EK, suite=suite) == expected


@pytest.mark.parametrize("group", ["secreto", "texto cifrado", "clave pública"])
@pytest.mark.parametrize("which", [0, 1, 2], ids=["x448", "ml-kem", "hqc"])
def test_combiner_output_depends_on_every_input(group, which, suite):
    base = kem.combine(SS, CT, EK, suite=suite)
    inputs = {"secreto": list(SS), "texto cifrado": list(CT), "clave pública": list(EK)}
    inputs[group][which] = b"\xff" * len(inputs[group][which])
    changed = kem.combine(
        tuple(inputs["secreto"]),
        tuple(inputs["texto cifrado"]),
        tuple(inputs["clave pública"]),
        suite=suite,
    )
    assert changed != base


def test_combiner_binds_the_suite():
    assert kem.combine(SS, CT, EK, suite=suites.LEVEL3) != kem.combine(
        SS, CT, EK, suite=suites.LEVEL5
    )


def test_moving_a_byte_between_adjacent_inputs_changes_the_output(suite):
    """Sin codificación por separado, (ab, c) y (a, bc) darían lo mismo."""
    a = kem.combine((b"ab", b"c", b"d"), CT, EK, suite=suite)
    b = kem.combine((b"a", b"bc", b"d"), CT, EK, suite=suite)
    assert a != b


def test_combiner_requires_exactly_three_of_each(suite):
    with pytest.raises(ValueError):
        kem.combine(SS[:2], CT, EK, suite=suite)
    with pytest.raises(ValueError):
        kem.combine(SS, CT, EK[:2], suite=suite)


def test_encapsulation_uses_the_combiner_on_the_real_components(keypair, suite):
    """La clave de sesión es el combinador aplicado a los tres componentes
    reales, cada texto cifrado y cada clave pública por separado."""
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=suite)
    m_pk, m_ct = suite.mlkem.PUBLIC_KEY_SIZE, suite.mlkem.CIPHERTEXT_SIZE
    cts = (ct[:X448], ct[X448 : X448 + m_ct], ct[X448 + m_ct :])
    eks = (pk[:X448], pk[X448 : X448 + m_pk], pk[X448 + m_pk :])
    secrets = kem.component_secrets(sk, ct, suite=suite)
    assert kem.combine(secrets, cts, eks, suite=suite) == ss
