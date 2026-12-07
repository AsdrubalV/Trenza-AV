"""Trenza-KEM: acuerdo de clave con tres familias (curvas + retículos + códigos)."""
import hashlib

import pytest

from trenza import kem, suites

X448 = 56

EXPECTED_SIZES = {
    0x04: (56 + 1184 + 4514, 56 + 1088 + 8978),    # nivel 3
    0x05: (56 + 1568 + 7237, 56 + 1568 + 14421),   # nivel 5
    0x06: (56 + 1184 + 4514, 56 + 1088 + 8978),    # nivel 3 + PSK
    0x07: (56 + 1568 + 7237, 56 + 1568 + 14421),   # nivel 5 + PSK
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

def test_roundtrip_produces_same_32_byte_secret(keypair, suite, psk):
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=suite, psk=psk)
    assert kem.decaps(sk, ct, suite=suite, psk=psk) == ss
    assert len(ss) == 32


def test_wire_sizes_are_sum_of_three_components(keypair, suite, psk):
    pk, sk = keypair
    ct, _ = kem.encaps(pk, suite=suite, psk=psk)
    assert (len(pk), len(ct)) == EXPECTED_SIZES[suite.id]
    assert len(pk) == suite.kem_public_key_size
    assert len(ct) == suite.kem_ciphertext_size
    assert len(sk) == suite.kem_secret_key_size


def test_each_encapsulation_gives_a_fresh_secret(keypair, suite, psk):
    pk, _ = keypair
    first = kem.encaps(pk, suite=suite, psk=psk)[1]
    assert kem.encaps(pk, suite=suite, psk=psk)[1] != first


def test_other_secret_key_does_not_recover_secret(keypair, suite, psk):
    pk, _ = keypair
    _, other_sk = kem.keygen(suite=suite)
    ct, ss = kem.encaps(pk, suite=suite, psk=psk)
    assert kem.decaps(other_sk, ct, suite=suite, psk=psk) != ss


@pytest.mark.parametrize("component", ["x448", "ml-kem", "hqc"])
def test_tampering_any_component_ciphertext_changes_secret(
    keypair, suite, psk, component
):
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=suite, psk=psk)
    start = {
        "x448": 0,
        "ml-kem": X448,
        "hqc": X448 + suite.mlkem.CIPHERTEXT_SIZE,
    }[component]
    bad = bytearray(ct)
    bad[start + 5] ^= 0x01
    try:
        assert kem.decaps(sk, bytes(bad), suite=suite, psk=psk) != ss
    except kem.DecapsulationError:
        pass  # rechazo explícito también es válido


def test_degenerate_x448_ciphertext_is_rejected(keypair, suite, psk):
    pk, sk = keypair
    ct, _ = kem.encaps(pk, suite=suite, psk=psk)
    with pytest.raises(kem.DecapsulationError):
        kem.decaps(sk, bytes(X448) + ct[X448:], suite=suite, psk=psk)


def test_degenerate_x448_public_key_is_rejected(keypair, suite, psk):
    pk, _ = keypair
    with pytest.raises(ValueError):
        kem.encaps(bytes(X448) + pk[X448:], suite=suite, psk=psk)


def test_wrong_length_inputs_are_rejected(keypair, suite, psk):
    pk, sk = keypair
    with pytest.raises(ValueError):
        kem.encaps(pk[:-1], suite=suite, psk=psk)
    with pytest.raises(ValueError):
        kem.decaps(sk, b"\x00" * 10, suite=suite, psk=psk)


def test_key_from_one_suite_is_rejected_by_the_other(
    keypair, suite, other_suite, other_psk
):
    pk, _ = keypair
    with pytest.raises(ValueError):
        kem.encaps(pk, suite=other_suite, psk=other_psk)


# --- combinador: NIST SP 800-227, ecuación (15) -----------------------------

def test_combiner_follows_the_documented_layout(suite, psk):
    """K = H(K1, K2, K3, [PSK], c1, c2, c3, ek1, ek2, ek3, domain_sep).

    Cada entrada se codifica por separado (prefijo de longitud de 4 bytes),
    la PSK va tras los secretos de los componentes cuando la suite la usa,
    y el separador de dominio va al final.
    """
    extra = (psk,) if suite.psk else ()
    expected = hashlib.sha3_256(
        b"".join(
            _lp(x) for x in (*SS, *extra, *CT, *EK, suite.kem_domain_separator)
        )
    ).digest()
    assert kem.combine(SS, CT, EK, suite=suite, psk=psk) == expected


@pytest.mark.parametrize("group", ["secreto", "texto cifrado", "clave pública"])
@pytest.mark.parametrize("which", [0, 1, 2], ids=["x448", "ml-kem", "hqc"])
def test_combiner_output_depends_on_every_input(group, which, suite, psk):
    base = kem.combine(SS, CT, EK, suite=suite, psk=psk)
    inputs = {"secreto": list(SS), "texto cifrado": list(CT), "clave pública": list(EK)}
    inputs[group][which] = b"\xff" * len(inputs[group][which])
    changed = kem.combine(
        tuple(inputs["secreto"]),
        tuple(inputs["texto cifrado"]),
        tuple(inputs["clave pública"]),
        suite=suite,
        psk=psk,
    )
    assert changed != base


def test_combiner_binds_the_suite(suite, other_suite, psk, other_psk):
    assert kem.combine(SS, CT, EK, suite=suite, psk=psk) != kem.combine(
        SS, CT, EK, suite=other_suite, psk=other_psk
    )


def test_moving_a_byte_between_adjacent_inputs_changes_the_output(suite, psk):
    """Sin codificación por separado, (ab, c) y (a, bc) darían lo mismo."""
    a = kem.combine((b"ab", b"c", b"d"), CT, EK, suite=suite, psk=psk)
    b = kem.combine((b"a", b"bc", b"d"), CT, EK, suite=suite, psk=psk)
    assert a != b


def test_combiner_requires_exactly_three_of_each(suite, psk):
    with pytest.raises(ValueError):
        kem.combine(SS[:2], CT, EK, suite=suite, psk=psk)
    with pytest.raises(ValueError):
        kem.combine(SS, CT, EK[:2], suite=suite, psk=psk)


def test_encapsulation_uses_the_combiner_on_the_real_components(keypair, suite, psk):
    """La clave de sesión es el combinador aplicado a los tres componentes
    reales, cada texto cifrado y cada clave pública por separado."""
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=suite, psk=psk)
    m_pk, m_ct = suite.mlkem.PUBLIC_KEY_SIZE, suite.mlkem.CIPHERTEXT_SIZE
    cts = (ct[:X448], ct[X448 : X448 + m_ct], ct[X448 + m_ct :])
    eks = (pk[:X448], pk[X448 : X448 + m_pk], pk[X448 + m_pk :])
    secrets = kem.component_secrets(sk, ct, suite=suite)
    assert kem.combine(secrets, cts, eks, suite=suite, psk=psk) == ss


# --- las suites ya publicadas no cambian ------------------------------------

@pytest.mark.parametrize(
    "published, expected",
    [
        (suites.LEVEL3, "86aa407c0390c13f71f7f8e99dd7476e5b4962122ae25c54d318c252be191c19"),
        (suites.LEVEL5, "9909057b4986fee02ce3097d31b5f00d67f8767341260591765e801fbdb90734"),
    ],
    ids=["0x04", "0x05"],
)
def test_published_suites_keep_their_exact_output(published, expected):
    """Valores fijados con la versión 0.3: añadir suites no puede alterarlos."""
    assert kem.combine(SS, CT, EK, suite=published).hex() == expected
