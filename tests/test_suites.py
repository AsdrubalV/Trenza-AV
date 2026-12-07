"""Registro de suites: identificadores estables, nunca reutilizados."""
import pathlib
import re

from trenza import suites

SOURCE = pathlib.Path(suites.__file__).parent


def test_identifiers_are_unique_and_never_reuse_retired_ones():
    ids = [s.id for s in suites.ALL]
    assert len(ids) == len(set(ids))
    assert not set(ids) & suites.RETIRED


def test_suites_from_earlier_versions_are_retired():
    # 0x01: versión 0.1.  0x02 y 0x03: versión 0.2 (usaban X25519).
    assert suites.RETIRED == frozenset({0x01, 0x02, 0x03})
    for old in suites.RETIRED:
        assert old not in suites.BY_ID


def test_registry_maps_each_identifier_to_its_suite():
    assert suites.BY_ID[0x04] is suites.LEVEL3
    assert suites.BY_ID[0x05] is suites.LEVEL5
    assert suites.DEFAULT is suites.LEVEL3


def test_key_agreement_uses_x448_in_every_suite():
    for s in suites.ALL:
        assert s.kem_name.startswith("X448+")
        assert "X25519" not in s.kem_name


def test_signature_is_standalone_slh_dsa_shake():
    assert suites.LEVEL3.sig_name == "SLH-DSA-SHAKE-192s"
    assert suites.LEVEL5.sig_name == "SLH-DSA-SHAKE-256s"
    for s in suites.ALL:
        assert "+" not in s.sig_name            # ninguna firma compuesta
        assert "shake" in s.slh.__name__


def test_domain_separator_identifies_the_whole_composite_scheme():
    """SP 800-227 pide que identifique componentes, orden, parámetros,
    combinador y función hash."""
    for s in suites.ALL:
        sep = s.kem_domain_separator.decode()
        assert f"suite-{s.id:02x}" in sep
        assert s.kem_name in sep                 # componentes, orden y parámetros
        assert "SP800-227-eq15" in sep           # combinador
        assert "SHA3-256" in sep                 # función hash


def test_domain_separators_differ_between_suites():
    assert suites.LEVEL3.kem_domain_separator != suites.LEVEL5.kem_domain_separator


def test_source_uses_no_sha2_or_255_bit_curve_primitives():
    """El código propio no importa ni nombra SHA-2, Curve25519 ni ML-DSA."""
    forbidden = re.compile(
        r"sha2|sha_?(224|256|384|512)\b|x25519|ed25519|ml_dsa|mldsa", re.IGNORECASE
    )
    offenders = []
    for path in sorted(SOURCE.glob("*.py")):
        for number, line in enumerate(path.read_text().splitlines(), 1):
            code = line.split("#", 1)[0]
            # sha3_256 / SHA3_256 / SHA3-256 son SHA-3, no SHA-2.
            cleaned = re.sub(r"sha3[_-]256", "", code, flags=re.IGNORECASE)
            if forbidden.search(cleaned):
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert not offenders, "\n".join(offenders)
