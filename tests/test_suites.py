"""Registro de suites: identificadores estables, nunca reutilizados."""
from trenza import suites


def test_identifiers_are_unique_and_never_reuse_retired_ones():
    ids = [s.id for s in suites.ALL]
    assert len(ids) == len(set(ids))
    assert not set(ids) & suites.RETIRED


def test_suite_0x01_from_version_0_1_is_retired():
    assert 0x01 in suites.RETIRED
    assert 0x01 not in suites.BY_ID


def test_registry_maps_each_identifier_to_its_suite():
    assert suites.BY_ID[0x02] is suites.LEVEL3
    assert suites.BY_ID[0x03] is suites.LEVEL5
    assert suites.DEFAULT is suites.LEVEL3


def test_no_suite_depends_on_sha2():
    for s in suites.ALL:
        assert "SHA2" not in s.sig_name.upper()
        assert "shake" in s.slh.__name__


def test_every_signature_suite_has_a_classical_component():
    for s in suites.ALL:
        assert s.sig_name.startswith("Ed25519+")
