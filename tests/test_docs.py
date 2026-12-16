"""Las cifras y cadenas de PROPIEDADES.md deben coincidir con el código."""
import pathlib

import pytest

from trenza import handshake

DOC = pathlib.Path(__file__).resolve().parent.parent / "PROPIEDADES.md"


def _n(value: int) -> str:
    return f"{value:,}".replace(",", ".")


@pytest.fixture(scope="module")
def text():
    return DOC.read_text(encoding="utf-8")


def test_document_states_exact_domain_separator_and_context(text, suite):
    assert suite.kem_domain_separator.decode() in text
    assert suite.sig_context.decode() in text


def test_document_sizes_match_the_code(text, suite):
    for value in (
        suite.kem_public_key_size,
        suite.kem_ciphertext_size,
        suite.mlkem.PUBLIC_KEY_SIZE,
        suite.mlkem.CIPHERTEXT_SIZE,
        suite.hqc.PUBLIC_KEY_SIZE,
        suite.hqc.CIPHERTEXT_SIZE,
        suite.sig_signature_size,
        handshake.client_hello_size(suite),
        handshake.server_hello_size(suite),
    ):
        assert _n(value) in text, f"falta {_n(value)} (suite 0x{suite.id:02x})"


def test_document_marks_the_handshake_as_demonstration_only(text):
    assert "solo demostración" in text.lower()


def test_document_states_the_psk_rules(text):
    assert "0x06" in text and "0x07" in text
    assert "exactamente 32 bytes" in text
    assert "L(K3) || L(PSK)" in text


def test_document_lists_every_retired_suite(text):
    for retired in ("0x01", "0x02", "0x03"):
        assert retired in text


def test_document_states_what_the_handshake_signs(text):
    assert f"El byte de versión es `0x{handshake.VERSION:02x}`" in text
    assert "Trenza-HS-v2" in text
    assert "transcripción completa" in text
    assert "SHA3-512" in text


def test_document_states_the_psk_properties_with_their_model(text):
    assert "Raymond Chang" in text
    assert "establecimiento de clave autenticado bajo una clave precompartida" in text
    assert "confirmación de clave" in text
    assert "cambio de modelo de amenaza" in text


def test_document_states_the_hash_property_each_use_relies_on(text):
    for phrase in (
        "oráculo aleatorio",
        "resistencia a colisiones",
        "segunda preimagen",
        "cambio de suite",
    ):
        assert phrase in text, f"falta «{phrase}»"


def test_document_compares_with_the_cfrg_hybrid_kems_draft(text):
    assert "draft-irtf-cfrg-hybrid-kems" in text
    assert "más de dos componentes" in text


# --- Especificación en inglés (SPEC.md) y README ----------------------------

ROOT = DOC.parent


def _en(value: int) -> str:
    return f"{value:,}"


@pytest.fixture(scope="module")
def spec():
    return (ROOT / "SPEC.md").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def test_spec_states_exact_domain_separator_and_context(spec, suite):
    assert suite.kem_domain_separator.decode() in spec
    assert suite.sig_context.decode() in spec


def test_spec_sizes_match_the_code(spec, suite):
    for value in (
        suite.kem_public_key_size,
        suite.kem_ciphertext_size,
        suite.kem_secret_key_size,
        suite.mlkem.PUBLIC_KEY_SIZE,
        suite.mlkem.CIPHERTEXT_SIZE,
        suite.hqc.PUBLIC_KEY_SIZE,
        suite.hqc.CIPHERTEXT_SIZE,
        suite.sig_public_key_size,
        suite.sig_signature_size,
    ):
        assert _en(value) in spec, f"missing {_en(value)} (suite 0x{suite.id:02x})"


def test_spec_states_the_frozen_version_and_the_handshake_status(spec):
    from trenza import __version__

    assert __version__ in spec
    assert "demonstration only" in spec.lower()
    assert f"0x{handshake.VERSION:02x}" in spec
    for retired in ("0x01", "0x02", "0x03"):
        assert retired in spec


def test_spec_states_the_two_part_security_claim(spec):
    for phrase in (
        "Claim C",
        "Claim Q",
        "split-key PRF",
        "random oracle",
        "IND-CCA",
        "Not claimed",
    ):
        assert phrase in spec, f"missing «{phrase}»"


def test_spec_lists_the_open_issues(spec):
    for phrase in ("Kirtchakov", "backbone-hqc", "generated separately", "FIPS 207"):
        assert phrase in spec, f"missing «{phrase}»"


def test_spec_carries_the_test_vector_outputs(spec):
    import json

    vectors = json.loads((ROOT / "vectors" / "combiner.json").read_text())["vectors"]
    assert "vectors/combiner.json" in spec
    for vector in vectors:
        assert vector["K"] in spec, vector["suite_hex"]


def test_readme_is_in_english_and_points_to_the_spec(readme):
    from trenza import __version__

    assert __version__ in readme
    assert "SPEC.md" in readme and "README.es.md" in readme
    assert "research prototype" in readme.lower()


def test_spanish_readme_is_kept(readme):
    spanish = (ROOT / "README.es.md").read_text(encoding="utf-8")
    assert "prototipo de investigación" in spanish.lower()
    assert "SPEC.md" in spanish


def test_spec_pins_the_hqc_revision_and_the_tie_rule(spec):
    for phrase in ("v5.0", "v5.1", "not interoperable", "lowest index"):
        assert phrase in spec, f"missing «{phrase}»"
    assert "It was not checked which revision" not in spec
    assert "It was not checked how" not in spec


def test_properties_document_records_the_hqc_check(text):
    assert "v5.0" in text and "v5.1" in text
    assert "índice más bajo" in text
