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
