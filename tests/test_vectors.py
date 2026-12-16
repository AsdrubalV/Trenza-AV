"""Vectores de prueba del combinador: entradas fijas, salida fija.

Las entradas son bytes sintéticos derivados con SHAKE256 a partir de una
etiqueta; no son claves ni textos cifrados válidos. Sirven para que otra
implementación compruebe, byte a byte, la disposición del combinador.
"""
import hashlib
import json
import pathlib

import pytest

from trenza import kem, suites

FILE = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "combiner.json"


@pytest.fixture(scope="module")
def data():
    return json.loads(FILE.read_text(encoding="utf-8"))


def _value(entry):
    return hashlib.shake_256(entry["label"].encode()).digest(entry["length"])


def _lp(value):
    return len(value).to_bytes(4, "big") + value


def _inputs(vector):
    return {name: _value(entry) for name, entry in vector["inputs"].items()}


def test_there_is_one_vector_per_suite(data):
    assert sorted(v["suite"] for v in data["vectors"]) == sorted(
        s.id for s in suites.ALL
    )


def test_inputs_have_the_sizes_of_the_suite(data):
    for vector in data["vectors"]:
        suite = suites.BY_ID[vector["suite"]]
        values = _inputs(vector)
        assert len(values["K1"]) == 56 and len(values["c1"]) == 56
        assert len(values["ek1"]) == 56
        assert len(values["K2"]) == 32 and len(values["K3"]) == 32
        assert len(values["c2"]) == suite.mlkem.CIPHERTEXT_SIZE
        assert len(values["ek2"]) == suite.mlkem.PUBLIC_KEY_SIZE
        assert len(values["c3"]) == suite.hqc.CIPHERTEXT_SIZE
        assert len(values["ek3"]) == suite.hqc.PUBLIC_KEY_SIZE
        assert ("PSK" in values) == suite.psk
        if suite.psk:
            assert len(values["PSK"]) == 32


def test_recorded_digests_match_the_derived_inputs(data):
    for vector in data["vectors"]:
        for name, entry in vector["inputs"].items():
            value = _value(entry)
            assert hashlib.sha3_256(value).hexdigest() == entry["sha3_256"], name
            if "hex" in entry:
                assert value.hex() == entry["hex"], name


def test_domain_separator_is_the_one_of_the_suite(data):
    for vector in data["vectors"]:
        suite = suites.BY_ID[vector["suite"]]
        assert vector["domain_separator"] == suite.kem_domain_separator.decode()


def test_combiner_reproduces_every_vector(data):
    for vector in data["vectors"]:
        suite = suites.BY_ID[vector["suite"]]
        v = _inputs(vector)
        key = kem.combine(
            (v["K1"], v["K2"], v["K3"]),
            (v["c1"], v["c2"], v["c3"]),
            (v["ek1"], v["ek2"], v["ek3"]),
            suite=suite,
            psk=v.get("PSK"),
        )
        assert key.hex() == vector["K"], f"suite 0x{suite.id:02x}"


def test_vectors_follow_the_documented_layout(data):
    """Recalcula K sin usar el código del paquete, solo la disposición escrita."""
    for vector in data["vectors"]:
        v = _inputs(vector)
        order = ["K1", "K2", "K3"]
        if "PSK" in v:
            order.append("PSK")
        order += ["c1", "c2", "c3", "ek1", "ek2", "ek3"]
        encoded = b"".join(_lp(v[name]) for name in order)
        encoded += _lp(vector["domain_separator"].encode())
        assert len(encoded) == vector["combiner_input_length"]
        assert hashlib.sha3_256(encoded).hexdigest() == vector["K"]
