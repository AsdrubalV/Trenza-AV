"""Generates vectors/combiner.json: fixed inputs and the expected combiner output.

Run from the repository root:

    python3 tools/make_vectors.py

The inputs are synthetic. Each one is SHAKE256(label) truncated to the length
the suite requires, so any implementation can rebuild them from the label
alone. They are NOT valid keys or ciphertexts: these vectors check the byte
layout of the combiner, nothing else.

This script does not call trenza.kem.combine. It computes K from the layout
written in SPEC.md, so that the test suite can compare two independent
computations.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from trenza import __version__, suites  # noqa: E402

OUT = ROOT / "vectors" / "combiner.json"
INLINE_LIMIT = 64  # inputs up to this many bytes are also written in hex


def derive(label: str, length: int) -> bytes:
    return hashlib.shake_256(label.encode()).digest(length)


def lp(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def vector(suite: suites.Suite) -> dict:
    sizes = {
        "K1": suites.X448_SIZE,
        "K2": 32,
        "K3": 32,
        "c1": suites.X448_SIZE,
        "c2": suite.mlkem.CIPHERTEXT_SIZE,
        "c3": suite.hqc.CIPHERTEXT_SIZE,
        "ek1": suites.X448_SIZE,
        "ek2": suite.mlkem.PUBLIC_KEY_SIZE,
        "ek3": suite.hqc.PUBLIC_KEY_SIZE,
    }
    order = ["K1", "K2", "K3"]
    if suite.psk:
        sizes["PSK"] = suites.PSK_SIZE
        order.append("PSK")
    order += ["c1", "c2", "c3", "ek1", "ek2", "ek3"]

    inputs, encoded = {}, b""
    for name in order:
        label = f"Trenza-AV test vector/suite-{suite.id:02x}/{name}"
        value = derive(label, sizes[name])
        entry = {
            "label": label,
            "length": len(value),
            "sha3_256": hashlib.sha3_256(value).hexdigest(),
        }
        if len(value) <= INLINE_LIMIT:
            entry["hex"] = value.hex()
        inputs[name] = entry
        encoded += lp(value)

    separator = suite.kem_domain_separator
    encoded += lp(separator)
    return {
        "suite": suite.id,
        "suite_hex": f"0x{suite.id:02x}",
        "components": suite.kem_name,
        "domain_separator": separator.decode(),
        "input_order": order + ["domain_separator"],
        "inputs": inputs,
        "combiner_input_length": len(encoded),
        "K": hashlib.sha3_256(encoded).hexdigest(),
    }


def main() -> None:
    document = {
        "description": (
            "Trenza-AV combiner test vectors. K = SHA3-256 over the inputs in "
            "input_order, each one prefixed by its length as 4 big-endian "
            "bytes. Every input is SHAKE256(label) truncated to 'length' "
            "bytes. The inputs are synthetic, not valid keys or ciphertexts."
        ),
        "generated_by": "tools/make_vectors.py",
        "trenza_version": __version__,
        "vectors": [vector(s) for s in suites.ALL],
    }
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(f"{OUT.relative_to(ROOT)}: {len(document['vectors'])} vectors")


if __name__ == "__main__":
    main()
