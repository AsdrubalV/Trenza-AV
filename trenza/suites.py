"""Suites de Trenza-AV: qué algoritmos componen cada conjunto.

Un identificador de suite no se reutiliza nunca. Cuando una suite cambia,
recibe un identificador nuevo y el anterior pasa a RETIRED, de modo que dos
implementaciones nunca interpretan el mismo byte de forma distinta.

    0x01  retirada (versión 0.1): usaba SLH-DSA con SHA-2 y firma sin
          componente clásico.
    0x02  nivel 3: X25519 + ML-KEM-768 + HQC-192
                   | Ed25519 + ML-DSA-65 + SLH-DSA-SHAKE-192s
    0x03  nivel 5: X25519 + ML-KEM-1024 + HQC-256
                   | Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256s

En las dos suites el componente clásico (X25519, Ed25519) ofrece unos 128
bits de seguridad clásica; el nivel indicado es el de los componentes
poscuánticos.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import ModuleType

from pqcrypto.kem import hqc_192, hqc_256, ml_kem_768, ml_kem_1024
from pqcrypto.sign import ml_dsa_65, ml_dsa_87, slh_dsa_shake_192s, slh_dsa_shake_256s

X25519_SIZE = 32
ED25519_PUBLIC_KEY_SIZE = 32
ED25519_SECRET_KEY_SIZE = 32
ED25519_SIGNATURE_SIZE = 64


@dataclass(frozen=True)
class Suite:
    id: int
    level: int
    kem_name: str
    sig_name: str
    mlkem: ModuleType
    hqc: ModuleType
    mldsa: ModuleType
    slh: ModuleType
    mldsa_name: str
    slh_name: str

    # --- acuerdo de clave ---
    @property
    def kem_label(self) -> bytes:
        return f"Trenza-KEM-v1/suite-{self.id:02x}/{self.kem_name}".encode()

    @property
    def kem_public_key_size(self) -> int:
        return X25519_SIZE + self.mlkem.PUBLIC_KEY_SIZE + self.hqc.PUBLIC_KEY_SIZE

    @property
    def kem_ciphertext_size(self) -> int:
        return X25519_SIZE + self.mlkem.CIPHERTEXT_SIZE + self.hqc.CIPHERTEXT_SIZE

    @property
    def kem_secret_key_size(self) -> int:
        # Incluye una copia de la clave pública: el combinador la necesita.
        return (
            X25519_SIZE
            + self.mlkem.SECRET_KEY_SIZE
            + self.hqc.SECRET_KEY_SIZE
            + self.kem_public_key_size
        )

    # --- firma ---
    def sig_context(self, component: str) -> bytes:
        return f"Trenza-Sig-v1/suite-{self.id:02x}/{component}".encode()

    @property
    def sig_public_key_size(self) -> int:
        return (
            ED25519_PUBLIC_KEY_SIZE
            + self.mldsa.PUBLIC_KEY_SIZE
            + self.slh.PUBLIC_KEY_SIZE
        )

    @property
    def sig_signature_size(self) -> int:
        return (
            ED25519_SIGNATURE_SIZE
            + self.mldsa.SIGNATURE_SIZE
            + self.slh.SIGNATURE_SIZE
        )

    @property
    def sig_secret_key_size(self) -> int:
        # Incluye una copia de la clave pública para atar la firma a ella.
        return (
            ED25519_SECRET_KEY_SIZE
            + self.mldsa.SECRET_KEY_SIZE
            + self.slh.SECRET_KEY_SIZE
            + self.sig_public_key_size
        )


LEVEL3 = Suite(
    id=0x02,
    level=3,
    kem_name="X25519+ML-KEM-768+HQC-192",
    sig_name="Ed25519+ML-DSA-65+SLH-DSA-SHAKE-192s",
    mlkem=ml_kem_768,
    hqc=hqc_192,
    mldsa=ml_dsa_65,
    slh=slh_dsa_shake_192s,
    mldsa_name="ML-DSA-65",
    slh_name="SLH-DSA-SHAKE-192s",
)

LEVEL5 = Suite(
    id=0x03,
    level=5,
    kem_name="X25519+ML-KEM-1024+HQC-256",
    sig_name="Ed25519+ML-DSA-87+SLH-DSA-SHAKE-256s",
    mlkem=ml_kem_1024,
    hqc=hqc_256,
    mldsa=ml_dsa_87,
    slh=slh_dsa_shake_256s,
    mldsa_name="ML-DSA-87",
    slh_name="SLH-DSA-SHAKE-256s",
)

ALL = (LEVEL3, LEVEL5)
BY_ID = {s.id: s for s in ALL}
RETIRED = frozenset({0x01})
DEFAULT = LEVEL3
