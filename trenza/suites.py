"""Suites de Trenza-AV: qué algoritmos componen cada conjunto.

Un identificador de suite no se reutiliza nunca. Cuando una suite cambia,
recibe un identificador nuevo y el anterior pasa a RETIRED, de modo que dos
implementaciones nunca interpretan el mismo byte de forma distinta.

    0x01  retirada (versión 0.1): firma con el hash antiguo, sin X448.
    0x02  retirada (versión 0.2): nivel 3 con curva de 255 bits y firma
          compuesta.
    0x03  retirada (versión 0.2): nivel 5 con curva de 255 bits y firma
          compuesta.
    0x04  nivel 3: X448 + ML-KEM-768 + HQC-192  |  SLH-DSA-SHAKE-192s
    0x05  nivel 5: X448 + ML-KEM-1024 + HQC-256 |  SLH-DSA-SHAKE-256s
    0x06  como 0x04, más una clave precompartida (PSK) obligatoria
    0x07  como 0x05, más una clave precompartida (PSK) obligatoria

En las suites con PSK, un secreto simétrico de 32 bytes que las dos partes
ya comparten por otro canal entra al combinador como un secreto más. No
depende de ninguna matemática de clave pública.

X448 ofrece unos 224 bits de seguridad clásica y ninguna resistencia
cuántica; el nivel indicado es el de los componentes poscuánticos.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import ModuleType

from pqcrypto.kem import hqc_192, hqc_256, ml_kem_768, ml_kem_1024
from pqcrypto.sign import slh_dsa_shake_192s, slh_dsa_shake_256s

X448_SIZE = 56
PSK_SIZE = 32

# Combinador y función hash del acuerdo de clave (ver kem.py).
KEM_COMBINER = "SP800-227-eq15"
KEM_HASH = "SHA3-256"


@dataclass(frozen=True)
class Suite:
    id: int
    level: int
    kem_name: str
    sig_name: str
    mlkem: ModuleType
    hqc: ModuleType
    slh: ModuleType
    psk: bool = False  # True: la suite exige una clave precompartida

    # --- acuerdo de clave ---
    @property
    def kem_domain_separator(self) -> bytes:
        """Identifica el esquema compuesto completo, como pide SP 800-227:
        componentes y su orden, parámetros, combinador y función hash."""
        return (
            f"Trenza-KEM-v2/suite-{self.id:02x}/{self.kem_name}"
            f"/{KEM_COMBINER}/{KEM_HASH}"
        ).encode()

    @property
    def kem_public_key_size(self) -> int:
        return X448_SIZE + self.mlkem.PUBLIC_KEY_SIZE + self.hqc.PUBLIC_KEY_SIZE

    @property
    def kem_ciphertext_size(self) -> int:
        return X448_SIZE + self.mlkem.CIPHERTEXT_SIZE + self.hqc.CIPHERTEXT_SIZE

    @property
    def kem_secret_key_size(self) -> int:
        # Incluye una copia de la clave pública: el combinador la necesita.
        return (
            X448_SIZE
            + self.mlkem.SECRET_KEY_SIZE
            + self.hqc.SECRET_KEY_SIZE
            + self.kem_public_key_size
        )

    # --- firma: SLH-DSA sin modificar ---
    @property
    def sig_context(self) -> bytes:
        """Cadena de contexto de FIPS 205 que separa estas firmas de las de
        cualquier otro uso de la misma clave."""
        return f"Trenza-Sig-v2/suite-{self.id:02x}/{self.sig_name}".encode()

    @property
    def sig_public_key_size(self) -> int:
        return self.slh.PUBLIC_KEY_SIZE

    @property
    def sig_signature_size(self) -> int:
        return self.slh.SIGNATURE_SIZE

    @property
    def sig_secret_key_size(self) -> int:
        return self.slh.SECRET_KEY_SIZE


LEVEL3 = Suite(
    id=0x04,
    level=3,
    kem_name="X448+ML-KEM-768+HQC-192",
    sig_name="SLH-DSA-SHAKE-192s",
    mlkem=ml_kem_768,
    hqc=hqc_192,
    slh=slh_dsa_shake_192s,
)

LEVEL5 = Suite(
    id=0x05,
    level=5,
    kem_name="X448+ML-KEM-1024+HQC-256",
    sig_name="SLH-DSA-SHAKE-256s",
    mlkem=ml_kem_1024,
    hqc=hqc_256,
    slh=slh_dsa_shake_256s,
)

LEVEL3_PSK = Suite(
    id=0x06,
    level=3,
    kem_name="X448+ML-KEM-768+HQC-192+PSK",
    sig_name="SLH-DSA-SHAKE-192s",
    mlkem=ml_kem_768,
    hqc=hqc_192,
    slh=slh_dsa_shake_192s,
    psk=True,
)

LEVEL5_PSK = Suite(
    id=0x07,
    level=5,
    kem_name="X448+ML-KEM-1024+HQC-256+PSK",
    sig_name="SLH-DSA-SHAKE-256s",
    mlkem=ml_kem_1024,
    hqc=hqc_256,
    slh=slh_dsa_shake_256s,
    psk=True,
)

ALL = (LEVEL3, LEVEL5, LEVEL3_PSK, LEVEL5_PSK)
BY_ID = {s.id: s for s in ALL}
RETIRED = frozenset({0x01, 0x02, 0x03})
DEFAULT = LEVEL3
