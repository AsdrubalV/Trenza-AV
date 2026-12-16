# Trenza-AV 0.5.1

A prototype of hybrid key agreement that does not depend on a single
mathematical problem. It combines elliptic curves, lattices and
error-correcting codes, so that an attacker has to break all three.

Author: Asdrubal Vargas. Designed with assistance from Claude (Anthropic).

> **Status: research prototype.** It has no audit and no formal security
> proof, and it must not protect real data.

- [`SPEC.md`](SPEC.md): the frozen construction, byte by byte, with the exact
  security claims and the open issues. Start here.
- [`vectors/combiner.json`](vectors/combiner.json): test vectors.
- [`PROPIEDADES.md`](PROPIEDADES.md): the longer rationale, in Spanish.
- [`README.es.md`](README.es.md): this page in Spanish.

## What it does

It plays the role RSA has in HTTPS: two parties that do not know each other
verify the identity of the server and agree on a secret key in plain sight.

| Function | Algorithms |
|---|---|
| Agree on the session key | X448 + ML-KEM + HQC, combined as in NIST SP 800-227 |
| Prove identity | SLH-DSA (SHAKE variant), unmodified |
| Encrypt the data | AES-256-GCM |
| Combine and derive keys | SHA3-256, SHA3-512, HKDF, HMAC |

## Suites

A suite is a fixed set of algorithms identified by one byte.

| Suite | Level | Key agreement | Signature |
|---|---|---|---|
| `0x04` | 3 | X448 + ML-KEM-768 + HQC-192 | SLH-DSA-SHAKE-192s |
| `0x05` | 5 | X448 + ML-KEM-1024 + HQC-256 | SLH-DSA-SHAKE-256s |
| `0x06` | 3 | As `0x04`, plus a pre-shared key | SLH-DSA-SHAKE-192s |
| `0x07` | 5 | As `0x05`, plus a pre-shared key | SLH-DSA-SHAKE-256s |
| `0x01`–`0x03` | — | Retired | Retired |

An identifier is never reused. These four suites are frozen as of 0.5.1: any
change gets a new identifier.

## Usage

```bash
pip install -r requirements.txt
python3 demo.py             # full session with the level 3 suite
python3 demo.py --nivel 5   # the same with the level 5 suite
python3 demo.py --psk       # suite with a pre-shared key
python3 -m pytest -q        # about 2 minutes
python3 tools/make_vectors.py   # regenerates the test vectors
```

```python
from trenza import handshake, sig, suites

suite = suites.LEVEL3                          # or suites.LEVEL5
bank_pk, bank_sk = sig.keygen(suite=suite)     # identity of the server

client = handshake.Client(server_identity=bank_pk, suite=suite)
server = handshake.Server(bank_pk, bank_sk, suite=suite)

server_hello = server.respond(client.hello())
finished, client_channel = client.finish(server_hello)   # verifies the bank
server_channel = server.complete(finished)

record = client_channel.seal(b"balance?")
server_channel.open(record)                    # b"balance?"
```

With a pre-shared key, both parties also receive the same 32-byte secret over
another channel:

```python
import secrets

suite = suites.LEVEL3_PSK                      # or suites.LEVEL5_PSK
psk = secrets.token_bytes(32)                  # delivered out of band

client = handshake.Client(server_identity=bank_pk, suite=suite, psk=psk)
server = handshake.Server(bank_pk, bank_sk, suite=suite, psk=psk)
```

The demo prints its messages in Spanish.

## Design

### Key agreement (`trenza/kem.py`)

The three mechanisms run and their secrets are combined in the shape of NIST
SP 800-227, section 4.6, equation (15), extended from two components to three:

```
K = SHA3-256( K1, K2, K3,  c1, c2, c3,  ek1, ek2, ek3,  domain_sep )
```

| Symbol | Meaning |
|---|---|
| `K1, K2, K3` | Secrets of X448, ML-KEM and HQC, in that order |
| `c1, c2, c3` | Ciphertext of each component |
| `ek1, ek2, ek3` | Public key of each component |
| `domain_sep` | A string naming components, order, parameters, combiner and hash |

Each input is encoded separately, prefixed by its length in 4 bytes.

### Pre-shared key (suites `0x06` and `0x07`)

A 32-byte symmetric secret that both parties already share enters the
combiner as one more secret, right after `K3`. It does not depend on any
public-key mathematics. It gives two properties, each in its own model (the
formulation is Raymond Chang's, from the pqc-forum review):

- **Key establishment.** If all three families fell, what remains is not
  public-key security: it is authenticated key establishment under a
  pre-shared key. It holds only if the PSK has real entropy, is not reused and
  is stored securely. It is a change of threat model.
- **Identity.** The server is authenticated by SLH-DSA and by a PSK-bound key
  confirmation. That a server with a valid signature but without the PSK
  cannot finish a session is a property of that confirmation, not of the
  signature.

### Signature (`trenza/sig.py`)

SLH-DSA as FIPS 205 defines it, with a context string of the suite. There is
no construction of our own: earlier versions combined several signatures and
that was dropped, because an unanalyzed combination can weaken the algorithms
it combines.

### Handshake (`trenza/handshake.py`): demonstration only

```
Client                                               Server
   ClientHello: version | suite | random | ephemeral KEM key
   ------------------------------------------------------------>
   ServerHello: version | suite | random | KEM ciphertext
                | confirmation | signature
   <------------------------------------------------------------
   ClientFinished: confirmation
   ------------------------------------------------------------>
                  AES-256-GCM channel in both directions
```

The server signs the full transcript, not a digest of it. This protocol has
not been analyzed and no security claim is made about it. The right place
for the key agreement is an analyzed protocol such as TLS 1.3.

## Measurements

Taken with this code, on one core, Python 3.13.

| Item (bytes) | Level 3 | Level 5 | RSA-2048 |
|---|---|---|---|
| Key-agreement public key | 5,754 | 8,861 | 256 |
| Key-agreement ciphertext | 10,122 | 16,045 | 256 |
| Identity public key | 48 | 64 | 256 |
| Signature | 16,224 | 29,792 | 256 |
| Full handshake on the wire | 32,232 | 54,830 | — |

| Step | Level 3 | Level 5 |
|---|---|---|
| ClientHello (generate ephemeral key) | 7–9 ms | 5–9 ms |
| ServerHello (encapsulate + sign) | 1.7–2.3 s | 1.5–2.3 s |
| ClientFinished (verify + decapsulate) | 10–13 ms | 18–27 ms |

Almost all of the server time is the SLH-DSA signature.

## Security claims in one paragraph

The session key is intended to stay secret if at least one of two things
holds: against a classical attacker, X448 is secure and SHA3-256 behaves as a
random oracle; against a quantum attacker, ML-KEM or HQC is secure and
SHA3-256 over the fixed input layout is a pseudorandom function keyed by that
component's secret. Neither statement is proven for this construction.
`SPEC.md`, section 9, has the exact wording and section 10 the open issues.

## Known limits

- **No proof.** The proof cited by SP 800-227 covers two KEM components.
- **HQC is moving.** The suites use HQC as in specification v5.0. Version
  5.1 (November 2026) raised the error weights and is not interoperable with
  it, and a note posted to pqc-forum in December 2026 questions how the
  specification derives its decapsulation-failure rate. HQC suites will need
  new identifiers to follow v5.1 or FIPS 207.
- **Identity rests on one assumption.** SLH-DSA depends on the SHA-3 family,
  as does the combiner, and ML-KEM and HQC use it internally.
- **Component keys are generated separately,** which gives weaker binding
  than deriving them from one seed.
- **128-bit binding at level 5.** The combiner outputs 256 bits.
- **No audit.** Neither this code nor the libraries it uses were reviewed.
- **X448 does not resist a quantum computer.** It is the classical component.
- **Python.** No constant-time guarantees in our own layer.
- **No certificates.** The server identity key is handed over manually.

## Related work

- **NIST SP 800-227** describes the approved combiners for composite KEMs.
- **draft-irtf-cfrg-hybrid-kems** (IRTF CFRG) defines combiners for one
  post-quantum KEM and one traditional component. It uses the same combiner
  shape but leaves more than two components out of scope.
- **draft-preussmattsson-tls-hqckem** (IETF) defines TLS 1.3 groups with
  HQC, ML-KEM and a curve. Its `HQCKEM256MLKEM1024X448` group uses the same
  three components as suite `0x05`, with the same sizes.
- **RFC 10024** defines the two-component hybrid X25519 + ML-KEM.

## Changes

### 0.5.1

No change to the construction or to the code of the package.

| Change | Reason |
|---|---|
| `SPEC.md`: the frozen construction in English | A stable object for proof and review |
| Security claim written in two parts, classical and quantum | The quantum part cannot rely on a random oracle in a machine-checked proof |
| `vectors/combiner.json` and `tools/make_vectors.py` | Fixed inputs and outputs for other implementations |
| HQC failure-rate note recorded as an open issue | It bears on the level 5 suites |
| HQC revision pinned to v5.0, and the decoder's tie rule checked | The library predates v5.1 |
| README in English; the Spanish one is `README.es.md` | Reviewers read English |

Earlier changes are listed in `README.es.md`.

## What the tests check

- Both sides derive the same key and can talk in both directions.
- The combiner outputs exactly the hash of the documented layout, and
  reproduces the published test vectors.
- The key depends on every secret, every ciphertext, every public key and
  the suite, and on the PSK in the PSK suites.
- Altered ciphertexts, signatures, records and handshake messages are
  rejected, as are retired, unknown or mismatched suites.
- The signature covers the full transcript and not a digest of it.
- The figures and strings in `SPEC.md` and `PROPIEDADES.md` match the code.

It was also checked that the tests fail when each protection is removed from
the code.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.

Copyright 2026 Asdrubal Vargas.
