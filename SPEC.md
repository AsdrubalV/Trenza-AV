# Trenza-AV 0.5.1 — Specification of the frozen construction

Author: Asdrubal Vargas. Designed with assistance from Claude (Anthropic).

**Status: research prototype.** No security proof, no audit. It must not
protect real data. This document fixes the construction byte by byte and
states exactly what is claimed and what is not, so that a proof or a review
has a stable object to work on.

**Frozen** means: suites `0x04` to `0x07`, as written here, will not change.
Any change of algorithm, parameter, order, encoding or hash gets a new suite
identifier and this document is not edited to fit it. Version 0.5.1 changes
no code in the construction relative to 0.5.0; it adds this specification and
the test vectors.

The Spanish document `PROPIEDADES.md` holds the longer rationale. Where the
two differ, this document is the reference.

## 1. Notation

| Symbol | Meaning |
|---|---|
| `a \|\| b` | Concatenation of byte strings |
| `L(x)` | Length of `x` as 4 bytes, big-endian, followed by `x` |
| `K1, K2, K3` | Shared secrets of X448, ML-KEM and HQC, in that order |
| `c1, c2, c3` | Ciphertext of each component |
| `ek1, ek2, ek3` | Encapsulation (public) key of each component |
| `PSK` | Pre-shared key, 32 bytes (suites `0x06` and `0x07` only) |

The component order is always **X448, ML-KEM, HQC**. It governs public keys,
ciphertexts, secret keys and combiner inputs.

## 2. Suites

A suite is a fixed set of algorithms identified by one byte. It is configured
on each side, never negotiated.

| Suite | Level | Key agreement | Signature |
|---|---|---|---|
| `0x04` | 3 | X448 + ML-KEM-768 + HQC-192 | SLH-DSA-SHAKE-192s |
| `0x05` | 5 | X448 + ML-KEM-1024 + HQC-256 | SLH-DSA-SHAKE-256s |
| `0x06` | 3 | As `0x04`, plus a mandatory PSK | SLH-DSA-SHAKE-192s |
| `0x07` | 5 | As `0x05`, plus a mandatory PSK | SLH-DSA-SHAKE-256s |
| `0x01`, `0x02`, `0x03` | — | Retired. Always rejected | Retired |

The level is that of the post-quantum components. X448 gives about 224 bits
of classical security and none against a quantum computer.

## 3. Components

| Component | Reference | Implementation used by the prototype |
|---|---|---|
| X448 | RFC 7748 | `cryptography` 50.0.1 |
| ML-KEM-768, ML-KEM-1024 | FIPS 203 | `pqcrypto` 1.0.0 (`backbone-ml-kem` 0.2.0) |
| HQC-192, HQC-256 | HQC specification v5.0 (August 2025); FIPS 207 not yet published | `pqcrypto` 1.0.0 (`backbone-hqc` 0.2.0) |
| SLH-DSA-SHAKE-192s, -256s | FIPS 205 | `pqcrypto` 1.0.0 |
| SHA3-256, SHA3-512, SHAKE256 | FIPS 202 | Python standard library |
| AES-256-GCM (demo channel) | SP 800-38D | `cryptography` 50.0.1 |

The crate names were read from the library binary. Apart from the HQC check
below, the source code of the libraries was not reviewed.

**HQC revision.** The frozen suites use HQC as in specification v5.0, not
v5.1. The evidence, from the published source of `backbone-hqc` 0.2.0:

- Its README states byte-for-byte validation against the HQC team's reference
  implementation v5.0.0.
- Its weights are ω = 100 and ω_r = ω_e = 114 for HQC-192, and ω = 131 and
  ω_r = ω_e = 149 for HQC-256.
- Its secret keys measure 4,602 and 7,333 bytes. In v5.1 the secret key is a
  32-byte seed.

Specification v5.1 (9 November 2026) raises ω by one in every parameter set
and ω_r by one in HQC-1 and HQC-5, and is not interoperable with v5.0. An
implementation of these suites built on an HQC v5.1 library will therefore
not interoperate with this one. The optimized code path of the crate
(carry-less multiplication) is not compiled into the library used here.

### 3.1 Sizes (bytes)

| | Suites `0x04`, `0x06` | Suites `0x05`, `0x07` |
|---|---|---|
| X448 public key, ciphertext, shared secret | 56 | 56 |
| ML-KEM public key | 1,184 | 1,568 |
| ML-KEM ciphertext | 1,088 | 1,568 |
| HQC public key | 4,514 | 7,237 |
| HQC ciphertext | 8,978 | 14,421 |
| ML-KEM and HQC shared secret | 32 | 32 |
| **Composite public key** | **5,754** | **8,861** |
| **Composite ciphertext** | **10,122** | **16,045** |
| **Composite secret key** | **12,812** | **19,418** |
| Session key `K` | 32 | 32 |
| Signature public key | 48 | 64 |
| **Signature** | **16,224** | **29,792** |

## 4. Composite formats

Direct concatenation without separators. Every field has a fixed size inside
a suite, and an input of any other length is rejected.

```
public_key  = ek1 || ek2 || ek3
ciphertext  = c1  || c2  || c3
secret_key  = sk_X448 || sk_ML-KEM || sk_HQC || public_key
```

## 5. Key agreement

### 5.1 Key generation

Each component key pair is generated independently with fresh randomness.
The three key pairs are **generated separately**, not derived from one seed.

### 5.2 X448 as a component

X448 is a Diffie-Hellman exchange, not a KEM. It enters the combiner as:

| Role | Value |
|---|---|
| `K1` | The raw X448 output, 56 bytes |
| `c1` | The ephemeral public key of the encapsulating side |
| `ek1` | The public key of the decapsulating side |

### 5.3 Encapsulation

Input: a composite public key, and the PSK in suites `0x06` and `0x07`.

1. Check the PSK rules of section 7 and fail if they are not met.
2. Split the public key into `ek1`, `ek2`, `ek3`.
3. Generate an ephemeral X448 key pair. `c1` is its public key and
   `K1 = X448(ephemeral secret, ek1)`. If the result is the all-zero value,
   fail with an error.
4. `(c2, K2) = ML-KEM.Encaps(ek2)`.
5. `(c3, K3) = HQC.Encaps(ek3)`.
6. Output `ciphertext = c1 || c2 || c3` and `K` from section 6.

### 5.4 Decapsulation

Input: a composite secret key, a composite ciphertext, and the PSK in suites
`0x06` and `0x07`.

1. Split the secret key and the ciphertext.
2. `K1 = X448(sk_X448, c1)`. If the result is the all-zero value, fail with
   an error.
3. `K2 = ML-KEM.Decaps(sk_ML-KEM, c2)` and `K3 = HQC.Decaps(sk_HQC, c3)`.
   Neither returns an error on a modified ciphertext: each returns a
   different secret, and the mismatch shows only later, when the key is
   used.
4. Output `K` from section 6, using the public key stored in the secret key.

## 6. Combiner

Suites `0x04` and `0x05`:

```
K = SHA3-256( L(K1) || L(K2) || L(K3)
           || L(c1) || L(c2) || L(c3)
           || L(ek1) || L(ek2) || L(ek3)
           || L(domain_sep) )
```

Suites `0x06` and `0x07`. The PSK is one more secret, placed right after
`K3`:

```
K = SHA3-256( L(K1) || L(K2) || L(K3) || L(PSK)
           || L(c1) || L(c2) || L(c3)
           || L(ek1) || L(ek2) || L(ek3)
           || L(domain_sep) )
```

`domain_sep` is the exact ASCII string of the suite:

```
Trenza-KEM-v2/suite-04/X448+ML-KEM-768+HQC-192/SP800-227-eq15/SHA3-256
Trenza-KEM-v2/suite-05/X448+ML-KEM-1024+HQC-256/SP800-227-eq15/SHA3-256
Trenza-KEM-v2/suite-06/X448+ML-KEM-768+HQC-192+PSK/SP800-227-eq15/SHA3-256
Trenza-KEM-v2/suite-07/X448+ML-KEM-1024+HQC-256+PSK/SP800-227-eq15/SHA3-256
```

It names the components, their order, the parameter sets, the combiner and
the hash. No separator is a suffix of another. Since the separators differ,
the same inputs never give the same key with and without a PSK.

The shape is that of NIST SP 800-227, section 4.6, equation (15), extended
from two components to three, and of the universal combiner of
`draft-irtf-cfrg-hybrid-kems-12`. It differs from both in the number of
components, and from the draft in the component order and in the length
prefixes.

## 7. Pre-shared key (suites `0x06` and `0x07`)

- Exactly 32 bytes, uniformly random. Never a password.
- Delivered over a channel other than the one being protected.
- One PSK per pair of parties, not reused with third parties or in other
  protocols, and stored like a secret key.
- A PSK suite refuses to run without a PSK. A suite without PSK refuses to
  accept one. There is no mode in which a PSK is silently ignored.
- The PSK never travels on the network.

## 8. Signature

The signature is the output of SLH-DSA as defined in FIPS 205, with no prefix
or wrapper. The message is signed as given, without pre-hashing. The FIPS 205
context string is the exact ASCII string of the suite:

```
Trenza-Sig-v2/suite-04/SLH-DSA-SHAKE-192s
Trenza-Sig-v2/suite-05/SLH-DSA-SHAKE-256s
Trenza-Sig-v2/suite-06/SLH-DSA-SHAKE-192s
Trenza-Sig-v2/suite-07/SLH-DSA-SHAKE-256s
```

A Trenza-AV signature key must not sign in any other protocol or context.

## 9. Security claims

Every claim in this section is **design intent**. None is proven for this
construction. They are written so that each one can be proven or refuted.

### 9.1 Session-key secrecy, suites `0x04` and `0x05`

The session key `K` is intended to be indistinguishable from random against
an active attacker (IND-CCA of the composite KEM) if **at least one** of the
following holds.

**Claim C (classical attacker).** X448 satisfies the strong Diffie-Hellman
assumption in the nominal-group sense, and SHA3-256 is modelled as a random
oracle.

**Claim Q (quantum attacker).** ML-KEM or HQC is an IND-CCA2 secure KEM with
negligible decapsulation-failure probability for every message, and SHA3-256
over the fixed layout of section 6 is a pseudorandom function when keyed by
the shared secret of that component, with every other input chosen by the
attacker (a split-key PRF in the sense of Giacon, Heuer and Poettering).

Claim Q is stated without the random oracle on purpose. The random-oracle
model implies the split-key PRF property against classical attackers, but the
post-quantum sound version of CryptoVerif (Blanchet and Jacomme, CSF 2024)
does not support the quantum random oracle, so a machine-checked proof against
quantum attackers has to start from a PRF-style assumption on the hash.

The two claims need two separate proofs. Claim C uses no assumption on the
KEMs and Claim Q uses none on X448.

### 9.2 Suites with a pre-shared key, `0x06` and `0x07`

Two distinct properties, each in its own model. The formulation is the one
proposed by Raymond Chang in the public review of the prototype.

**Property A (key establishment).** While at least one component holds, the
property is that of 9.1. If all three fail, what remains is not public-key
security: it is authenticated key establishment under a pre-shared key. It
holds only if the PSK has real entropy, is not reused beyond what the
combiner binds, and is stored securely, and if SHA3-256 over the layout of
section 6 is a pseudorandom function keyed by the PSK. This is a change of
threat model, not an addition to the KEM argument. In that model there is no
forward secrecy with respect to the PSK.

**Property B (identity).** The server is authenticated by SLH-DSA and by a
PSK-bound key confirmation. That a server with a valid signature but the
wrong PSK cannot complete a session is a property of the key confirmation,
not of the signature. Key confirmation belongs to the demonstration
handshake of appendix A, so this property is observed in tests but not
analyzed.

### 9.3 Binding

`K` is intended to be bound to every ciphertext, every public key and the
suite (LEAK-BIND-K-CT and LEAK-BIND-K-PK). This relies on the collision
resistance of SHA3-256. With a 256-bit output the bound is 128 bits, in the
level 5 suites as well. Because the component keys are generated separately,
no binding stronger than LEAK-BIND is intended.

### 9.4 Signature

The properties of SLH-DSA as stated in FIPS 205, inherited without change.

### 9.5 Not claimed

- That the three-component combiner is secure. The proof cited by SP 800-227
  covers two KEM components in the random-oracle model.
- That SHA3-256 has the split-key PRF property of Claim Q.
- Any property of the handshake of appendix A.
- Resistance to side channels, or constant-time execution.
- That the HQC implementation matches the final standard.
- Conformance to `draft-irtf-cfrg-hybrid-kems`, which is scoped to two
  components, or interoperability with `draft-preussmattsson-tls-hqckem`.
- Anything about recent or unpublished cryptanalytic results on elliptic
  curves or lattices.

### 9.6 What each use of the hash relies on

| Use | Function | Property relied on |
|---|---|---|
| Combiner, secrecy | SHA3-256 | Random oracle (Claim C); split-key PRF (Claim Q, Property A) |
| Combiner, binding | SHA3-256 | Collision resistance, 128 bits |
| SLH-DSA | SHAKE256 | Collision and second-preimage resistance, PRF-style internal calls |
| Inside ML-KEM and HQC | SHA-3, SHAKE | Whatever each specification requires; not analyzed here |

Only X448 and AES-256-GCM sit outside the Keccak family. There is
deliberately no second hash inside the construction. The hash is a named
parameter of the suite, and replacing it means a new suite identifier.

## 10. Open issues

1. **No proof.** Neither Claim C nor Claim Q is proven. The intended route
   is a CryptoVerif model of the combiner alone, non-PSK suites first, with
   two proofs as in 9.1.
2. **HQC decapsulation failures.** Claim Q needs a failure bound that holds
   for every message. D. Kirtchakov reported on pqc-forum (15 December 2026)
   that the HQC specification derives its failure rate for a uniformly random
   message, while the tie rule of the inner decoder makes the failure event
   depend on the message. No attack is reported. In the model of that note,
   the probability of the event it bounds is between about 1 and 8 bits above
   the specification's table for HQC-5, and within the table for HQC-3. The
   note does not claim that wrong decryptions are that frequent. According to
   the note, the HQC team has agreed that the tie-breaking procedure has to
   change (their statement names HQC-1), and NIST plans a change of HQC
   parameters. Suites `0x05` and `0x07` use HQC-256 (HQC-5) and
   suites `0x04` and `0x06` use HQC-192 (HQC-3). Checked for this prototype:
   the inner decoder of `backbone-hqc` 0.2.0 resolves an exact tie to the
   lowest index, the rule the note analyzes, so its observation applies here.
   This was verified by running the crate's decoder on constructed two-way
   ties (`tools/hqc_tie_check.md`). The note's figures are for the weights of
   v5.1; no bound was computed for the v5.0 weights these suites use. The
   decoder defects reported in the HQC team's optimized C implementation
   concern code this library does not contain.
3. **HQC has already moved.** The suites use the v5.0 weights. The HQC team
   raised them in v5.1, citing the new failure analysis and minor
   cryptanalytic improvements. Moving to v5.1, or to FIPS 207 when it is
   published, needs new suite identifiers.
4. **Component keys are generated separately.** The library does not accept
   a seed. `draft-irtf-cfrg-hybrid-kems` derives both component keys from one
   seed by default and notes that separate generation weakens binding.
5. **No key-generation or encapsulation vectors.** For the same reason, the
   test vectors of section 11 cover the combiner only.
6. **PSK identification and rotation** are not specified.
7. **The handshake is not analyzed.** See appendix A.
8. **No review of the implementation or of the libraries.**

## 11. Test vectors

`vectors/combiner.json` holds one vector per suite. Every input is
`SHAKE256(label)` truncated to the required length, with
`label = "Trenza-AV test vector/suite-XX/NAME"`, for example
`Trenza-AV test vector/suite-04/K1`. The inputs are synthetic: they are not
valid keys or ciphertexts, and they check the byte layout of section 6 only.
The file is produced by `tools/make_vectors.py`, which does not call the
package's combiner, and `tests/test_vectors.py` compares the two.

| Suite | Length of the hashed input (bytes) | `K` |
|---|---|---|
| `0x04` | 16,106 | `fd9350905f52d28cc941a3c623ff932397e2f7dd0d76173765052711de889bd5` |
| `0x05` | 25,137 | `b32a81a42172bb0a361c46e3e6c98634e2302ba234ab074d9839c260358bf1e9` |
| `0x06` | 16,146 | `48df2084befcd0cad60460a666ac3064d9cd4dfa1bef732d32a1c2744ead0207` |
| `0x07` | 25,177 | `6a3c658fbc7265eb5593d29a9e37ae6db852ef53f6e0b75259edfaaad26ff5b9` |

## Appendix A. Handshake (demonstration only)

This protocol has not been analyzed and no security claim is made about it.
It exists so that the demo runs end to end. The right place for the key
agreement is an analyzed protocol such as TLS 1.3. Its version byte is
`0x02`.

| Message | Fields | Suites `0x04`, `0x06` | Suites `0x05`, `0x07` |
|---|---|---|---|
| ClientHello | version (1), suite (1), random (32), composite public key | 5,788 | 8,895 |
| ServerHello | version (1), suite (1), random (32), composite ciphertext, confirmation (32), signature | 26,412 | 45,903 |
| ClientFinished | confirmation (32) | 32 | 32 |

```
transcript   = L("Trenza-HS-v2") || L(ClientHello) || L(core) || L(identity)
core         = version || suite || random || composite ciphertext
identity     = signature public key of the server

signature    = SLH-DSA(transcript)
digest       = SHA3-512(transcript)
key_x        = HKDF-SHA3-256(secret = K, salt = digest,
                             info = "Trenza-HS-v2 " || label_x)
conf_server  = HMAC-SHA3-256(key_server_confirm, "server" || digest)
final        = SHA3-512(digest || conf_server || signature)
conf_client  = HMAC-SHA3-256(key_client_confirm, "client" || final)
```

The four labels are `client to server`, `server to client`, `server confirm`
and `client confirm`. The server signs the full transcript, not a digest of
it. The channel is AES-256-GCM with one key per direction, a 64-bit record
counter as nonce, and strict counter order.

## Appendix B. Related work

- NIST SP 800-227, section 4.6: the combiner shape.
- `draft-irtf-cfrg-hybrid-kems-12`: the same shape for one post-quantum KEM
  and one traditional component. More than two components are out of its
  scope and it does not address pre-shared keys.
- `draft-preussmattsson-tls-hqckem`: the same three components inside
  TLS 1.3, with the same sizes as suite `0x05`.
- F. Giacon, F. Heuer, B. Poettering, "KEM Combiners", PKC 2018: combiners
  for any number of KEMs and the split-key PRF notion.
- B. Blanchet, C. Jacomme, "Post-quantum sound CryptoVerif and verification
  of hybrid TLS and SSH key-exchanges", CSF 2024.
- D. Kirtchakov, note on the HQC failure rate, pqc-forum, 15 December 2026,
  https://doi.org/10.5281/zenodo.25228847.

## Appendix C. Origin

The construction was revised after public review on the NIST pqc-forum list
(thread "Trenza-AV: three-family hybrid prototype", December 2026), with
comments from John Preuß Mattsson, Greg Maxwell, Raymond Chang, Demi Marie
Obenour and Mayckon Giovani. Their comments do not imply that they endorse
this prototype.
