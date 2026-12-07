"""Suites con clave precompartida (PSK): un secreto que no depende de
ninguna matemática de clave pública."""
import os

import pytest

from trenza import handshake, kem, sig, suites

SS = (b"\x01" * 56, b"\x02" * 32, b"\x03" * 32)
CT = (b"\x0a" * 56, b"\x0b" * 40, b"\x0c" * 48)
EK = (b"\x1a" * 56, b"\x1b" * 44, b"\x1c" * 52)
PSK = bytes(range(32))

PAIRS = [(suites.LEVEL3, suites.LEVEL3_PSK), (suites.LEVEL5, suites.LEVEL5_PSK)]


@pytest.fixture(scope="module", params=PAIRS, ids=["nivel3", "nivel5"])
def pair(request):
    """(suite sin PSK, suite equivalente con PSK)."""
    return request.param


@pytest.fixture(scope="module")
def keypair(pair):
    return kem.keygen(suite=pair[1])


@pytest.fixture(scope="module")
def bank(identities, pair):
    return identities[pair[1].id][0]


# --- registro ----------------------------------------------------------------

def test_psk_suites_have_their_own_identifiers():
    assert suites.BY_ID[0x06] is suites.LEVEL3_PSK
    assert suites.BY_ID[0x07] is suites.LEVEL5_PSK


def test_psk_suite_mirrors_its_base_suite_except_for_the_psk(pair):
    base, with_psk = pair
    assert not base.psk and with_psk.psk
    assert with_psk.kem_name == base.kem_name + "+PSK"
    assert with_psk.level == base.level
    assert with_psk.kem_public_key_size == base.kem_public_key_size
    assert with_psk.kem_ciphertext_size == base.kem_ciphertext_size
    assert with_psk.sig_name == base.sig_name
    assert with_psk.kem_domain_separator != base.kem_domain_separator


# --- reglas de la PSK ----------------------------------------------------------

def test_psk_suite_refuses_to_work_without_a_psk(pair, keypair):
    _, with_psk = pair
    pk, sk = keypair
    with pytest.raises(ValueError, match="precompartida"):
        kem.encaps(pk, suite=with_psk)
    ct, _ = kem.encaps(pk, suite=with_psk, psk=PSK)
    with pytest.raises(ValueError, match="precompartida"):
        kem.decaps(sk, ct, suite=with_psk)


@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
def test_psk_must_be_exactly_32_bytes(pair, keypair, length):
    _, with_psk = pair
    with pytest.raises(ValueError, match="32 bytes"):
        kem.encaps(keypair[0], suite=with_psk, psk=b"\x07" * length)


def test_suite_without_psk_refuses_a_psk(pair):
    """Evita creer que hay PSK en uso cuando la suite la ignoraría."""
    base, _ = pair
    pk, _ = kem.keygen(suite=base)
    with pytest.raises(ValueError, match="no admite"):
        kem.encaps(pk, suite=base, psk=PSK)


# --- lo que aporta la PSK --------------------------------------------------------

def test_session_key_depends_on_the_psk(pair, keypair):
    _, with_psk = pair
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=with_psk, psk=PSK)
    assert kem.decaps(sk, ct, suite=with_psk, psk=PSK) == ss
    assert kem.decaps(sk, ct, suite=with_psk, psk=os.urandom(32)) != ss


def test_breaking_all_three_families_is_not_enough_without_the_psk(pair, keypair):
    """El atacante conoce los tres secretos de los componentes (se simula
    dándole la clave secreta), el texto cifrado y la clave pública. Sin la
    PSK no puede reproducir la clave de sesión."""
    _, with_psk = pair
    pk, sk = keypair
    ct, ss = kem.encaps(pk, suite=with_psk, psk=PSK)

    broken = kem.component_secrets(sk, ct, suite=with_psk)
    m_pk, m_ct = with_psk.mlkem.PUBLIC_KEY_SIZE, with_psk.mlkem.CIPHERTEXT_SIZE
    cts = (ct[:56], ct[56 : 56 + m_ct], ct[56 + m_ct :])
    eks = (pk[:56], pk[56 : 56 + m_pk], pk[56 + m_pk :])

    with pytest.raises(ValueError):
        kem.combine(broken, cts, eks, suite=with_psk)          # sin PSK no hay clave
    for guess in (bytes(32), b"\xff" * 32, os.urandom(32)):
        assert kem.combine(broken, cts, eks, suite=with_psk, psk=guess) != ss
    assert kem.combine(broken, cts, eks, suite=with_psk, psk=PSK) == ss


def test_same_inputs_give_different_keys_with_and_without_psk(pair):
    base, with_psk = pair
    assert kem.combine(SS, CT, EK, suite=base) != kem.combine(
        SS, CT, EK, suite=with_psk, psk=PSK
    )


def test_bytes_cannot_slide_between_the_last_secret_and_the_psk(pair):
    _, with_psk = pair
    a = kem.combine((SS[0], SS[1], b"\x03" * 32), CT, EK, suite=with_psk, psk=b"\x03" * 32)
    b = kem.combine((SS[0], SS[1], b"\x03" * 33), CT, EK, suite=with_psk, psk=b"\x03" * 32)
    assert a != b


# --- handshake con PSK -----------------------------------------------------------

def _run(client, server):
    finished, client_channel = client.finish(server.respond(client.hello()))
    return client_channel, server.complete(finished)


def test_handshake_with_matching_psk_works(pair, bank):
    _, with_psk = pair
    pk, sk = bank
    c, s = _run(
        handshake.Client(server_identity=pk, suite=with_psk, psk=PSK),
        handshake.Server(pk, sk, suite=with_psk, psk=PSK),
    )
    assert s.open(c.seal(b"saldo?")) == b"saldo?"


def test_server_with_valid_identity_but_wrong_psk_is_rejected(pair, bank):
    """Aunque la firma sea válida, sin la PSK correcta no se confirma la clave."""
    _, with_psk = pair
    pk, sk = bank
    client = handshake.Client(server_identity=pk, suite=with_psk, psk=PSK)
    server = handshake.Server(pk, sk, suite=with_psk, psk=os.urandom(32))
    with pytest.raises(handshake.HandshakeError, match="no confirmó"):
        client.finish(server.respond(client.hello()))


def test_handshake_endpoints_enforce_the_psk_rules_at_setup(pair, bank, identities):
    base, with_psk = pair
    pk, sk = bank
    with pytest.raises(ValueError, match="precompartida"):
        handshake.Client(server_identity=pk, suite=with_psk)
    with pytest.raises(ValueError, match="precompartida"):
        handshake.Server(pk, sk, suite=with_psk)
    with pytest.raises(ValueError, match="32 bytes"):
        handshake.Server(pk, sk, suite=with_psk, psk=b"corta")
    base_pk, base_sk = identities[base.id][0]
    with pytest.raises(ValueError, match="no admite"):
        handshake.Client(server_identity=base_pk, suite=base, psk=PSK)
    with pytest.raises(ValueError, match="no admite"):
        handshake.Server(base_pk, base_sk, suite=base, psk=PSK)


def test_client_without_psk_cannot_reach_a_psk_server(pair, bank, identities):
    """Mismos tamaños, distinta suite: se rechaza por el identificador."""
    base, with_psk = pair
    pk, sk = bank
    base_pk, _ = identities[base.id][0]
    server = handshake.Server(pk, sk, suite=with_psk, psk=PSK)
    plain_client = handshake.Client(server_identity=base_pk, suite=base)
    with pytest.raises(handshake.HandshakeError, match="no coincide"):
        server.respond(plain_client.hello())


def test_identity_keys_are_plain_slh_dsa_in_psk_suites(pair):
    _, with_psk = pair
    pk, sk = sig.keygen(suite=with_psk)
    assert len(pk) == with_psk.slh.PUBLIC_KEY_SIZE
