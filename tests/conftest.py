"""Fixtures compartidas: cada prueba corre una vez por suite."""
import os

import pytest

from trenza import sig, suites


@pytest.fixture(scope="session", params=suites.ALL, ids=lambda s: f"0x{s.id:02x}")
def suite(request):
    return request.param


@pytest.fixture(scope="session")
def other_suite(suite):
    """Suite de otro nivel (tamaños distintos) y el mismo modo de PSK."""
    return next(
        s for s in suites.ALL if s.level != suite.level and s.psk == suite.psk
    )


@pytest.fixture(scope="session")
def psk(suite):
    """Clave precompartida de la sesión de pruebas, o None si la suite no la usa."""
    return os.urandom(32) if suite.psk else None


@pytest.fixture(scope="session")
def other_psk(other_suite):
    return os.urandom(32) if other_suite.psk else None


@pytest.fixture(scope="session")
def identities():
    """Dos identidades por suite: [0] el banco / Alice, [1] el impostor / Bob."""
    return {s.id: (sig.keygen(suite=s), sig.keygen(suite=s)) for s in suites.ALL}
