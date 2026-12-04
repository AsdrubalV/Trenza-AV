"""Fixtures compartidas: cada prueba corre una vez por suite."""
import pytest

from trenza import sig, suites


@pytest.fixture(scope="session", params=suites.ALL, ids=lambda s: f"nivel{s.level}")
def suite(request):
    return request.param


@pytest.fixture(scope="session")
def other_suite(suite):
    return next(s for s in suites.ALL if s.id != suite.id)


@pytest.fixture(scope="session")
def identities():
    """Dos identidades por suite: [0] el banco / Alice, [1] el impostor / Bob."""
    return {s.id: (sig.keygen(suite=s), sig.keygen(suite=s)) for s in suites.ALL}
