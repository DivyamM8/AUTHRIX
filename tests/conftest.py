import os
import sys
import tempfile

import pytest

# Point the app at a throwaway database before it is imported, so the import-time
# init_db() never touches the real passwords.db.
os.environ['AUTHRIX_DB'] = os.path.join(tempfile.mkdtemp(), 'import.db')
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as authrix  # noqa: E402

MASTER = 'correct horse battery staple'


@pytest.fixture
def app_module(tmp_path, monkeypatch):
    monkeypatch.setattr(authrix, 'DB_PATH', str(tmp_path / 'test.db'))
    authrix.init_db()
    authrix.unlocked.clear()
    authrix.failed_logins.update(count=0, until=0.0)
    return authrix


@pytest.fixture
def client(app_module):
    return app_module.app.test_client()


@pytest.fixture
def vault(client):
    """A client with the master password set and the vault unlocked."""
    assert client.post('/api/setup', json={'password': MASTER}).status_code == 200
    return client


def add(client, platform, username, password):
    r = client.post('/api/passwords', json={'platform': platform, 'username': username, 'password': password})
    assert r.status_code == 200, r.get_json()
