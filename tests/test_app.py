import io
import json
import sqlite3

from conftest import MASTER, add


def entries(client):
    r = client.get('/api/passwords')
    assert r.status_code == 200
    return [(e['platform'], e['username'], e['password']) for e in r.get_json()]


def upload(client, content, filename, password=''):
    data = {'file': (io.BytesIO(content.encode()), filename), 'password': password}
    return client.post('/api/import', data=data, content_type='multipart/form-data')


# ---------------------------------------------------------------- setup / login

def test_status_before_setup(client):
    assert client.get('/api/status').get_json() == {'setup': False, 'unlocked': False}


def test_setup_rejects_short_password(client):
    r = client.post('/api/setup', json={'password': 'short'})
    assert r.status_code == 400


def test_setup_unlocks_and_cannot_repeat(vault):
    assert vault.get('/api/status').get_json() == {'setup': True, 'unlocked': True}
    r = vault.post('/api/setup', json={'password': 'another password'})
    assert r.status_code == 400
    assert r.get_json()['error'] == 'Master password already set.'


def test_login_logout(vault):
    assert vault.post('/api/logout').status_code == 200
    assert vault.get('/api/passwords').status_code == 401
    assert vault.post('/api/login', json={'password': 'wrong password'}).status_code == 403
    assert vault.post('/api/login', json={'password': MASTER}).status_code == 200
    assert vault.get('/api/passwords').status_code == 200


def test_login_before_setup(client):
    r = client.post('/api/login', json={'password': 'anything'})
    assert r.status_code == 400
    assert r.get_json()['error'] == 'Master password not set.'


def test_login_rate_limit(vault, app_module):
    vault.post('/api/logout')
    for _ in range(app_module.MAX_ATTEMPTS):
        vault.post('/api/login', json={'password': 'wrong password'})
    # Locked out even with the right password.
    assert vault.post('/api/login', json={'password': MASTER}).status_code == 429
    app_module.failed_logins['until'] = 0
    assert vault.post('/api/login', json={'password': MASTER}).status_code == 200


def test_idle_timeout_locks_vault(vault, app_module):
    for entry in app_module.unlocked.values():
        entry['last_seen'] -= app_module.IDLE_TIMEOUT + 1
    assert vault.get('/api/passwords').status_code == 401


def test_non_json_body(vault):
    vault.post('/api/logout')
    assert vault.post('/api/login', data='junk').status_code == 400


# ---------------------------------------------------------------- entries

def test_add_list_delete(vault):
    add(vault, 'github', 'me', 's3cret')
    add(vault, 'Amazon', 'me@example.com', 'hunter2')
    assert entries(vault) == [('Amazon', 'me@example.com', 'hunter2'), ('github', 'me', 's3cret')]

    first_id = vault.get('/api/passwords').get_json()[0]['id']
    assert vault.delete(f'/api/passwords/{first_id}').status_code == 200
    assert vault.delete(f'/api/passwords/{first_id}').status_code == 404
    assert len(entries(vault)) == 1


def test_add_requires_all_fields(vault):
    r = vault.post('/api/passwords', json={'username': 'u', 'password': 'p'})
    assert r.status_code == 400


def test_passwords_encrypted_at_rest(vault, app_module):
    add(vault, 'github', 'me', 'plaintext-marker')
    raw = open(app_module.DB_PATH, 'rb').read()
    assert b'plaintext-marker' not in raw
    assert b'correct horse' not in raw


def test_endpoints_require_unlock(client):
    for method, url in [('get', '/api/passwords'), ('post', '/api/passwords'),
                        ('delete', '/api/passwords/1'), ('post', '/api/export'),
                        ('post', '/api/import'), ('post', '/api/change-password')]:
        assert getattr(client, method)(url, json={}).status_code == 401, url


# ---------------------------------------------------------------- change password

def test_change_password_reencrypts(vault, app_module):
    add(vault, 'github', 'me', 's3cret')
    add(vault, 'gitlab', 'me', 'other')
    conn = sqlite3.connect(app_module.DB_PATH)
    before = conn.execute('SELECT password FROM passwords ORDER BY id').fetchall()

    r = vault.post('/api/change-password', json={'current_password': MASTER, 'new_password': 'new master phrase'})
    assert r.status_code == 200
    after = conn.execute('SELECT password FROM passwords ORDER BY id').fetchall()
    conn.close()
    assert before != after

    # Current session keeps working with the new key.
    assert ('github', 'me', 's3cret') in entries(vault)

    vault.post('/api/logout')
    assert vault.post('/api/login', json={'password': MASTER}).status_code == 403
    assert vault.post('/api/login', json={'password': 'new master phrase'}).status_code == 200
    assert sorted(entries(vault)) == [('github', 'me', 's3cret'), ('gitlab', 'me', 'other')]


def test_change_password_wrong_current(vault):
    r = vault.post('/api/change-password', json={'current_password': 'nope nope', 'new_password': 'new master phrase'})
    assert r.status_code == 403
    # Vault must stay unlocked and on the old password.
    assert vault.get('/api/passwords').status_code == 200
    vault.post('/api/logout')
    assert vault.post('/api/login', json={'password': MASTER}).status_code == 200


def test_change_password_rejects_short(vault):
    r = vault.post('/api/change-password', json={'current_password': MASTER, 'new_password': 'short'})
    assert r.status_code == 400


def test_change_password_locks_other_sessions(vault, app_module):
    other = app_module.app.test_client()
    assert other.post('/api/login', json={'password': MASTER}).status_code == 200
    vault.post('/api/change-password', json={'current_password': MASTER, 'new_password': 'new master phrase'})
    assert other.get('/api/passwords').status_code == 401
    assert vault.get('/api/passwords').status_code == 200


# ---------------------------------------------------------------- export

def test_export_requires_master_password(vault):
    assert vault.post('/api/export', json={'format': 'csv', 'password': 'wrong one'}).status_code == 403
    assert vault.post('/api/export', json={'format': 'csv'}).status_code == 400
    assert vault.post('/api/export', json={'format': 'xml', 'password': MASTER}).status_code == 400


def test_export_csv(vault):
    add(vault, 'github', 'me', 'pa,ss"word')
    r = vault.post('/api/export', json={'format': 'csv', 'password': MASTER})
    assert r.status_code == 200
    assert r.mimetype == 'text/csv'
    assert 'attachment; filename="authrix-export-' in r.headers['Content-Disposition']
    lines = r.data.decode().splitlines()
    assert lines[0] == 'name,url,username,password,note'
    assert lines[1] == 'github,,me,"pa,ss""word",'


def test_export_encrypted_backup(vault):
    add(vault, 'github', 'me', 'backup-marker')
    r = vault.post('/api/export', json={'format': 'authrix', 'password': MASTER})
    assert r.status_code == 200
    doc = json.loads(r.data)
    assert doc['format'] == 'authrix-export' and doc['count'] == 1
    assert b'backup-marker' not in r.data


def test_backup_roundtrip_after_password_change(vault, app_module):
    add(vault, 'github', 'me', 's3cret')
    add(vault, 'gitlab', 'you', 'other')
    backup = vault.post('/api/export', json={'format': 'authrix', 'password': MASTER}).data.decode()

    # Start over with a different vault and master password.
    vault.post('/api/change-password', json={'current_password': MASTER, 'new_password': 'new master phrase'})
    for e in vault.get('/api/passwords').get_json():
        vault.delete(f"/api/passwords/{e['id']}")

    assert upload(vault, backup, 'b.json').status_code == 400              # no password
    assert upload(vault, backup, 'b.json', 'wrong pw').get_json()['error'] == 'Wrong backup password.'
    r = upload(vault, backup, 'b.json', MASTER)                             # the old password
    assert r.get_json() == {'imported': 2, 'duplicates': 0, 'invalid': 0}
    assert sorted(entries(vault)) == [('github', 'me', 's3cret'), ('gitlab', 'you', 'other')]

    # Importing again adds nothing.
    assert upload(vault, backup, 'b.json', MASTER).get_json() == {'imported': 0, 'duplicates': 2, 'invalid': 0}


def test_backup_with_hostile_kdf_params_rejected(vault):
    backup = vault.post('/api/export', json={'format': 'authrix', 'password': MASTER}).get_json()
    backup['kdf']['n'] = 2**30
    r = upload(vault, json.dumps(backup), 'evil.json', MASTER)
    assert r.status_code == 400
    assert 'unsupported' in r.get_json()['error']


def test_damaged_backup(vault):
    doc = {'format': 'authrix-export', 'kdf': {'name': 'scrypt'}, 'data': 'x'}
    r = upload(vault, json.dumps(doc), 'bad.json', MASTER)
    assert r.status_code == 400
    assert 'damaged' in r.get_json()['error']


# ---------------------------------------------------------------- CSV import

def test_import_chrome_csv(vault):
    csv_text = ('name,url,username,password,note\n'
                'github.com,https://github.com/login,me,pw1,\n'
                ',https://www.example.org/x,bob,pw2,\n'
                'nopass,https://n.com,u,,\n')
    r = upload(vault, csv_text, 'Chrome Passwords.csv')
    assert r.get_json() == {'imported': 2, 'duplicates': 0, 'invalid': 1}
    assert sorted(entries(vault)) == [('example.org', 'bob', 'pw2'), ('github.com', 'me', 'pw1')]


def test_import_firefox_csv(vault):
    csv_text = ('"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n'
                '"https://accounts.google.com","me@gmail.com","g00gle","","https://accounts.google.com","{x}","1","1","1"\n')
    assert upload(vault, csv_text, 'logins.csv').get_json()['imported'] == 1
    assert entries(vault) == [('accounts.google.com', 'me@gmail.com', 'g00gle')]


def test_import_bitwarden_csv_skips_non_logins(vault):
    csv_text = ('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n'
                ',,login,Netflix,,,0,https://netflix.com,me,nfx,\n'
                ',,note,Wifi notes,secret note,,0,,,,\n')
    r = upload(vault, csv_text, 'bitwarden.csv')
    assert r.get_json() == {'imported': 1, 'duplicates': 0, 'invalid': 0}
    assert entries(vault) == [('Netflix', 'me', 'nfx')]


def test_import_keepass_csv_with_bom(vault):
    csv_text = '﻿"Account","Login Name","Password","Web Site","Comments"\n"Bank","acct1","b@nk","https://bank.com",""\n'
    assert upload(vault, csv_text, 'keepass.csv').get_json()['imported'] == 1
    assert entries(vault) == [('Bank', 'acct1', 'b@nk')]


def test_import_skips_existing_duplicates(vault):
    add(vault, 'GitHub', 'me', 'pw1')
    r = upload(vault, 'name,username,password\ngithub,me,pw1\ngithub,me,pw-different\n', 'x.csv')
    assert r.get_json() == {'imported': 1, 'duplicates': 1, 'invalid': 0}


def test_import_bad_files(vault):
    assert upload(vault, 'just some text\nwith lines\n', 'notes.csv').status_code == 400
    assert upload(vault, '', 'empty.csv').status_code == 400
    r = vault.post('/api/import', data={'file': (io.BytesIO(b'\xff\xfe\x00bad'), 'bin.csv')},
                   content_type='multipart/form-data')
    assert r.status_code == 400
    assert vault.post('/api/import', data={}, content_type='multipart/form-data').status_code == 400


def test_import_too_large(vault):
    big = 'name,username,password\n' + 'x' * (6 * 1024 * 1024)
    r = upload(vault, big, 'big.csv')
    assert r.status_code == 413
    assert 'too large' in r.get_json()['error']


# ---------------------------------------------------------------- frontend serving

def test_index_and_security_headers(client):
    r = client.get('/')
    assert r.status_code == 200
    csp = r.headers['Content-Security-Policy']
    assert "default-src 'self'" in csp and 'cdn.jsdelivr.net' not in csp
    assert r.headers['X-Frame-Options'] == 'DENY'


def test_vendored_assets_served(client):
    for path in ['/static/vendor/bootstrap/bootstrap.min.css',
                 '/static/vendor/bootstrap/bootstrap.bundle.min.js',
                 '/static/vendor/bootstrap-icons/bootstrap-icons.min.css',
                 '/static/vendor/bootstrap-icons/fonts/bootstrap-icons.woff2',
                 '/static/vendor/zxcvbn/zxcvbn.js',
                 '/static/script.js', '/static/style.css']:
        assert client.get(path).status_code == 200, path


def test_no_source_files_exposed(client):
    assert client.get('/app.py').status_code == 404


def test_api_responses_not_cached(vault):
    assert vault.get('/api/passwords').headers['Cache-Control'] == 'no-store'
