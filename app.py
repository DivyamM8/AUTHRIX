import os
import io
import csv
import json
import base64
import secrets
import sqlite3
import time
from datetime import date
from urllib.parse import urlparse
from flask import Flask, Response, request, jsonify, session, send_from_directory
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get('AUTHRIX_DB', os.path.join(BASE_DIR, 'passwords.db'))

VERIFIER_PLAINTEXT = b'authrix-vault'
EXPORT_FORMAT = 'authrix-export'
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
IDLE_TIMEOUT = 15 * 60          # seconds of inactivity before the vault locks
MAX_ATTEMPTS = 5                # failed password checks allowed before a lockout
LOCKOUT_SECONDS = 60

app = Flask(__name__, static_folder='static')
app.secret_key = os.urandom(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)

# Derived vault keys live only in memory, so the vault locks when the server stops.
# token -> {'fernet': Fernet, 'last_seen': float}
unlocked = {}
failed_logins = {'count': 0, 'until': 0.0}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''
    CREATE TABLE IF NOT EXISTS passwords (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        platform TEXT NOT NULL,
        username TEXT NOT NULL,
        password TEXT NOT NULL
    )
    ''')
    c.execute('''
    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value BLOB NOT NULL
    )
    ''')
    conn.commit()
    conn.close()


def get_meta(key):
    conn = get_db()
    row = conn.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
    conn.close()
    return row['value'] if row else None


def is_setup():
    return get_meta('verifier') is not None


def derive_fernet(password, salt):
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    key = kdf.derive(password.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def start_session(fernet):
    token = secrets.token_urlsafe(32)
    unlocked[token] = {'fernet': fernet, 'last_seen': time.time()}
    session.clear()
    session['token'] = token


def current_fernet():
    """Return the vault key for this session, or None if it is locked."""
    token = session.get('token')
    entry = unlocked.get(token)
    if not entry:
        return None
    if time.time() - entry['last_seen'] > IDLE_TIMEOUT:
        unlocked.pop(token, None)
        return None
    entry['last_seen'] = time.time()
    return entry['fernet']


def check_master(password):
    """Verify the master password with rate limiting.

    Returns (fernet, None) on success or (None, error_response) on failure.
    A wrong password is 403, so 401 always means "vault is locked".
    """
    now = time.time()
    if now < failed_logins['until']:
        wait = int(failed_logins['until'] - now) + 1
        return None, (jsonify({'error': f'Too many attempts. Try again in {wait}s.'}), 429)
    if not password:
        return None, (jsonify({'error': 'Password required.'}), 400)

    fernet = derive_fernet(password, get_meta('salt'))
    try:
        ok = fernet.decrypt(get_meta('verifier')) == VERIFIER_PLAINTEXT
    except InvalidToken:
        ok = False

    if not ok:
        failed_logins['count'] += 1
        if failed_logins['count'] >= MAX_ATTEMPTS:
            failed_logins['count'] = 0
            failed_logins['until'] = now + LOCKOUT_SECONDS
        return None, (jsonify({'error': 'Incorrect master password.'}), 403)

    failed_logins['count'] = 0
    return fernet, None


def new_master_error(password):
    if not password or len(password) < 8:
        return jsonify({'error': 'Master password must be at least 8 characters.'}), 400
    return None


def store_master(conn, fernet, salt):
    conn.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)', ('salt', salt))
    conn.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)',
                 ('verifier', fernet.encrypt(VERIFIER_PLAINTEXT)))


def load_entries(f):
    conn = get_db()
    rows = conn.execute('SELECT * FROM passwords ORDER BY platform COLLATE NOCASE').fetchall()
    conn.close()
    return [{
        'id': row['id'],
        'platform': row['platform'],
        'username': row['username'],
        'password': f.decrypt(row['password'].encode()).decode()
    } for row in rows]


def json_body():
    return request.get_json(silent=True) or {}


init_db()


@app.after_request
def security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    if request.path.startswith('/api/'):
        resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.errorhandler(413)
def too_large(e):
    return jsonify({'error': 'File too large (max 5 MB).'}), 413

#API ENDPOINTS

#--------------------------status---

@app.route('/api/status', methods=['GET'])
def status():
    return jsonify({'setup': is_setup(), 'unlocked': current_fernet() is not None})

#--------------------------masterkey---

@app.route('/api/setup', methods=['POST'])
def setup_master():
    if is_setup():
        return jsonify({'error': 'Master password already set.'}), 400
    password = json_body().get('password')
    err = new_master_error(password)
    if err:
        return err

    salt = os.urandom(16)
    fernet = derive_fernet(password, salt)
    conn = get_db()
    store_master(conn, fernet, salt)
    conn.commit()
    conn.close()

    start_session(fernet)
    return jsonify({'message': 'Master password set.'})


@app.route('/api/change-password', methods=['POST'])
def change_password():
    if not current_fernet():
        return jsonify({'error': 'Unauthorized'}), 401

    data = json_body()
    new_password = data.get('new_password')
    err = new_master_error(new_password)
    if err:
        return err
    old_f, err = check_master(data.get('current_password'))
    if err:
        return err

    salt = os.urandom(16)
    new_f = derive_fernet(new_password, salt)

    # Re-encrypt every entry and swap the key material in one transaction,
    # so a failure part-way leaves the vault exactly as it was.
    conn = get_db()
    try:
        rows = conn.execute('SELECT id, password FROM passwords').fetchall()
        for row in rows:
            plain = old_f.decrypt(row['password'].encode())
            conn.execute('UPDATE passwords SET password = ? WHERE id = ?',
                         (new_f.encrypt(plain).decode(), row['id']))
        store_master(conn, new_f, salt)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    # Keys derived from the old password are useless now; lock every other session.
    unlocked.clear()
    start_session(new_f)
    return jsonify({'message': 'Master password changed.'})

#--------------------login---

@app.route('/api/login', methods=['POST'])
def login():
    if not is_setup():
        return jsonify({'error': 'Master password not set.'}), 400
    fernet, err = check_master(json_body().get('password'))
    if err:
        return err
    start_session(fernet)
    return jsonify({'message': 'Login successful.'})

#--------------------logout---

@app.route('/api/logout', methods=['POST'])
def logout():
    unlocked.pop(session.get('token'), None)
    session.clear()
    return jsonify({'message': 'Logged out.'})

#----------------------ADD-PASSWORDS---

@app.route('/api/passwords', methods=['POST'])
def add_password():
    f = current_fernet()
    if not f:
        return jsonify({'error': 'Unauthorized'}), 401

    data = json_body()
    platform = (data.get('platform') or '').strip()
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not all([platform, username, password]):
        return jsonify({'error': 'All fields required.'}), 400

    conn = get_db()
    conn.execute('INSERT INTO passwords (platform, username, password) VALUES (?,?,?)',
                 (platform, username, f.encrypt(password.encode()).decode()))
    conn.commit()
    conn.close()
    return jsonify({'message': 'Password saved.'})


@app.route('/api/passwords', methods=['GET'])
def get_passwords():
    f = current_fernet()
    if not f:
        return jsonify({'error': 'Unauthorized'}), 401
    return jsonify(load_entries(f))

#------------------------DELETE PASSWORD ----

@app.route('/api/passwords/<int:pw_id>', methods=['DELETE'])
def delete_password(pw_id):
    if not current_fernet():
        return jsonify({'error': 'Unauthorized'}), 401

    conn = get_db()
    cur = conn.execute('DELETE FROM passwords WHERE id = ?', (pw_id,))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        return jsonify({'error': 'Entry not found.'}), 404
    return jsonify({'message': 'Password deleted.'})

#------------------------EXPORT ----

@app.route('/api/export', methods=['POST'])
def export_passwords():
    if not current_fernet():
        return jsonify({'error': 'Unauthorized'}), 401

    data = json_body()
    fmt = data.get('format', 'authrix')
    if fmt not in ('authrix', 'csv'):
        return jsonify({'error': 'Unknown export format.'}), 400
    # Exporting reveals everything, so ask for the master password again.
    f, err = check_master(data.get('password'))
    if err:
        return err

    entries = [{k: e[k] for k in ('platform', 'username', 'password')} for e in load_entries(f)]
    stamp = date.today().isoformat()

    if fmt == 'csv':
        # Chrome's column layout, which most password managers can import.
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(['name', 'url', 'username', 'password', 'note'])
        for e in entries:
            writer.writerow([e['platform'], '', e['username'], e['password'], ''])
        body, mimetype, filename = buf.getvalue(), 'text/csv', f'authrix-export-{stamp}.csv'
    else:
        # Encrypted with a fresh key derived from the master password, so the
        # backup stays readable even after the master password is changed.
        salt = os.urandom(16)
        backup_f = derive_fernet(data['password'], salt)
        body = json.dumps({
            'format': EXPORT_FORMAT,
            'version': 1,
            'kdf': {'name': 'scrypt', 'n': SCRYPT_N, 'r': SCRYPT_R, 'p': SCRYPT_P,
                    'salt': base64.b64encode(salt).decode()},
            'count': len(entries),
            'data': backup_f.encrypt(json.dumps(entries).encode()).decode(),
        }, indent=2)
        mimetype, filename = 'application/json', f'authrix-backup-{stamp}.json'

    return Response(body, mimetype=mimetype,
                    headers={'Content-Disposition': f'attachment; filename="{filename}"'})

#------------------------IMPORT ----

class ImportFileError(ValueError):
    pass


def read_authrix_backup(doc, password):
    if not password:
        raise ImportFileError('This is an Authrix backup. Enter the password it was exported with.')
    kdf = doc.get('kdf') or {}
    try:
        n, r, p = int(kdf['n']), int(kdf['r']), int(kdf['p'])
        # The parameters come from the file, so cap them to stop a crafted
        # backup from demanding gigabytes of memory.
        if kdf.get('name') != 'scrypt' or n > 2**20 or n & (n - 1) or not (1 <= r <= 16 and 1 <= p <= 4):
            raise ImportFileError('Backup uses unsupported encryption settings.')
        salt = base64.b64decode(kdf['salt'])
        backup_kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
        key = base64.urlsafe_b64encode(backup_kdf.derive(password.encode()))
        entries = json.loads(Fernet(key).decrypt(doc['data'].encode()))
    except ImportFileError:
        raise
    except InvalidToken:
        raise ImportFileError('Wrong backup password.')
    except (KeyError, TypeError, ValueError):
        raise ImportFileError('Backup file is damaged or not supported.')
    return [(str(e.get('platform', '')), str(e.get('username', '')), str(e.get('password', '')))
            for e in entries if isinstance(e, dict)]


def platform_from_url(url):
    url = (url or '').strip()
    if not url:
        return ''
    host = urlparse(url if '://' in url else '//' + url).hostname or ''
    return host[4:] if host.startswith('www.') else host


def read_csv_export(text):
    """Read CSV exports from Chrome/Edge, Firefox, Bitwarden, KeePass and similar."""
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ImportFileError('The file is empty.')

    def norm(h):
        return (h or '').strip().lower().replace(' ', '').replace('_', '')
    fields = {norm(h): h for h in reader.fieldnames}

    def col(row, *names):
        for n in names:
            if n in fields and row.get(fields[n]):
                return row[fields[n]].strip()
        return ''

    if not any(n in fields for n in ('password', 'loginpassword')):
        raise ImportFileError('Unrecognised file: no "password" column found.')

    entries = []
    for row in reader:
        if col(row, 'type') not in ('', 'login'):
            continue  # Bitwarden secure notes, cards, identities
        platform = col(row, 'name', 'title', 'account') or \
            platform_from_url(col(row, 'url', 'loginuri', 'website', 'webaddress'))
        username = col(row, 'username', 'loginusername', 'loginname', 'login', 'user', 'email')
        password = col(row, 'password', 'loginpassword')
        entries.append((platform, username, password))
    return entries


@app.route('/api/import', methods=['POST'])
def import_passwords():
    f = current_fernet()
    if not f:
        return jsonify({'error': 'Unauthorized'}), 401

    upload = request.files.get('file')
    if not upload:
        return jsonify({'error': 'Choose a file to import.'}), 400
    try:
        text = upload.read().decode('utf-8-sig')
    except UnicodeDecodeError:
        return jsonify({'error': 'File must be UTF-8 text (CSV or Authrix backup).'}), 400

    try:
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict) and doc.get('format') == EXPORT_FORMAT:
            entries = read_authrix_backup(doc, request.form.get('password'))
        else:
            entries = read_csv_export(text)
    except ImportFileError as e:
        return jsonify({'error': str(e)}), 400
    except csv.Error:
        return jsonify({'error': 'Could not read the CSV file.'}), 400

    seen = {(e['platform'].lower(), e['username'], e['password']) for e in load_entries(f)}
    imported = duplicates = invalid = 0
    conn = get_db()
    for platform, username, password in entries:
        platform, username = platform.strip(), username.strip()
        if not platform or not password:
            invalid += 1
            continue
        key = (platform.lower(), username, password)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        conn.execute('INSERT INTO passwords (platform, username, password) VALUES (?,?,?)',
                     (platform, username, f.encrypt(password.encode()).decode()))
        imported += 1
    conn.commit()
    conn.close()
    return jsonify({'imported': imported, 'duplicates': duplicates, 'invalid': invalid})

#--------------------------FRONTEND PATH---

@app.route('/')
def serve_index():
    return send_from_directory(app.static_folder, 'index.html')


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=os.environ.get('FLASK_DEBUG') == '1')
