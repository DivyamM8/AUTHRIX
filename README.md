<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/logo-dark.svg">
    <img src="docs/logo/logo-light.svg" alt="Authrix Password Manager" height="100">
  </picture>
</h1>

A secure, user-friendly password manager web app built with Flask (Python), SQLite, and Bootstrap.

## Features
- Master password never stored: it derives the vault encryption key (scrypt + random salt)
- Passwords encrypted with `cryptography.fernet` using that derived key
- Change the master password at any time (the whole vault is re-encrypted in one transaction)
- Encrypted backup export/restore, plus plain CSV export
- Import from Chrome, Edge, Firefox, Bitwarden, KeePass and most other CSV exports (duplicates skipped)
- Realistic strength meter powered by [zxcvbn](https://github.com/dropbox/zxcvbn), with crack-time estimates and tips; weak master passwords are rejected
- Vault auto-locks after 15 minutes of inactivity, on logout, or when the server stops
- Login rate limiting (5 failed attempts → 60 second lockout)
- Cryptographically secure password generator
- Responsive UI with dark mode
- Fully offline: Bootstrap, icons and zxcvbn are bundled in `static/vendor/`, no CDN or cloud

## Running
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```
Then open http://127.0.0.1:5000. Set `FLASK_DEBUG=1` to enable debug mode during development.
Set `AUTHRIX_DB=/path/to/vault.db` to keep the database somewhere other than the project folder.

## Backups
Use **Settings → Export → Encrypted backup**. The backup is encrypted with your master password *at the time of export*,
so it can still be restored after you change the master password — use the old password when importing it.

> **Important:** the master password cannot be recovered or reset. If you forget it, the data in `passwords.db` cannot be decrypted.

## Tests
```bash
pip install -r requirements-dev.txt
pytest
```

## Third-party libraries
Bundled in `static/vendor/` with their licenses: Bootstrap 5.3.8 (MIT), Bootstrap Icons 1.13.1 (MIT), zxcvbn 4.4.2 (MIT).

## License
MIT, see [LICENSE](LICENSE). The bundled libraries above keep their own licenses.
