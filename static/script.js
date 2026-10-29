// --- UI State ---
const loginSection = document.getElementById('login-section');
const setupSection = document.getElementById('setup-section');
const dashboardSection = document.getElementById('dashboard-section');
const loginForm = document.getElementById('login-form');
const setupForm = document.getElementById('setup-form');
const addForm = document.getElementById('add-form');
const passwordTable = document.getElementById('password-table').querySelector('tbody');
const searchInput = document.getElementById('search-input');
const logoutBtn = document.getElementById('logout-btn');
const toggleDarkBtn = document.getElementById('toggle-dark');
const genBtn = document.getElementById('generate-btn');
const genLength = document.getElementById('gen-length');
const genOutput = document.getElementById('generated-password');
const copyGenBtn = document.getElementById('copy-gen-btn');
const confirmDeleteBtn = document.getElementById('confirm-delete-btn');
const settingsModal = document.getElementById('settingsModal');
const changeForm = document.getElementById('change-form');
const exportForm = document.getElementById('export-form');
const importForm = document.getElementById('import-form');

let deleteId = null;

// --- Helper Functions ---
function showSection(section) {
    [loginSection, setupSection, dashboardSection].forEach(s => s.style.display = 'none');
    section.style.display = '';
}
function showMessage(el, msg, isError = true) {
    el.textContent = msg;
    el.style.display = msg ? '' : 'none';
    el.className = isError ? 'text-danger mt-2' : 'text-success mt-2';
}
function setDarkMode(on) {
    document.documentElement.setAttribute('data-bs-theme', on ? 'dark' : 'light');
    try { localStorage.setItem('darkMode', on ? '1' : '0'); } catch (e) {}
}
function getDarkMode() {
    try { return localStorage.getItem('darkMode') === '1'; } catch (e) { return false; }
}
function flashText(btn, text, original) {
    btn.textContent = text;
    setTimeout(() => { btn.textContent = original; }, 1000);
}
function copyToClipboard(text, btn, original) {
    navigator.clipboard.writeText(text)
        .then(() => flashText(btn, 'Copied!', original))
        .catch(() => flashText(btn, 'Failed', original));
}

// --- Password Strength (zxcvbn) ---
// zxcvbn estimates how many guesses a password takes, so it catches dictionary
// words, names, keyboard patterns, dates and l33t-speak that character rules miss.
const STRENGTH_LABELS = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
const STRENGTH_COLORS = ['bg-danger', 'bg-danger', 'bg-warning', 'bg-info', 'bg-success'];
const MIN_MASTER_SCORE = 3;

function checkStrength(pw, userInputs = []) {
    // zxcvbn gets slow on very long input, and the first 100 chars decide the score anyway.
    return zxcvbn(pw.slice(0, 100), ['authrix', ...userInputs]);
}

function renderStrength(el, pw, userInputs = []) {
    el.replaceChildren();
    if (!pw) return;
    const result = checkStrength(pw, userInputs);

    const bar = document.createElement('div');
    bar.className = 'progress mt-2';
    bar.setAttribute('role', 'progressbar');
    bar.setAttribute('aria-label', 'Password strength');
    bar.setAttribute('aria-valuemin', '0');
    bar.setAttribute('aria-valuemax', '4');
    bar.setAttribute('aria-valuenow', result.score);
    const fill = document.createElement('div');
    fill.className = 'progress-bar ' + STRENGTH_COLORS[result.score];
    fill.style.width = ((result.score + 1) * 20) + '%';
    bar.appendChild(fill);

    const info = document.createElement('div');
    info.className = 'd-flex justify-content-between small mt-1';
    const label = document.createElement('strong');
    label.className = 'strength-label';
    label.textContent = STRENGTH_LABELS[result.score];
    const time = document.createElement('span');
    time.className = 'text-body-secondary';
    time.textContent = 'Time to crack: ' + result.crack_times_display.offline_slow_hashing_1e4_per_second;
    info.append(label, time);
    el.append(bar, info);

    const tips = [result.feedback.warning, ...result.feedback.suggestions].filter(Boolean);
    if (tips.length) {
        const tip = document.createElement('div');
        tip.className = 'small text-body-secondary strength-tips';
        tip.textContent = tips.map(t => /[.!?]$/.test(t) ? t : t + '.').join(' ');
        el.appendChild(tip);
    }
}

function masterTooWeak(pw) {
    return checkStrength(pw).score < MIN_MASTER_SCORE;
}
const WEAK_MASTER_MSG = 'This password is too easy to guess for a master password. Aim for at least "Strong", e.g. 4 or more random words.';

// --- API ---
// Every API call goes through here so a locked vault (401) returns to the login screen.
function request(url, options = {}) {
    if (options.body && !(options.body instanceof FormData)) {
        options.headers = {'Content-Type': 'application/json'};
        options.body = JSON.stringify(options.body);
    }
    return fetch(url, {...options, credentials: 'same-origin'}).then(r => {
        if (r.status === 401 && dashboardSection.style.display !== 'none') {
            lockVault();
        }
        return r;
    });
}
function api(url, options = {}) {
    return request(url, options)
        .then(r => r.json().catch(() => ({error: 'Server error.'})))
        .catch(() => ({error: 'Cannot reach the server.'}));
}

function hideOpenModals() {
    document.querySelectorAll('.modal.show').forEach(m => bootstrap.Modal.getOrCreateInstance(m).hide());
}

function lockVault() {
    hideOpenModals();
    passwordTable.replaceChildren();
    genOutput.value = '';
    document.getElementById('login-password').value = '';
    showSection(loginSection);
}

function unlockVault() {
    showSection(dashboardSection);
    loadPasswords();
}


// --- Initial State: Check if master password is set ---
setDarkMode(getDarkMode());
api('/api/status').then(data => {
    if (!data.setup) {
        showSection(setupSection);
    } else if (data.unlocked) {
        unlockVault();
    } else {
        showSection(loginSection);
    }
});


// --- Setup Master Password ---
setupForm.addEventListener('submit', e => {
    e.preventDefault();
    const errorEl = document.getElementById('setup-error');
    const pw = document.getElementById('setup-password').value;
    const confirm = document.getElementById('setup-confirm').value;
    if (pw !== confirm) {
        showMessage(errorEl, 'Passwords do not match.');
        return;
    }
    if (masterTooWeak(pw)) {
        showMessage(errorEl, WEAK_MASTER_MSG);
        return;
    }
    api('/api/setup', {method: 'POST', body: {password: pw}}).then(data => {
        if (data.error) {
            showMessage(errorEl, data.error);
        } else {
            setupForm.reset();
            renderStrength(document.getElementById('setup-strength'), '');
            showMessage(errorEl, '');
            unlockVault();
        }
    });
});

document.getElementById('setup-password').addEventListener('input', e => {
    renderStrength(document.getElementById('setup-strength'), e.target.value);
});


// --- Login ---
loginForm.addEventListener('submit', e => {
    e.preventDefault();
    const errorEl = document.getElementById('login-error');
    const pw = document.getElementById('login-password').value;
    api('/api/login', {method: 'POST', body: {password: pw}}).then(data => {
        if (data.error) {
            showMessage(errorEl, data.error);
        } else {
            loginForm.reset();
            showMessage(errorEl, '');
            unlockVault();
        }
    });
});

// --- Logout ---
logoutBtn.addEventListener('click', () => {
    api('/api/logout', {method: 'POST'}).then(lockVault);
});

// --- Load Passwords ---
function loadPasswords() {
    api('/api/passwords').then(data => {
        if (data.error) return;
        renderPasswords(data);
    });
}

function cell(text) {
    const td = document.createElement('td');
    td.textContent = text;
    return td;
}

// Built with DOM APIs (not innerHTML) so stored values can never inject markup.
function renderPasswords(passwords) {
    passwordTable.replaceChildren();
    if (passwords.length === 0) {
        const tr = document.createElement('tr');
        const td = cell('No passwords saved yet. Click "Add Password" to get started.');
        td.colSpan = 4;
        td.className = 'text-center text-body-secondary';
        tr.appendChild(td);
        passwordTable.appendChild(tr);
        return;
    }
    passwords.forEach(entry => {
        const tr = document.createElement('tr');
        tr.dataset.search = (entry.platform + ' ' + entry.username).toLowerCase();
        tr.append(cell(entry.platform), cell(entry.username));

        const pwCell = document.createElement('td');
        const group = document.createElement('div');
        group.className = 'input-group input-group-sm flex-nowrap';

        const input = document.createElement('input');
        input.type = 'password';
        input.className = 'form-control form-control-sm pw-field';
        input.value = entry.password;
        input.readOnly = true;

        const eyeBtn = document.createElement('button');
        eyeBtn.type = 'button';
        eyeBtn.className = 'btn btn-outline-secondary btn-sm toggle-eye-btn';
        eyeBtn.setAttribute('aria-label', 'Show password');
        eyeBtn.innerHTML = '<i class="bi bi-eye"></i>';

        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn btn-outline-secondary btn-sm copy-btn';
        copyBtn.textContent = 'Copy';

        group.append(input, eyeBtn, copyBtn);
        pwCell.appendChild(group);

        const actionCell = document.createElement('td');
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn btn-danger btn-sm delete-btn';
        delBtn.dataset.id = entry.id;
        delBtn.dataset.bsToggle = 'modal';
        delBtn.dataset.bsTarget = '#deleteModal';
        delBtn.textContent = 'Delete';
        actionCell.appendChild(delBtn);

        tr.append(pwCell, actionCell);
        passwordTable.appendChild(tr);
    });
    applySearch();
}

// --- Add Password ---
addForm.addEventListener('submit', e => {
    e.preventDefault();
    const errorEl = document.getElementById('add-error');
    const platform = document.getElementById('add-platform').value;
    const username = document.getElementById('add-username').value;
    const password = document.getElementById('add-password').value;
    api('/api/passwords', {method: 'POST', body: {platform, username, password}}).then(data => {
        if (data.error) {
            showMessage(errorEl, data.error);
        } else {
            loadPasswords();
            addForm.reset();
            showMessage(errorEl, '');
            renderStrength(document.getElementById('add-strength'), '');
            bootstrap.Modal.getOrCreateInstance(document.getElementById('addModal')).hide();
        }
    });
});

function updateAddStrength() {
    renderStrength(
        document.getElementById('add-strength'),
        document.getElementById('add-password').value,
        [document.getElementById('add-platform').value, document.getElementById('add-username').value]
    );
}
document.getElementById('add-password').addEventListener('input', updateAddStrength);

document.getElementById('add-generate-btn').addEventListener('click', () => {
    document.getElementById('add-password').value = generatePassword(16);
    updateAddStrength();
});

// --- Table actions: delete, copy, show/hide ---
passwordTable.addEventListener('click', e => {
    const delBtn = e.target.closest('.delete-btn');
    if (delBtn) {
        deleteId = delBtn.dataset.id;
    }
    const copyBtn = e.target.closest('.copy-btn');
    if (copyBtn) {
        const pw = copyBtn.parentElement.querySelector('.pw-field').value;
        copyToClipboard(pw, copyBtn, 'Copy');
    }
    const eyeBtn = e.target.closest('.toggle-eye-btn');
    if (eyeBtn) {
        const input = eyeBtn.parentElement.querySelector('.pw-field');
        const icon = eyeBtn.querySelector('i');
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        icon.classList.toggle('bi-eye', !show);
        icon.classList.toggle('bi-eye-slash', show);
        eyeBtn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    }
});

confirmDeleteBtn.addEventListener('click', () => {
    if (!deleteId) return;
    api(`/api/passwords/${deleteId}`, {method: 'DELETE'}).then(() => {
        deleteId = null;
        loadPasswords();
        bootstrap.Modal.getOrCreateInstance(document.getElementById('deleteModal')).hide();
    });
});

// --- Search/Filter ---
function applySearch() {
    const val = searchInput.value.trim().toLowerCase();
    Array.from(passwordTable.children).forEach(tr => {
        if (tr.dataset.search === undefined) return;
        tr.style.display = tr.dataset.search.includes(val) ? '' : 'none';
    });
}
searchInput.addEventListener('input', applySearch);

// --- Password Generator ---
// Uses the browser's cryptographic RNG with rejection sampling to avoid modulo bias.
function generatePassword(len) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+-=[]{}|;:,.<>?';
    const limit = 256 - (256 % chars.length);
    const buf = new Uint8Array(1);
    let pw = '';
    while (pw.length < len) {
        crypto.getRandomValues(buf);
        if (buf[0] < limit) pw += chars[buf[0] % chars.length];
    }
    return pw;
}
genBtn.addEventListener('click', () => {
    let len = parseInt(genLength.value, 10) || 16;
    len = Math.min(64, Math.max(8, len));
    genLength.value = len;
    genOutput.value = generatePassword(len);
});
copyGenBtn.addEventListener('click', () => {
    if (genOutput.value) {
        copyToClipboard(genOutput.value, copyGenBtn, 'COPY');
    }
});

// --- Settings: Change Master Password ---
document.getElementById('change-new').addEventListener('input', e => {
    renderStrength(document.getElementById('change-strength'), e.target.value);
});

changeForm.addEventListener('submit', e => {
    e.preventDefault();
    const msg = document.getElementById('change-msg');
    const current = document.getElementById('change-current').value;
    const next = document.getElementById('change-new').value;
    if (next !== document.getElementById('change-confirm').value) {
        showMessage(msg, 'New passwords do not match.');
        return;
    }
    if (masterTooWeak(next)) {
        showMessage(msg, WEAK_MASTER_MSG);
        return;
    }
    const btn = changeForm.querySelector('button[type=submit]');
    btn.disabled = true;
    showMessage(msg, 'Re-encrypting your vault...', false);
    api('/api/change-password', {method: 'POST', body: {current_password: current, new_password: next}}).then(data => {
        btn.disabled = false;
        if (data.error) {
            showMessage(msg, data.error);
        } else {
            changeForm.reset();
            renderStrength(document.getElementById('change-strength'), '');
            showMessage(msg, 'Master password changed. Older backups still open with the password they were made with.', false);
        }
    });
});

// --- Settings: Export ---
function exportFormat() {
    return exportForm.querySelector('input[name=export-format]:checked').value;
}
exportForm.querySelectorAll('input[name=export-format]').forEach(radio => {
    radio.addEventListener('change', () => {
        document.getElementById('export-csv-warning').style.display = exportFormat() === 'csv' ? '' : 'none';
    });
});

function filenameFrom(response, fallback) {
    const match = /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '');
    return match ? match[1] : fallback;
}

exportForm.addEventListener('submit', e => {
    e.preventDefault();
    const msg = document.getElementById('export-msg');
    const passwordField = document.getElementById('export-password');
    const body = {format: exportFormat(), password: passwordField.value};
    request('/api/export', {method: 'POST', body})
        .then(r => {
            if (!r.ok) {
                return r.json().catch(() => ({error: 'Export failed.'})).then(data => showMessage(msg, data.error));
            }
            return r.blob().then(blob => {
                const a = document.createElement('a');
                a.href = URL.createObjectURL(blob);
                a.download = filenameFrom(r, 'authrix-export');
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(a.href), 1000);
                passwordField.value = '';
                showMessage(msg, 'Downloaded ' + a.download + '.', false);
            });
        })
        .catch(() => showMessage(msg, 'Cannot reach the server.'));
});

// --- Settings: Import ---
const importFile = document.getElementById('import-file');
importFile.addEventListener('change', () => {
    const file = importFile.files[0];
    const isBackup = !!file && file.name.toLowerCase().endsWith('.json');
    document.getElementById('import-password-group').style.display = isBackup ? '' : 'none';
});

importForm.addEventListener('submit', e => {
    e.preventDefault();
    const msg = document.getElementById('import-msg');
    if (!importFile.files[0]) {
        showMessage(msg, 'Choose a file to import.');
        return;
    }
    const fd = new FormData();
    fd.append('file', importFile.files[0]);
    fd.append('password', document.getElementById('import-password').value);
    const btn = importForm.querySelector('button[type=submit]');
    btn.disabled = true;
    api('/api/import', {method: 'POST', body: fd}).then(data => {
        btn.disabled = false;
        if (data.error) {
            showMessage(msg, data.error);
            return;
        }
        let text = `Imported ${data.imported} ${data.imported === 1 ? 'entry' : 'entries'}.`;
        if (data.duplicates) text += ` Skipped ${data.duplicates} already in your vault.`;
        if (data.invalid) text += ` Skipped ${data.invalid} with no platform or password.`;
        showMessage(msg, text, false);
        importForm.reset();
        document.getElementById('import-password-group').style.display = 'none';
        loadPasswords();
    });
});

// Clear typed passwords and messages whenever the settings window closes.
settingsModal.addEventListener('hidden.bs.modal', () => {
    [changeForm, exportForm, importForm].forEach(f => f.reset());
    ['change-msg', 'export-msg', 'import-msg'].forEach(id => showMessage(document.getElementById(id), ''));
    renderStrength(document.getElementById('change-strength'), '');
    document.getElementById('export-csv-warning').style.display = 'none';
    document.getElementById('import-password-group').style.display = 'none';
});

// --- Dark Mode ---
toggleDarkBtn.addEventListener('click', () => {
    setDarkMode(!getDarkMode());
});
