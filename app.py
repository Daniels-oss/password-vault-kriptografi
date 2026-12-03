import os
import time
from collections import Counter
from flask import Flask, render_template, request, redirect, url_for, session, flash
import database as db
import crypto_utils as crypto

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Struktur ACTIVE_KEYS[sid] = {"key": bytes, "last_active": float, "timeout": int}
ACTIVE_KEYS = {}
DEFAULT_TIMEOUT = 180  # 3 menit (bisa diubah ke 30 detik di dashboard untuk demo)
CANARY_PLAINTEXT = "VAULT_VERIFIED_OK"

db.init_db()

def get_current_key(update_activity: bool = True):
    sid = session.get('sid')
    if not sid or sid not in ACTIVE_KEYS:
        return None
        
    entry = ACTIVE_KEYS[sid]
    elapsed = time.time() - entry["last_active"]
    
    # Cek apakah sesi sudah melewati batas waktu idle (Auto-Lock)
    if elapsed > entry["timeout"]:
        del ACTIVE_KEYS[sid]
        session.clear()
        return "EXPIRED"
        
    if update_activity:
        entry["last_active"] = time.time()
    return entry["key"]

def require_unlocked_key():
    key = get_current_key()
    if key == "EXPIRED":
        flash("Auto-Lock aktif: Brankas otomatis dikunci karena tidak ada aktivitas.", "error")
        return None
    if key is None:
        return None
    return key

def check_password_weakness(pw: str) -> bool:
    if len(pw) < 8:
        return True
    has_lower = any(c.islower() for c in pw)
    has_upper = any(c.isupper() for c in pw)
    has_digit = any(c.isdigit() for c in pw)
    has_symbol = any(not c.isalnum() for c in pw)
    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    return variety < 2

@app.route('/')
def index():
    if not db.is_vault_initialized():
        return redirect(url_for('setup'))
    key = get_current_key(update_activity=False)
    if key in (None, "EXPIRED"):
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))

@app.route('/setup', methods=['GET', 'POST'])
def setup():
    if db.is_vault_initialized():
        return redirect(url_for('login'))
        
    if request.method == 'POST':
        master_password = request.form.get('master_password')
        confirm_password = request.form.get('confirm_password')
        
        if not master_password or master_password != confirm_password:
            flash("Master password kosong atau konfirmasi tidak cocok!", "error")
            return redirect(url_for('setup'))
            
        salt = crypto.generate_salt()
        key = crypto.derive_key(master_password, salt, crypto.KDF_ITERATIONS)
        canary_enc = crypto.encrypt_text(CANARY_PLAINTEXT, key)
        
        db.save_vault_config(
            salt=salt,
            iterations=crypto.KDF_ITERATIONS,
            canary_ct=canary_enc["ciphertext"],
            canary_nonce=canary_enc["nonce"],
            canary_tag=canary_enc["tag"]
        )
        
        flash("Vault berhasil dibuat! Silakan masukkan Master Password untuk membuka.", "success")
        return redirect(url_for('login'))
        
    return render_template('setup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if not db.is_vault_initialized():
        return redirect(url_for('setup'))
        
    if request.method == 'POST':
        master_password = request.form.get('master_password')
        config = db.get_vault_config()
        candidate_key = crypto.derive_key(master_password, config['salt'], config['iterations'])
        
        try:
            decrypted_canary = crypto.decrypt_text(
                config['canary_ct'],
                config['canary_nonce'],
                config['canary_tag'],
                candidate_key
            )
            if decrypted_canary == CANARY_PLAINTEXT:
                sid = os.urandom(16).hex()
                session['sid'] = sid
                ACTIVE_KEYS[sid] = {
                    "key": candidate_key,
                    "last_active": time.time(),
                    "timeout": DEFAULT_TIMEOUT
                }
                return redirect(url_for('dashboard'))
        except ValueError:
            flash("Akses ditolak: Master Password salah!", "error")
            return redirect(url_for('login'))
            
    return render_template('login.html')

@app.route('/reset-vault', methods=['POST'])
def reset_vault():
    ACTIVE_KEYS.clear()
    session.clear()
    db.reset_vault()
    flash("Vault lama telah dihapus permanen. Silakan buat Master Password baru.", "success")
    return redirect(url_for('setup'))

@app.route('/set-timeout', methods=['POST'])
def set_timeout():
    key = require_unlocked_key()
    if key is None:
        return redirect(url_for('login'))
        
    sid = session.get('sid')
    new_timeout = int(request.form.get('timeout', DEFAULT_TIMEOUT))
    if sid in ACTIVE_KEYS and new_timeout in (30, 180, 300):
        ACTIVE_KEYS[sid]["timeout"] = new_timeout
        ACTIVE_KEYS[sid]["last_active"] = time.time()
    return redirect(url_for('dashboard'))

@app.route('/dashboard')
def dashboard():
    key = require_unlocked_key()
    if key is None:
        return redirect(url_for('login'))
        
    raw_entries = db.get_all_credentials()
    decrypted_entries = []
    
    for row in raw_entries:
        try:
            plain_pw = crypto.decrypt_text(row['ciphertext'], row['nonce'], row['tag'], key)
            decrypted_entries.append({
                "id": row['id'],
                "site": row['site'],
                "username": row['username'],
                "password": plain_pw,
                "tampered": False
            })
        except ValueError:
            decrypted_entries.append({
                "id": row['id'],
                "site": row['site'],
                "username": row['username'],
                "password": "⚠️ AUTENTIKASI GAGAL: Data telah dimodifikasi di database!",
                "tampered": True
            })
            
    # Audit kesehatan password (lemah & duplikat)
    valid_passwords = [e["password"] for e in decrypted_entries if not e["tampered"]]
    pw_counts = Counter(valid_passwords)
    
    weak_count = 0
    reused_count = 0
    for entry in decrypted_entries:
        if entry["tampered"]:
            entry["is_weak"] = False
            entry["is_reused"] = False
        else:
            entry["is_weak"] = check_password_weakness(entry["password"])
            entry["is_reused"] = pw_counts[entry["password"]] > 1
            if entry["is_weak"]:
                weak_count += 1
            if entry["is_reused"]:
                reused_count += 1
                
    current_timeout = ACTIVE_KEYS[session['sid']]["timeout"]
    audit = {
        "total": len(decrypted_entries),
        "weak": weak_count,
        "reused": reused_count
    }
    
    return render_template('dashboard.html', entries=decrypted_entries, audit=audit, timeout=current_timeout)

@app.route('/add', methods=['POST'])
def add():
    key = require_unlocked_key()
    if key is None:
        return redirect(url_for('login'))
        
    site = request.form.get('site')
    username = request.form.get('username')
    password = request.form.get('password')
    
    if site and username and password:
        enc = crypto.encrypt_text(password, key)
        db.add_credential(site, username, enc['ciphertext'], enc['nonce'], enc['tag'])
        flash("Kredensial berhasil dienkripsi dan disimpan!", "success")
        
    return redirect(url_for('dashboard'))

@app.route('/edit/<int:cred_id>', methods=['GET', 'POST'])
def edit(cred_id):
    key = require_unlocked_key()
    if key is None:
        return redirect(url_for('login'))
        
    row = db.get_credential_by_id(cred_id)
    if not row:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        site = request.form.get('site')
        username = request.form.get('username')
        new_password = request.form.get('password')
        
        enc = crypto.encrypt_text(new_password, key)
        db.update_credential(cred_id, site, username, enc['ciphertext'], enc['nonce'], enc['tag'])
        flash("Entri berhasil diperbarui dan dienkripsi ulang!", "success")
        return redirect(url_for('dashboard'))
        
    try:
        current_pw = crypto.decrypt_text(row['ciphertext'], row['nonce'], row['tag'], key)
    except ValueError:
        flash("Data rusak/dimodifikasi sehingga tidak dapat diedit.", "error")
        return redirect(url_for('dashboard'))
        
    return render_template('edit.html', item={
        "id": row['id'],
        "site": row['site'],
        "username": row['username'],
        "password": current_pw
    })

@app.route('/delete/<int:cred_id>', methods=['POST'])
def delete(cred_id):
    key = require_unlocked_key()
    if key is None:
        return redirect(url_for('login'))
    db.delete_credential(cred_id)
    flash("Entri kredensial berhasil dihapus.", "success")
    return redirect(url_for('dashboard'))

@app.route('/lock')
def lock():
    reason = request.args.get('reason')
    sid = session.pop('sid', None)
    if sid in ACTIVE_KEYS:
        del ACTIVE_KEYS[sid]
    session.clear()
    if reason == 'timeout':
        flash("Auto-Lock aktif: Brankas otomatis dikunci karena tidak ada aktivitas.", "error")
    else:
        flash("Vault telah dikunci dan kunci dihapus dari memori.", "success")
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)