import sqlite3

DB_NAME = "vault.db"

def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Membuat tabel konfigurasi vault dan tabel kredensial jika belum ada."""
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vault_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt TEXT NOT NULL,
            iterations INTEGER NOT NULL,
            canary_ct TEXT NOT NULL,
            canary_nonce TEXT NOT NULL,
            canary_tag TEXT NOT NULL
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site TEXT NOT NULL,
            username TEXT NOT NULL,
            ciphertext TEXT NOT NULL,
            nonce TEXT NOT NULL,
            tag TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

def reset_vault():
    """Menghapus isi vault lama untuk memulai inisialisasi ulang."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DROP TABLE IF EXISTS vault_config")
    cursor.execute("DROP TABLE IF EXISTS credentials")
    conn.commit()
    conn.close()
    init_db()

def is_vault_initialized() -> bool:
    conn = get_connection()
    row = conn.execute("SELECT id FROM vault_config WHERE id = 1").fetchone()
    conn.close()
    return row is not None

def save_vault_config(salt: str, iterations: int, canary_ct: str, canary_nonce: str, canary_tag: str):
    conn = get_connection()
    conn.execute('''
        INSERT INTO vault_config (id, salt, iterations, canary_ct, canary_nonce, canary_tag)
        VALUES (1, ?, ?, ?, ?, ?)
    ''', (salt, iterations, canary_ct, canary_nonce, canary_tag))
    conn.commit()
    conn.close()

def get_vault_config():
    conn = get_connection()
    row = conn.execute("SELECT * FROM vault_config WHERE id = 1").fetchone()
    conn.close()
    return row

def add_credential(site: str, username: str, ciphertext: str, nonce: str, tag: str):
    conn = get_connection()
    conn.execute('''
        INSERT INTO credentials (site, username, ciphertext, nonce, tag)
        VALUES (?, ?, ?, ?, ?)
    ''', (site, username, ciphertext, nonce, tag))
    conn.commit()
    conn.close()

def get_all_credentials():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM credentials ORDER BY id DESC").fetchall()
    conn.close()
    return rows

def get_credential_by_id(cred_id: int):
    conn = get_connection()
    row = conn.execute("SELECT * FROM credentials WHERE id = ?", (cred_id,)).fetchone()
    conn.close()
    return row

def update_credential(cred_id: int, site: str, username: str, ciphertext: str, nonce: str, tag: str):
    conn = get_connection()
    conn.execute('''
        UPDATE credentials
        SET site = ?, username = ?, ciphertext = ?, nonce = ?, tag = ?
        WHERE id = ?
    ''', (site, username, ciphertext, nonce, tag, cred_id))
    conn.commit()
    conn.close()

def delete_credential(cred_id: int):
    conn = get_connection()
    conn.execute("DELETE FROM credentials WHERE id = ?", (cred_id,))
    conn.commit()
    conn.close()