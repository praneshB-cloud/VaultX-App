import streamlit as st
import json
import os
import base64
import secrets
import string
import re
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

APP_DIR = Path(__file__).parent
DATA_DIR = APP_DIR / "data"
VAULT_FILE = DATA_DIR / "vault.enc"
FORMAT_VERSION = 1

st.set_page_config(page_title="VaultX | Password Vault", page_icon="🔐", layout="wide", initial_sidebar_state="expanded")

# ---------- Styling ----------
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
    html, body, [class*="css"] { font-family: Inter, sans-serif; }
    .stApp { background: #f5f7fb; }
    [data-testid="stSidebar"] { background: #ffffff; border-right: 1px solid #e8edf5; }
    .hero { padding: 24px 28px; border-radius: 18px; color: white;
            background: linear-gradient(120deg,#123b73,#2563eb); margin-bottom: 20px; }
    .hero h1 { margin: 0; font-size: 2rem; }
    .hero p { margin: 7px 0 0; opacity: .88; }
    .metric { background: white; border: 1px solid #e8edf5; padding: 18px;
              border-radius: 15px; min-height: 105px; }
    .metric-label { color: #64748b; font-size: .85rem; }
    .metric-value { color: #102a43; font-size: 1.8rem; font-weight: 800; margin-top: 4px; }
    .small-note { color: #64748b; font-size: .82rem; }
    div.stButton > button { border-radius: 10px; font-weight: 600; }
    div[data-testid="stForm"] { background: white; padding: 18px; border-radius: 14px; border: 1px solid #e8edf5; }
</style>
""", unsafe_allow_html=True)

# ---------- Cryptography ----------
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))

def encrypt_vault(data: dict, password: str) -> bytes:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = derive_key(password, salt)
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"VaultX-v1")
    payload = {
        "version": FORMAT_VERSION,
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }
    return json.dumps(payload).encode("utf-8")

def decrypt_vault(raw: bytes, password: str) -> dict:
    payload = json.loads(raw.decode("utf-8"))
    if payload.get("version") != FORMAT_VERSION:
        raise ValueError("Unsupported vault format.")
    salt = base64.b64decode(payload["salt"])
    nonce = base64.b64decode(payload["nonce"])
    ciphertext = base64.b64decode(payload["ciphertext"])
    key = derive_key(password, salt)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, b"VaultX-v1")
    return json.loads(plaintext.decode("utf-8"))

def save_vault(data: dict, password: str):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    temp = VAULT_FILE.with_suffix(".tmp")
    temp.write_bytes(encrypt_vault(data, password))
    os.replace(temp, VAULT_FILE)

def load_vault(password: str) -> dict:
    return decrypt_vault(VAULT_FILE.read_bytes(), password)

# ---------- Helpers ----------
def new_vault():
    return {"created_at": datetime.now().isoformat(timespec="seconds"), "entries": []}

def password_strength(pw: str) -> tuple[str, int]:
    score = 0
    score += len(pw) >= 12
    score += len(pw) >= 16
    score += bool(re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw))
    score += bool(re.search(r"\d", pw))
    score += bool(re.search(r"[^A-Za-z0-9]", pw))
    labels = ["Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"]
    return labels[score], score

def generate_password(length, use_upper, use_lower, use_digits, use_symbols):
    groups = []
    if use_lower: groups.append(string.ascii_lowercase)
    if use_upper: groups.append(string.ascii_uppercase)
    if use_digits: groups.append(string.digits)
    if use_symbols: groups.append("!@#$%^&*()-_=+[]{};:,.?")
    if not groups:
        raise ValueError("Select at least one character type.")
    if length < len(groups):
        raise ValueError("Length must be at least the number of selected character types.")
    chars = [secrets.choice(group) for group in groups]
    pool = "".join(groups)
    chars.extend(secrets.choice(pool) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)

def lock_vault():
    for key in ("vault_data", "vault_key", "unlocked"):
        st.session_state.pop(key, None)
    st.rerun()

# ---------- Session defaults ----------
if "unlocked" not in st.session_state:
    st.session_state.unlocked = False

# ---------- Sidebar ----------
with st.sidebar:
    st.markdown("## 🔐 VaultX")
    st.caption("Your personal password fortress")
    st.divider()
    if st.session_state.unlocked:
        page = st.radio("WORKSPACE", ["Overview", "My Vault", "Password Generator", "Security Check", "Settings"])
        st.divider()
        st.success("Vault unlocked")
        if st.button("🔒 Lock vault", use_container_width=True):
            lock_vault()
    else:
        page = "Welcome"
        st.info("Vault is locked")
    st.markdown("---")
    st.caption("VaultX • Local encrypted storage")

# ---------- Authentication ----------
if not st.session_state.unlocked:
    st.markdown('<div class="hero"><h1>Welcome to VaultX</h1><p>One secure place for all your passwords.</p></div>', unsafe_allow_html=True)
    left, center, right = st.columns([1, 1.2, 1])
    with center:
        if not VAULT_FILE.exists():
            st.subheader("Create your vault")
            st.write("Set a strong master password. You will use it to unlock your encrypted vault.")
            with st.form("create_vault_form"):
                master = st.text_input("Master password", type="password", help="Use at least 12 characters.")
                confirm = st.text_input("Confirm master password", type="password")
                submitted = st.form_submit_button("Create secure vault", type="primary", use_container_width=True)
            if submitted:
                if len(master) < 12:
                    st.error("Use a master password with at least 12 characters.")
                elif master != confirm:
                    st.error("The passwords do not match.")
                else:
                    data = new_vault()
                    save_vault(data, master)
                    st.session_state.vault_data = data
                    st.session_state.vault_key = master
                    st.session_state.unlocked = True
                    st.success("Vault created successfully.")
                    st.rerun()
        else:
            st.subheader("Unlock your vault")
            st.write("Enter your master password to decrypt your credentials.")
            with st.form("unlock_form"):
                master = st.text_input("Master password", type="password")
                submitted = st.form_submit_button("Unlock vault", type="primary", use_container_width=True)
            if submitted:
                try:
                    data = load_vault(master)
                    st.session_state.vault_data = data
                    st.session_state.vault_key = master
                    st.session_state.unlocked = True
                    st.rerun()
                except (InvalidTag, ValueError, KeyError, json.JSONDecodeError):
                    st.error("Unable to unlock. Check your master password or vault file.")
                except Exception:
                    st.error("Could not read the vault file. Check that it has not been damaged.")
        st.warning("Important: If you lose your master password, VaultX cannot recover your encrypted data. Keep a secure backup of data/vault.enc.")
    st.stop()

# ---------- Main application ----------
data = st.session_state.vault_data
master_password = st.session_state.vault_key
entries = data.setdefault("entries", [])

def persist():
    save_vault(st.session_state.vault_data, st.session_state.vault_key)

if page == "Overview":
    st.markdown('<div class="hero"><h1>Good to see you 👋</h1><p>Your digital security, organized in one place.</p></div>', unsafe_allow_html=True)
    total = len(entries)
    weak = sum(password_strength(e.get("password", ""))[1] <= 2 for e in entries)
    reused = 0
    pw_counts = {}
    for e in entries:
        pw = e.get("password", "")
        pw_counts[pw] = pw_counts.get(pw, 0) + 1
    reused = sum(1 for e in entries if pw_counts.get(e.get("password", ""), 0) > 1)
    c1, c2, c3 = st.columns(3)
    for col, label, value in [(c1, "Saved accounts", total), (c2, "Weak passwords", weak), (c3, "Reused passwords", reused)]:
        with col:
            st.markdown(f'<div class="metric"><div class="metric-label">{label}</div><div class="metric-value">{value}</div></div>', unsafe_allow_html=True)
    st.subheader("Quick actions")
    q1, q2, q3 = st.columns(3)
    with q1:
        if st.button("＋ Add a password", use_container_width=True):
            st.session_state.go_add = True
            st.rerun()
    with q2:
        if st.button("⚡ Generate password", use_container_width=True):
            st.session_state.quick_generator = True
            st.rerun()
    with q3:
        if st.button("🛡️ Check security", use_container_width=True):
            st.session_state.quick_security = True
            st.rerun()
    if entries:
        st.subheader("Recently saved")
        for e in sorted(entries, key=lambda x: x.get("updated_at", ""), reverse=True)[:5]:
            st.markdown(f"**{e.get('title','Untitled')}** · {e.get('username','No username')}  \n<small>{e.get('website','')}</small>", unsafe_allow_html=True)
    else:
        st.info("Your vault is empty. Add your first account from My Vault.")

elif page == "My Vault":
    st.markdown("## My Vault")
    st.caption("Your credentials are encrypted on disk. Search and manage them here.")
    search = st.text_input("🔎 Search by service, username or website", placeholder="e.g. Gmail")
    filtered = [e for e in entries if search.lower() in " ".join([e.get("title",""), e.get("username",""), e.get("website","")]).lower()]
    with st.expander("＋ Add new credential", expanded=st.session_state.pop("go_add", False)):
        with st.form("add_entry_form", clear_on_submit=True):
            title = st.text_input("Service / account name *")
            website = st.text_input("Website or app URL")
            username = st.text_input("Username / email")
            password = st.text_input("Password *", type="password")
            notes = st.text_area("Notes (optional)")
            submitted = st.form_submit_button("Save credential", type="primary")
        if submitted:
            if not title.strip() or not password:
                st.error("Service name and password are required.")
            else:
                now = datetime.now().isoformat(timespec="seconds")
                entries.append({"id": secrets.token_hex(8), "title": title.strip(), "website": website.strip(),
                                "username": username.strip(), "password": password, "notes": notes.strip(),
                                "created_at": now, "updated_at": now})
                persist()
                st.success("Credential encrypted and saved.")
                st.rerun()
    st.divider()
    if not filtered:
        st.info("No matching credentials found.")
    for entry in filtered:
        with st.expander(f"🔑 {entry.get('title','Untitled')}  ·  {entry.get('website','')}"):
            a, b = st.columns(2)
            with a:
                st.text_input("Username", value=entry.get("username",""), key=f"user_{entry['id']}", disabled=True)
                st.text_input("Password", value=entry.get("password",""), type="password", key=f"pw_{entry['id']}", disabled=True)
                st.caption("Use the password field's reveal control to view it.")
            with b:
                st.text_input("Website", value=entry.get("website",""), key=f"web_{entry['id']}", disabled=True)
                st.text_area("Notes", value=entry.get("notes",""), key=f"notes_{entry['id']}", disabled=True)
            st.caption(f"Last updated: {entry.get('updated_at','Unknown')}")
            with st.form(f"edit_{entry['id']}"):
                st.markdown("**Edit credential**")
                et = st.text_input("Service name", value=entry.get("title",""))
                ew = st.text_input("Website", value=entry.get("website",""))
                eu = st.text_input("Username", value=entry.get("username",""))
                ep = st.text_input("Password", value=entry.get("password",""), type="password")
                en = st.text_area("Notes", value=entry.get("notes",""))
                save_edit = st.form_submit_button("Update credential")
            if save_edit:
                entry.update({"title": et.strip(), "website": ew.strip(), "username": eu.strip(),
                              "password": ep, "notes": en, "updated_at": datetime.now().isoformat(timespec="seconds")})
                persist()
                st.success("Credential updated.")
                st.rerun()
            if st.button("🗑️ Delete credential", key=f"del_{entry['id']}", type="secondary"):
                st.session_state.confirm_delete = entry["id"]
            if st.session_state.get("confirm_delete") == entry["id"]:
                st.warning("Delete this credential permanently?")
                yes, no = st.columns(2)
                if yes.button("Yes, delete", key=f"yes_{entry['id']}"):
                    st.session_state.vault_data["entries"] = [x for x in entries if x["id"] != entry["id"]]
                    st.session_state.pop("confirm_delete", None)
                    persist()
                    st.rerun()
                if no.button("Cancel", key=f"no_{entry['id']}"):
                    st.session_state.pop("confirm_delete", None)
                    st.rerun()

elif page == "Password Generator":
    st.markdown("## Password Generator")
    st.caption("Generate unpredictable passwords using Python's cryptographically secure random generator.")
    c1, c2 = st.columns([1, 1])
    with c1:
        length = st.slider("Password length", 8, 64, 20)
        upper = st.checkbox("Uppercase letters (A–Z)", True)
        lower = st.checkbox("Lowercase letters (a–z)", True)
        digits = st.checkbox("Numbers (0–9)", True)
        symbols = st.checkbox("Symbols (!@#$...)", True)
        generate = st.button("⚡ Generate password", type="primary", use_container_width=True)
    with c2:
        st.markdown("### Your generated password")
        if generate or st.session_state.get("generated_password") is None:
            try:
                st.session_state.generated_password = generate_password(length, upper, lower, digits, symbols)
            except ValueError as ex:
                st.error(str(ex))
        generated = st.session_state.get("generated_password", "")
        st.code(generated or "Choose options and generate", language=None)
        if generated:
            strength, score = password_strength(generated)
            st.success(f"Strength: {strength}")
            st.caption("Copy the password from the field above. Avoid sharing it or saving it in plain text.")
            if st.button("Generate another"):
                st.session_state.generated_password = generate_password(length, upper, lower, digits, symbols)
                st.rerun()

elif page == "Security Check":
    st.markdown("## Security Check")
    st.caption("A local review of the passwords saved in this vault.")
    if not entries:
        st.info("Add credentials to run a security check.")
    else:
        weak_items, reused_items, strong_items = [], [], []
        counts = {}
        for e in entries:
            pw = e.get("password", "")
            counts[pw] = counts.get(pw, 0) + 1
            label, score = password_strength(pw)
            if score <= 2: weak_items.append(e)
            elif score >= 4: strong_items.append(e)
        reused_items = [e for e in entries if counts.get(e.get("password",""), 0) > 1]
        x, y, z = st.columns(3)
        x.metric("Strong passwords", len(strong_items))
        y.metric("Weak / fair", len(weak_items))
        z.metric("Reused credentials", len(reused_items))
        if weak_items:
            st.warning("Consider updating these weaker passwords:")
            for e in weak_items: st.write(f"• {e.get('title')} — {password_strength(e.get('password',''))[0]}")
        if reused_items:
            st.error("These accounts share a password. Generate unique passwords for each:")
            for e in reused_items: st.write(f"• {e.get('title')}")
        if not weak_items and not reused_items:
            st.success("No weak or reused passwords were detected by this basic local check.")
        st.caption("This is a heuristic check, not a guarantee that a password has never been breached.")

elif page == "Settings":
    st.markdown("## Settings & Backup")
    st.warning("Your vault is stored locally in encrypted form. Anyone with access to your unlocked computer session may be able to view credentials.")
    st.write(f"Vault file: `{VAULT_FILE.relative_to(APP_DIR)}`")
    if VAULT_FILE.exists():
        st.download_button("⬇️ Download encrypted vault backup", data=VAULT_FILE.read_bytes(),
                           file_name="vaultx-backup.enc", mime="application/octet-stream")
    st.markdown("### Security notes")
    st.markdown("""
    - Keep your master password private and memorable.
    - Store an encrypted backup somewhere safe.
    - Do not share your master password or vault backup together.
    - Lock VaultX when stepping away from your computer.
    - This hackathon build is intended for local demonstration, not as a professionally audited password manager.
    """)
    st.markdown("### About")
    st.write("VaultX uses Scrypt for key derivation and AES-256-GCM authenticated encryption. Each save creates a fresh salt and nonce.")
