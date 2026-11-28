# VaultX – Secure Password Generator & Encrypted Vault

A local Streamlit hackathon application for generating strong passwords and storing credentials in an encrypted vault.

## Features
- Master-password create/unlock flow
- Scrypt key derivation
- AES-256-GCM authenticated encryption
- Encrypted local vault file (`data/vault.enc`)
- Add, edit, search and delete credentials
- Cryptographically secure password generator
- Basic weak/reused password audit
- Encrypted vault backup download
- Lock vault from the sidebar

## Requirements
- Python 3.10+
- pip

## Run on Windows

1. Extract the ZIP file.
2. Open PowerShell in the extracted `VaultX` folder.
3. Create and activate a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

4. Install dependencies:

```powershell
pip install -r requirements.txt
```

5. Start the app:

```powershell
streamlit run app.py
```

The app opens in your browser, usually at `http://localhost:8501`.

## First launch
Create a master password of at least 12 characters. This password is not stored. It derives the encryption key used to decrypt the vault.

**Critical:** If the master password is lost, the vault cannot be recovered. Back up `data/vault.enc` regularly. Keep the backup and master password separately.

## Project structure

```text
VaultX/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
└── data/
    └── .gitkeep
```

## Security design
- A fresh 16-byte random salt is generated for each save.
- Scrypt derives a 32-byte key from the master password.
- AES-GCM encrypts the complete vault using a fresh 12-byte nonce.
- AES-GCM authentication detects tampering or an incorrect key.
- Only encrypted bytes are written to `data/vault.enc`.

## Limitations / before real-world use
This is a hackathon/demo implementation, not a security-audited password manager. It does not include multi-device sync, browser extensions, secure sharing, automatic clipboard clearing, hardware-backed keys, or independent security review. Streamlit session state holds the master password while unlocked; lock the app when finished. Do not deploy this version publicly or expose it to the internet without additional security engineering.
