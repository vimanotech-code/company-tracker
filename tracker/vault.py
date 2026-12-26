"""Encrypts API keys with AES-256-GCM. The master key lives outside the data folder, so a copied
database or backup alone cannot be decrypted. Each value is bound to its record, so ciphertext
moved to another record fails to decrypt."""
import hashlib
import hmac
import os
import stat

from . import db


class VaultError(Exception):
    pass


def key_path():
    return os.environ.get("TRACKER_VAULT_KEY", os.path.expanduser("~/.config/creditmantra-tracker/vault.key"))


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise VaultError("The encrypted vault needs the python3-cryptography package on this server.")
    return AESGCM


def _load_key(path=None):
    path = path or key_path()
    try:
        info = os.stat(path)
    except FileNotFoundError:
        raise VaultError("The vault master key is missing. Ask the server administrator to restore it or run vault-init.")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise VaultError("The vault master key file can be read by other users. Restrict it with chmod 600.")
    with open(path, "rb") as f:
        key = f.read()
    if len(key) != 32:
        raise VaultError("The vault master key file is damaged.")
    # Each brand encrypts with its own derived key, so one brand's data cannot be opened as another's.
    return hmac.new(key, b"brand:" + db.current_brand().encode(), hashlib.sha256).digest()


def write_new_key(path):
    AESGCM = _aesgcm()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(AESGCM.generate_key(256))


def _context(entity, entity_id, env, name):
    return "{}:{}:{}:{}".format(entity, entity_id, env, name).encode()


def encrypt(entity, entity_id, env, name, plaintext, key_file=None):
    AESGCM = _aesgcm()
    nonce = os.urandom(12)
    return nonce, AESGCM(_load_key(key_file)).encrypt(nonce, plaintext.encode(), _context(entity, entity_id, env, name))


def decrypt(entity, entity_id, env, name, nonce, ciphertext, key_file=None):
    AESGCM = _aesgcm()
    try:
        return AESGCM(_load_key(key_file)).decrypt(nonce, ciphertext, _context(entity, entity_id, env, name)).decode()
    except VaultError:
        raise
    except Exception:
        raise VaultError("This value could not be decrypted. The master key may be wrong, or the data was altered.")
