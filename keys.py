"""keys.py: the vault's two keys, and the key file that keeps them.

    the data key       32 random bytes that lock every file in the vault. Nobody types it or sees it.
    the wrapping key   made from your passphrase with scrypt. It locks (wraps) the data key, nothing else.

The key file, vault-key.json, holds the data key wrapped, with everything needed to unwrap it again except the
passphrase: the scrypt settings, the salt and the nonce. Changing the passphrase wraps the same data key
again, so it takes a second however many files the vault holds.

Done for you: the constants, WrongPassphrase, key_aad(), new_key_file(), read_key_file(), write_key_file(),
rekey() and backup_key_file(). Yours: TODO 1 to TODO 3. Run "python check.py" after each one.
"""
from __future__ import annotations

import json
import secrets
import unicodedata
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from helpers import sha256_hex, utc_text, write_atomic

FORMAT = 'folder-vault'
VERSION = 1
KEY_SIZE = 32                     # 32 bytes = 256 bits: AES-256
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
SCRYPT_N = 2 ** 17                # OWASP's advice for scrypt: N = 2**17, r = 8, p = 1
SCRYPT_R = 8
SCRYPT_P = 1
MIN_N = 2 ** 14                   # less makes each guess too cheap
MAX_MEMORY = 256 * 1024 * 1024    # scrypt needs 128 * N * r bytes; a key file asking for more was changed


class WrongPassphrase(Exception):
    """The passphrase is wrong, or the key file was changed: the tag cannot tell the two apart."""


def key_aad(info: dict) -> bytes:
    """The associated data for wrapping: the key file's own settings. Change the vault id, N, r, p or the salt
    in vault-key.json, and the data key no longer unwraps, exactly as if the wrapped key itself were changed."""
    kdf = info['kdf']
    return (f"{FORMAT} {VERSION} {info['vault_id']} scrypt {kdf['n']} {kdf['r']} {kdf['p']} "
            f"{kdf['salt']}").encode('ascii')


# ------------------------------------------------------------------------------ TODO 1: the wrapping key
def derive_kek(passphrase: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    """The 32-byte wrapping key (the key-encryption key, KEK) from the passphrase, with scrypt.
    First refuse bad input with ValueError, before any slow work: an empty passphrase; a salt shorter than
    SALT_SIZE; an n that is not a power of 2 or is below MIN_N; an r or p below 1, or a p above 4; and
    settings that need more than MAX_MEMORY (scrypt uses 128 * n * r bytes).
    Then normalise the passphrase to NFC, turn it into UTF-8 bytes, and derive the key with
    Scrypt(salt=salt, length=KEY_SIZE, n=n, r=r, p=p). A Scrypt object makes one key only: make a new one each
    time."""
    if not passphrase:
        raise ValueError('the passphrase is empty')
    if len(salt) < SALT_SIZE:
        raise ValueError(f'the salt must be at least {SALT_SIZE} bytes')
    if n < MIN_N or n & (n - 1):
        raise ValueError(f'n must be a power of 2 and at least {MIN_N}')
    if r < 1 or not 1 <= p <= 4:
        raise ValueError('r must be at least 1 and p between 1 and 4')
    if 128 * n * r > MAX_MEMORY:
        raise ValueError('these scrypt settings need too much memory')
    secret = unicodedata.normalize('NFC', passphrase).encode('utf-8')
    return Scrypt(salt=salt, length=KEY_SIZE, n=n, r=r, p=p).derive(secret)


# ------------------------------------------------------------------------------ TODO 2: wrap the data key
def wrap_key(data_key: bytes, passphrase: str, vault_id: str, n: int = SCRYPT_N, r: int = SCRYPT_R,
             p: int = SCRYPT_P) -> dict:
    """Lock the data key with the passphrase, and return the key file's contents as a dict:
        {'format': FORMAT, 'version': VERSION, 'vault_id': vault_id, 'created': utc_text(),
         'kdf': {'name': 'scrypt', 'n': n, 'r': r, 'p': p, 'salt': ...},
         'wrap': {'cipher': 'AES-256-GCM', 'nonce': ..., 'key': ...}}
    Make a new random salt (SALT_SIZE bytes) and nonce (NONCE_SIZE bytes) with secrets.token_bytes(), and
    write every byte value as hex text (bytes.hex()), so the file is plain JSON. The wrapping key is
    derive_kek() with the new salt; 'key' is AESGCM(wrapping key).encrypt(nonce, data_key, key_aad(info)):
    the 32-byte data key and its 16-byte tag. Refuse a data key that is not KEY_SIZE bytes (ValueError)."""
    if len(data_key) != KEY_SIZE:
        raise ValueError(f'the data key must be {KEY_SIZE} bytes')
    salt, nonce = secrets.token_bytes(SALT_SIZE), secrets.token_bytes(NONCE_SIZE)
    info = {'format': FORMAT, 'version': VERSION, 'vault_id': vault_id, 'created': utc_text(),
            'kdf': {'name': 'scrypt', 'n': n, 'r': r, 'p': p, 'salt': salt.hex()},
            'wrap': {'cipher': 'AES-256-GCM', 'nonce': nonce.hex(), 'key': ''}}
    kek = derive_kek(passphrase, salt, n, r, p)
    info['wrap']['key'] = AESGCM(kek).encrypt(nonce, data_key, key_aad(info)).hex()
    return info


# ------------------------------------------------------------------------------ TODO 3: unwrap it again
def unwrap_key(info: dict, passphrase: str) -> bytes:
    """The data key from a key file's contents (as read_key_file() gives them) and the passphrase.
    Make the wrapping key again with derive_kek() from the salt, n, r and p in info['kdf'], then decrypt
    info['wrap']['key'] with AESGCM, the nonce from info['wrap'] and key_aad(info). When the tag does not
    match, AESGCM raises InvalidTag: raise WrongPassphrase in its place, with a message that says the
    passphrase is wrong or the key file was changed, and end that line with "from None"."""
    kdf, wrap = info['kdf'], info['wrap']
    kek = derive_kek(passphrase, bytes.fromhex(kdf['salt']), kdf['n'], kdf['r'], kdf['p'])
    try:
        return AESGCM(kek).decrypt(bytes.fromhex(wrap['nonce']), bytes.fromhex(wrap['key']), key_aad(info))
    except InvalidTag:
        raise WrongPassphrase('the passphrase is wrong, or the key file was changed') from None


# ------------------------------------------------------------------------------ the key file (done)
def new_key_file(passphrase: str, n: int = SCRYPT_N) -> tuple[bytes, dict]:
    """A new vault's keys: a random data key, and the key file's contents with it wrapped."""
    data_key = AESGCM.generate_key(bit_length=KEY_SIZE * 8)
    return data_key, wrap_key(data_key, passphrase, secrets.token_hex(16), n)


def read_key_file(path) -> dict:
    """The contents of a key file, checked: ValueError, in plain words, for anything that is not a Folder
    Vault key file of this version."""
    path = Path(path)
    try:
        info = json.loads(path.read_text(encoding='utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError(f'{path.as_posix()} is not a Folder Vault key file') from None
    if not isinstance(info, dict) or info.get('format') != FORMAT:
        raise ValueError(f'{path.as_posix()} is not a Folder Vault key file')
    if info.get('version') != VERSION:
        raise ValueError(f"{path.as_posix()} uses format {info.get('version')}, and this Folder Vault reads "
                         f'format {VERSION}')
    kdf, wrap = info.get('kdf'), info.get('wrap')
    if not isinstance(kdf, dict) or kdf.get('name') != 'scrypt':
        raise ValueError(f'{path.as_posix()} uses a key method this Folder Vault does not know')
    try:
        for name in ('n', 'r', 'p'):
            if not isinstance(kdf[name], int) or isinstance(kdf[name], bool):
                raise ValueError
        for text in (info['vault_id'], kdf['salt'], wrap['nonce'], wrap['key']):
            bytes.fromhex(text)
        if len(wrap['key']) != (KEY_SIZE + TAG_SIZE) * 2 or wrap.get('cipher') != 'AES-256-GCM':
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError(f'{path.as_posix()} is damaged: a field is missing or has the wrong form') from None
    return info


def write_key_file(path, info: dict, overwrite: bool = False) -> None:
    write_atomic(path, (json.dumps(info, indent=2) + '\n').encode('utf-8'), overwrite)


def rekey(path, old: str, new: str) -> dict:
    """Change the passphrase of the key file at path: unwrap the data key with the old passphrase, wrap the
    same key with the new one (a new salt and nonce), and save the key file in place. The locked files do not
    change at all."""
    info = read_key_file(path)
    data_key = unwrap_key(info, old)
    kdf = info['kdf']
    fresh = wrap_key(data_key, new, info['vault_id'], kdf['n'], kdf['r'], kdf['p'])
    fresh['created'] = info['created']
    write_key_file(path, fresh, overwrite=True)
    return fresh


def backup_key_file(path, folder, passphrase: str) -> tuple[Path, str]:
    """Copy the key file at path into folder, then prove that the copy works: read it back, compare its
    SHA-256 with the original's and unwrap the data key from it. A backup nobody has tested is only a hope.
    The copy's name holds the vault id and the start of its SHA-256, so a key file changed by rekey gets a new
    backup next to the old one. Returns (the copy, its SHA-256)."""
    path, folder = Path(path), Path(folder)
    original = path.read_bytes()
    info = read_key_file(path)
    unwrap_key(info, passphrase)                  # back up only a key file that opens with this passphrase
    digest = sha256_hex(original)
    copy = folder / f"vault-key-{info['vault_id'][:8]}-{digest[:8]}.json"
    folder.mkdir(parents=True, exist_ok=True)
    if not copy.exists():
        write_atomic(copy, original)
    if sha256_hex(copy.read_bytes()) != digest:
        raise ValueError(f'{copy.as_posix()} differs from the key file: delete it and back up again')
    unwrap_key(read_key_file(copy), passphrase)
    return copy, digest
