"""加密核心：PBKDF2 / AES-GCM / 指纹 / 盲索引。"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import string
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import settings

NONCE_BYTES = 12
KEY_BYTES = 32
SALT_BYTES = 16
VERIFY_PLAINTEXT = b"password-vault-master-verify-v1"
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
INDEX_FIELDS = ("title", "username", "password", "url", "notes", "tags")


class DecryptionError(Exception):
    """密文无法用给定密钥解开。"""


def generate_salt() -> bytes:
    return os.urandom(SALT_BYTES)


def derive_key(master_password: str, salt: bytes, iterations: int) -> bytes:
    """PBKDF2-HMAC-SHA256 -> 32 字节 AES-256 密钥。"""
    return hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt,
        iterations,
        dklen=KEY_BYTES,
    )


def encrypt_bytes(key: bytes, plaintext: bytes | str) -> bytes:
    """返回 [12B nonce] + [ciphertext] + [16B GCM tag]。"""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt_bytes(key: bytes, blob: bytes) -> bytes:
    if not blob or len(blob) <= NONCE_BYTES:
        raise DecryptionError("密文格式无效")
    nonce, ciphertext = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("无法解密数据") from exc


def encrypt_text(key: bytes, text: str) -> bytes:
    return encrypt_bytes(key, text)


def decrypt_text(key: bytes, blob: bytes) -> str:
    return decrypt_bytes(key, blob).decode("utf-8")


def make_master_verify(key: bytes) -> bytes:
    """主密码验证串：用派生密钥加密固定明文。"""
    return encrypt_bytes(key, VERIFY_PLAINTEXT)


def verify_master_key(key: bytes, verify_blob: bytes) -> bool:
    try:
        return decrypt_bytes(key, verify_blob) == VERIFY_PLAINTEXT
    except DecryptionError:
        return False


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def normalize_tags(raw_tags: Any) -> list[str]:
    """统一标签清洗规则，供指纹、盲索引、导入和 CRUD 共用。"""
    tags: list[str] = []
    if not isinstance(raw_tags, (list, tuple, set)):
        return tags
    for raw in raw_tags:
        tag = str(raw).strip().lstrip("#").strip()[:32]
        if tag and tag not in tags:
            tags.append(tag)
    return tags[:20]


def normalize_entry_fields(
    fields: Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """把条目明文收敛到固定字段与上限，避免指纹口径不一致。"""
    source: dict[str, Any] = dict(fields or {})
    source.update(kwargs)
    return {
        "title": str(source.get("title") or "")[:200],
        "username": str(source.get("username") or "")[:200],
        "password": str(source.get("password") or "")[:512],
        "url": str(source.get("url") or "")[:500],
        "notes": str(source.get("notes") or "")[:5000],
        "tags": normalize_tags(source.get("tags")),
    }


def entry_fingerprint(
    fields: Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> str:
    """内容指纹：规范 JSON 的 SHA-256，不含时间戳（P1-4）。"""
    normalized = normalize_entry_fields(fields, **kwargs)
    canonical = {name: normalized[name] for name in INDEX_FIELDS}
    raw = json.dumps(
        canonical,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def blind_index_key() -> bytes:
    """由 secret_key 经 HKDF-SHA256 派生 32 字节 HMAC key（P2-2）。"""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=b"vault-blind-index-v1",
        info=b"entry-search",
    ).derive(settings.secret_key.encode("utf-8"))


def hmac_index(value: str) -> str:
    """对归一化后的可搜索值计算 HMAC-SHA256 十六进制摘要。"""
    normalized = str(value or "").strip().lower()
    return hmac.new(
        blind_index_key(),
        normalized.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def url_host(value: str) -> str:
    """提取 URL 主机名（无 scheme 时按 https 补全）。"""
    raw = str(value or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        return (urlparse(candidate).hostname or "").lower()
    except ValueError:
        return ""


def entry_index_fields(
    fields: Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, str]:
    """生成四个盲索引列的值；不覆盖 password / notes。"""
    normalized = normalize_entry_fields(fields, **kwargs)
    return {
        "idx_title": hmac_index(normalized["title"]),
        "idx_user": hmac_index(normalized["username"]),
        "idx_url": hmac_index(url_host(normalized["url"])),
        "idx_tags": ",".join(hmac_index(tag) for tag in normalized["tags"]),
    }


def generate_password(
    length: int = 16,
    upper: bool = True,
    lower: bool = True,
    digit: bool = True,
    symbol: bool = True,
) -> str:
    classes: list[str] = []
    if lower:
        classes.append(string.ascii_lowercase)
    if upper:
        classes.append(string.ascii_uppercase)
    if digit:
        classes.append(string.digits)
    if symbol:
        classes.append(SYMBOLS)

    if not classes:
        raise ValueError("至少需要选择一种字符类型")
    if length < len(classes):
        raise ValueError("密码长度不能小于所选字符类型的数量")

    rng = secrets.SystemRandom()
    chars = [secrets.choice(charset) for charset in classes]
    pool = "".join(classes)
    chars.extend(secrets.choice(pool) for _ in range(length - len(chars)))
    rng.shuffle(chars)
    return "".join(chars)
