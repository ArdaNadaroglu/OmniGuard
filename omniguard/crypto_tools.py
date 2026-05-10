from __future__ import annotations

import hashlib
import math
import secrets
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Any


MAGIC = b"OMNIGUARD_AES256_GCM_V1\n"
SALT_SIZE = 16
NONCE_SIZE = 12
PBKDF2_ITERATIONS = 390_000


@dataclass(frozen=True)
class FileHashResult:
    path: str
    size_bytes: int
    md5: str
    sha1: str
    sha256: str


@dataclass(frozen=True)
class VirusTotalResult:
    status: str
    message: str
    stats: dict[str, int]
    permalink: str
    engine_hits: list[str]


@dataclass(frozen=True)
class PasswordScore:
    score: int
    label: str
    reasons: list[str]
    entropy_bits: float


def _load_crypto() -> tuple[Any, Any, Any, Any]:
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.backends import default_backend
    except ImportError as exc:
        raise RuntimeError("cryptography kütüphanesi kurulu değil. Kurulum: pip install cryptography") from exc
    return hashes, AESGCM, PBKDF2HMAC, default_backend


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Şifre boş olamaz.")
    hashes, _aesgcm, pbkdf2, backend = _load_crypto()
    kdf = pbkdf2(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def default_encrypted_path(path: str) -> str:
    return str(Path(path).with_suffix(Path(path).suffix + ".ogenc"))


def default_decrypted_path(path: str) -> str:
    source = Path(path)
    if source.suffix == ".ogenc":
        original_name = source.name[: -len(".ogenc")]
        return str(source.with_name(original_name + ".decrypted"))
    return str(source.with_name(source.name + ".decrypted"))


def encrypt_file(input_path: str, output_path: str, password: str) -> str:
    source = Path(input_path)
    target = Path(output_path)
    if not source.is_file():
        raise FileNotFoundError("Şifrelenecek dosya bulunamadı.")
    if source.resolve() == target.resolve():
        raise ValueError("Çıktı dosyası kaynak dosyanın üzerine yazılamaz.")

    _hashes, aesgcm_cls, _pbkdf2, _backend = _load_crypto()
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = _derive_key(password, salt)
    plaintext = source.read_bytes()
    ciphertext = aesgcm_cls(key).encrypt(nonce, plaintext, None)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(MAGIC + salt + nonce + ciphertext)
    return str(target)


def decrypt_file(input_path: str, output_path: str, password: str) -> str:
    source = Path(input_path)
    target = Path(output_path)
    if not source.is_file():
        raise FileNotFoundError("Çözülecek dosya bulunamadı.")
    data = source.read_bytes()
    if not data.startswith(MAGIC):
        raise ValueError("Bu dosya OmniGuard AES-256 formatında görünmüyor.")
    offset = len(MAGIC)
    salt = data[offset : offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = data[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE
    ciphertext = data[offset:]

    _hashes, aesgcm_cls, _pbkdf2, _backend = _load_crypto()
    key = _derive_key(password, salt)
    plaintext = aesgcm_cls(key).decrypt(nonce, ciphertext, None)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(plaintext)
    return str(target)


def calculate_file_hashes(path: str) -> FileHashResult:
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError("Hash alınacak dosya bulunamadı.")
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with source.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return FileHashResult(
        path=str(source),
        size_bytes=source.stat().st_size,
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
    )


def query_virustotal_file_hash(sha256_hash: str, api_key: str, timeout: int = 20) -> VirusTotalResult:
    if not api_key.strip():
        raise ValueError("VirusTotal API anahtarı gerekli.")
    if len(sha256_hash) != 64:
        raise ValueError("VirusTotal sorgusu için SHA-256 hash gerekli.")
    try:
        import requests
    except ImportError as exc:
        raise RuntimeError("requests kütüphanesi kurulu değil. Kurulum: pip install requests") from exc

    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    response = requests.get(url, headers={"x-apikey": api_key.strip()}, timeout=timeout)
    if response.status_code == 404:
        return VirusTotalResult("not_found", "VirusTotal veritabanında kayıt bulunamadı.", {}, "", [])
    if response.status_code == 401:
        raise ValueError("VirusTotal API anahtarı geçersiz veya yetkisiz.")
    if response.status_code == 429:
        raise ValueError("VirusTotal kota limiti aşıldı. Daha sonra tekrar deneyin.")
    response.raise_for_status()

    payload = response.json()
    data = payload.get("data", {})
    attributes = data.get("attributes", {})
    stats = {key: int(value) for key, value in attributes.get("last_analysis_stats", {}).items()}
    results = attributes.get("last_analysis_results", {})
    engine_hits = []
    for engine, result in results.items():
        category = str(result.get("category", ""))
        if category in {"malicious", "suspicious"}:
            detail = result.get("result") or category
            engine_hits.append(f"{engine}: {detail}")
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    if malicious or suspicious:
        message = f"Riskli bulgu: {malicious} malicious, {suspicious} suspicious motor sonucu."
        status = "risky"
    else:
        message = "Malicious/suspicious motor sonucu görünmüyor."
        status = "clean"
    permalink = f"https://www.virustotal.com/gui/file/{sha256_hash}"
    return VirusTotalResult(status, message, stats, permalink, engine_hits[:12])


def generate_password(length: int, use_upper: bool, use_lower: bool, use_digits: bool, use_symbols: bool) -> str:
    pools = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.?/|~")
    if not pools:
        raise ValueError("En az bir karakter türü seçilmeli.")
    length = max(8, min(128, int(length)))
    alphabet = "".join(pools)
    required = [secrets.choice(pool) for pool in pools]
    remaining = [secrets.choice(alphabet) for _ in range(max(0, length - len(required)))]
    chars = required + remaining
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def score_password(password: str) -> PasswordScore:
    if not password:
        return PasswordScore(0, "Boş", ["Şifre girilmedi."], 0.0)

    length = len(password)
    classes = {
        "küçük harf": any(ch.islower() for ch in password),
        "büyük harf": any(ch.isupper() for ch in password),
        "rakam": any(ch.isdigit() for ch in password),
        "sembol": any(not ch.isalnum() for ch in password),
    }
    class_count = sum(classes.values())
    charset = 0
    if classes["küçük harf"]:
        charset += 26
    if classes["büyük harf"]:
        charset += 26
    if classes["rakam"]:
        charset += 10
    if classes["sembol"]:
        charset += 32
    charset = max(charset, max(1, len(set(password))))
    entropy = length * math.log2(charset)

    score = int(min(100, entropy * 1.05))
    score += min(8, max(0, length - 16))
    score += class_count * 3

    reasons: list[str] = []
    lowered = password.lower()
    common = ["password", "admin", "qwerty", "123456", "letmein", "omni", "kali", "şifre", "sifre"]
    if any(word in lowered for word in common):
        score -= 25
        reasons.append("Yaygın kelime veya tahmin edilebilir ifade içeriyor.")
    if length < 12:
        score -= 22
        reasons.append("12 karakterin altında; brute-force saldırılarına daha açık.")
    elif length < 16:
        score -= 8
        reasons.append("Çok güçlü seviye için 16+ karakter önerilir.")
    if class_count < 3:
        score -= 18
        reasons.append("Karakter çeşitliliği düşük; büyük/küçük harf, rakam ve sembol karışımı önerilir.")
    if class_count == 1:
        only_type = next(name for name, enabled in classes.items() if enabled)
        reasons.append(f"Sadece {only_type} kullanılmış; tek tip şifreler kolay tahmin edilir.")
    unique_ratio = len(set(password)) / max(1, length)
    if unique_ratio < 0.45:
        score -= 18
        reasons.append("Tekrarlayan karakter oranı yüksek.")
    elif unique_ratio < 0.65:
        score -= 8
        reasons.append("Karakter tekrarı biraz yüksek.")
    if _has_sequence(lowered):
        score -= 14
        reasons.append("Sıralı karakter deseni algılandı.")

    caps = [100]
    if class_count == 1:
        caps.append(45)
        if classes["rakam"] and length <= 14:
            caps.append(35)
    elif class_count == 2:
        caps.append(70)
    elif class_count == 3:
        caps.append(88)
    if length < 12:
        caps.append(45)
    elif length < 16:
        caps.append(80)
    if any(word in lowered for word in common):
        caps.append(35)
    score = min(score, *caps)
    score = max(0, min(100, score))

    if score >= 90 and length >= 16 and class_count >= 4:
        label = "Çok güçlü"
    elif score >= 70:
        label = "Güçlü"
    elif score >= 50:
        label = "Orta"
    elif score >= 30:
        label = "Zayıf"
    else:
        label = "Çok zayıf"

    if score >= 90 and (length < 16 or class_count < 4):
        score = 89
        label = "Güçlü"
    if not reasons:
        reasons.append("Uzunluk ve karakter çeşitliliği iyi görünüyor.")
    return PasswordScore(score, label, reasons, entropy)

def _has_sequence(value: str) -> bool:
    sequences = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
    for sequence in sequences:
        for index in range(0, len(sequence) - 2):
            part = sequence[index : index + 3]
            if part in value or part[::-1] in value:
                return True
    return False
