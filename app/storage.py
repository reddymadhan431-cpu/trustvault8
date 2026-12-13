import hashlib
import os
import re
import uuid
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_STORAGE_DIR = BASE_DIR / "storage"
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB


def get_storage_dir() -> Path:
    env_dir = os.environ.get("TRUSTVAULT_STORAGE_DIR")
    path = Path(env_dir) if env_dir else DEFAULT_STORAGE_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def sanitize_filename(filename: str) -> str:
    name = Path(filename or "document").name
    name = re.sub(r"[^\w.\- ]+", "_", name).strip()
    return name or "document"


def save_file_bytes(data: bytes) -> tuple[str, str]:
    storage_dir = get_storage_dir()
    storage_key = uuid.uuid4().hex
    target = storage_dir / storage_key
    target.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    return storage_key, digest


def read_file_bytes(storage_key: str) -> bytes:
    storage_dir = get_storage_dir().resolve()
    target = (storage_dir / storage_key).resolve()
    if target.parent != storage_dir or not target.exists():
        raise FileNotFoundError("Stored document blob not found")
    return target.read_bytes()


def delete_file_bytes(storage_key: str) -> None:
    storage_dir = get_storage_dir().resolve()
    target = (storage_dir / storage_key).resolve()
    if target.parent == storage_dir and target.exists():
        target.unlink()
