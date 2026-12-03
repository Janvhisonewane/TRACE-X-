
import hashlib


def generate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_integrity(file_path, original_hash):
    current_hash = generate_hash(file_path)

    return current_hash == original_hash

