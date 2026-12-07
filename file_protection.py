"""Task 4: File Protection Utility

Locks (encrypts) a file with a password and restores (decrypts) it later.
Uses only Python's standard library. Made for learning: for real-world
secrets, use a well-tested tool.
"""
import hashlib
import hmac
import os

MAGIC = b"FPU1"
SUFFIX = ".locked"


def derive_keys(password, salt):
    """Turn a password into an encryption key and a separate integrity key."""
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, dklen=64)
    return key[:32], key[32:]


def keystream_xor(data, enc_key, nonce):
    """Encrypt or decrypt data by XOR with an HMAC-based keystream."""
    out = bytearray()
    for i in range(0, len(data), 32):
        block = hmac.new(enc_key, nonce + (i // 32).to_bytes(8, "big"),
                         hashlib.sha256).digest()
        chunk = data[i:i + 32]
        out.extend(b ^ k for b, k in zip(chunk, block))
    return bytes(out)


def protect_file(path, password):
    """Encrypt a file and save it as <name>.locked. Original is kept."""
    with open(path, "rb") as f:
        data = f.read()
    salt, nonce = os.urandom(16), os.urandom(16)
    enc_key, mac_key = derive_keys(password, salt)
    cipher = keystream_xor(data, enc_key, nonce)
    body = MAGIC + salt + nonce + cipher
    tag = hmac.new(mac_key, body, hashlib.sha256).digest()
    out_path = path + SUFFIX
    with open(out_path, "wb") as f:
        f.write(body + tag)
    return out_path


def restore_file(path, password):
    """Decrypt a .locked file. Raises ValueError for a wrong password."""
    with open(path, "rb") as f:
        blob = f.read()
    if len(blob) < 68 or blob[:4] != MAGIC:
        raise ValueError("This is not a file locked by this tool.")
    body, tag = blob[:-32], blob[-32:]
    salt, nonce, cipher = body[4:20], body[20:36], body[36:]
    enc_key, mac_key = derive_keys(password, salt)
    expected = hmac.new(mac_key, body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Wrong password, or the file was changed.")
    data = keystream_xor(cipher, enc_key, nonce)

    out_path = path[:-len(SUFFIX)] if path.endswith(SUFFIX) else path + ".restored"
    if os.path.exists(out_path):  # never overwrite an existing file
        base, ext = os.path.splitext(out_path)
        out_path = f"{base}_restored{ext}"
    with open(out_path, "wb") as f:
        f.write(data)
    return out_path


if __name__ == "__main__":
    print("=== File Protection Utility ===")
    print("1. Protect (encrypt) a file")
    print("2. Restore (decrypt) a file")
    choice = input("Choose 1 or 2: ").strip()
    path = input("File path: ").strip()

    if not os.path.isfile(path):
        print("File not found. Check the path and try again.")
        raise SystemExit
    password = input("Password: ")
    if not password:
        print("Password cannot be empty.")
        raise SystemExit

    try:
        if choice == "1":
            print("Protected file saved as:", protect_file(path, password))
            print("Remember your password. It cannot be recovered.")
        elif choice == "2":
            print("Restored file saved as:", restore_file(path, password))
        else:
            print("Invalid choice.")
    except ValueError as e:
        print("Error:", e)
    except OSError as e:
        print("File error:", e)
