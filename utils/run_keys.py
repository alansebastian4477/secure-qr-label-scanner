# generate_keys.py
from generate_keys import generate_rsa_keys, generate_ecdsa_keys

if __name__ == "__main__":
    print("[*] Starting key generation...")
    generate_rsa_keys()
    generate_ecdsa_keys()
    print("[*] Key generation completed successfully.")
