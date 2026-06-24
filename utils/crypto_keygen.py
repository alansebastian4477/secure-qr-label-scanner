from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

# Generate an ECDSA private key (Elliptic Curve Digital Signature Algorithm)
def generate_ecdsa_private_key():
    private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
    return private_key

# Serialize private key to PEM format (password protected or plain)
def serialize_private_key(private_key, password=None):
    encryption_algorithm = (
        serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
    )
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algorithm,
    )
    return pem

# Serialize public key to PEM format
def serialize_public_key(public_key):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem

# Save key to file
def save_key_to_file(pem_data, filename):
    with open(filename, 'wb') as f:
        f.write(pem_data)

# Load private key from PEM file
def load_private_key_from_file(filename, password=None):
    with open(filename, 'rb') as f:
        key_data = f.read()
    private_key = serialization.load_pem_private_key(key_data, password=password.encode() if password else None, backend=default_backend())
    return private_key

# Load public key from PEM file
def load_public_key_from_file(filename):
    with open(filename, 'rb') as f:
        key_data = f.read()
    public_key = serialization.load_pem_public_key(key_data, backend=default_backend())
    return public_key


if __name__ == "__main__":
    # Example usage:
    priv_key = generate_ecdsa_private_key()
    pub_key = priv_key.public_key()

    priv_pem = serialize_private_key(priv_key, password=None)  # no password here
    pub_pem = serialize_public_key(pub_key)

    save_key_to_file(priv_pem, "ecdsa_private_key.pem")
    save_key_to_file(pub_pem, "ecdsa_public_key.pem")

    print("Keys generated and saved.")
