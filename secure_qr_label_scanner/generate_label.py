import json
import base64
import uuid
import os
import time
from datetime import datetime, timedelta
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pss
from Crypto.Hash import HMAC, SHA256
import qrcode

# Directories
KEYS_DIR = "keys"
OUTPUT_DIR = "qr_labels"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def load_keys():
    """Load RSA keys and HMAC key from the keys directory."""
    with open(os.path.join(KEYS_DIR, "courier_public.pem"), "rb") as f:
        public_key = RSA.import_key(f.read())
    with open(os.path.join(KEYS_DIR, "courier_private.pem"), "rb") as f:
        private_key = RSA.import_key(f.read())
    with open(os.path.join(KEYS_DIR, "hmac_key.bin"), "rb") as f:
        hmac_key = f.read()
    return public_key, private_key, hmac_key

def encrypt_payload(payload, public_key):
    """Encrypt the payload using RSA and AES."""
    # Generate random AES session key
    session_key = os.urandom(32)
    cipher_rsa = PKCS1_OAEP.new(public_key)
    enc_session_key = cipher_rsa.encrypt(session_key)

    # Encrypt payload using AES GCM
    cipher_aes = AES.new(session_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(json.dumps(payload).encode())

    # Combine encrypted session key, nonce, tag, and ciphertext
    encrypted_blob = enc_session_key + cipher_aes.nonce + tag + ciphertext
    return encrypted_blob

def sign_blob(blob, private_key):
    """Sign the encrypted blob using the private RSA key."""
    h = SHA256.new(blob)
    signature = pss.new(private_key).sign(h)
    sig_len = len(signature).to_bytes(2, 'big')  # this includes the length of the signature 
    return sig_len + signature + blob

def apply_hmac(data, hmac_key):
    """Apply HMAC for tamper detection."""
    h = HMAC.new(hmac_key, data, digestmod=SHA256)
    return data + h.digest()

def generate_label(address, location_hint):
    """Generate the label payload."""
    label_id = str(uuid.uuid4())
    now = int(time.time())
    payload = {
        "label_id": label_id,
        "address": address,
        "issued_at": now,
        "exp": now + 600,  # Expires in 10 minutes
        "location_hint": location_hint
    }
    return payload

def save_qr_code(data, label_id):
    """Generate and save the QR code."""
    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill="black", back_color="white")
    filename = os.path.join(OUTPUT_DIR, f"{label_id}.png")
    img.save(filename)
    print(f"✅ QR Code saved as {filename}")
    return filename

if __name__ == "__main__":
    print("📦 Generating secure QR label...")
    address = "ezda, oasis, kochi,kerala,India, 1122"
    location_hint = "KOCHI, KERALA, INDIA"

    # Load keys
    public_key, private_key, hmac_key = load_keys()

    # Generate payload
    payload = generate_label(address, location_hint)
    print(f"🔐 Payload:\n{json.dumps(payload, indent=2)}")

    # Encrypt, sign, and apply HMAC
    encrypted_data = encrypt_payload(payload, public_key)
    signed_data = sign_blob(encrypted_data, private_key)
    final_blob = apply_hmac(signed_data, hmac_key)

    # Encode the final blob and generate QR code
    encoded_blob = base64.b64encode(final_blob).decode()
    qr_path = save_qr_code(encoded_blob, payload["label_id"])

    print("🎉 Secure QR label generated.")