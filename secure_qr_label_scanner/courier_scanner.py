import os
import glob
import base64
import json
import time
import requests
from datetime import datetime, timezone
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import HMAC, SHA256
from Crypto.Signature import pss
from pyzbar.pyzbar import decode
from PIL import Image
import geoip2.database

# --- Config Paths ---
PRIVATE_KEY_PATH = "keys/courier_private.pem"
PUBLIC_KEY_PATH = "keys/courier_public.pem"
HMAC_KEY_PATH = "keys/hmac_key.bin"
LOG_FILE_PATH = "logs/audit_log.jsonl"
REPLAY_TRACKER_PATH = "data/scanned_labels.json"
GEOIP_DB_PATH = "geoip/GeoLite2-City.mmdb"
QR_LABELS_DIR = "qr_labels"

# --- Utility Functions ---
def get_latest_qr_code():
    """Find the most recent QR code file in the qr_labels directory."""
    qr_files = glob.glob(os.path.join(QR_LABELS_DIR, "*.png"))
    if not qr_files:
        raise FileNotFoundError("No QR code files found in the qr_labels directory.")
    latest_file = max(qr_files, key=os.path.getctime)
    return latest_file

def load_key(path):
    with open(path, "rb") as f:
        return RSA.import_key(f.read())

def load_hmac_key(path):
    with open(path, "rb") as f:
        return f.read()

def verify_hmac(data, hmac_key):
    hmac_len = SHA256.digest_size
    hmac_digest = data[-hmac_len:]
    data_without_hmac = data[:-hmac_len]
    h = HMAC.new(hmac_key, data_without_hmac, digestmod=SHA256)
    h.verify(hmac_digest)
    return data_without_hmac

def verify_signature(blob, public_key):
    sig_len = int.from_bytes(blob[:2], "big")
    signature = blob[2:2 + sig_len]
    signed_data = blob[2 + sig_len:]
    h = SHA256.new(signed_data)
    pss.new(public_key).verify(h, signature)
    return signed_data

def decrypt_data(data, private_key):
    enc_session_key_len = private_key.size_in_bytes()
    enc_session_key = data[:enc_session_key_len]
    nonce = data[enc_session_key_len:enc_session_key_len + 16]
    tag = data[enc_session_key_len + 16:enc_session_key_len + 32]
    ciphertext = data[enc_session_key_len + 32:]
    cipher_rsa = PKCS1_OAEP.new(private_key)
    session_key = cipher_rsa.decrypt(enc_session_key)
    cipher_aes = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    payload = cipher_aes.decrypt_and_verify(ciphertext, tag)
    return json.loads(payload)

def read_qr_data(image_path):
    img = Image.open(image_path)
    decoded_objects = decode(img)
    if not decoded_objects:
        raise ValueError("No QR code found in the image.")
    return decoded_objects[0].data.decode()

def fix_base64_padding(data):
    return data + "=" * (-len(data) % 4)

def get_public_ip():
    return requests.get("https://api.ipify.org").text

def get_geo_location(ip):
    try:
        with geoip2.database.Reader(GEOIP_DB_PATH) as reader:
            response = reader.city(ip)
            return f"{response.city.name}, {response.country.name}"
    except Exception as e:
        return f"Unknown location (Error: {e})"

def is_replay(label_id, ip):
    if not os.path.exists(REPLAY_TRACKER_PATH):
        with open(REPLAY_TRACKER_PATH, "w") as f:
            json.dump({}, f)
    with open(REPLAY_TRACKER_PATH, "r") as f:
        scanned_labels = json.load(f)
    if label_id in scanned_labels:
        return True, scanned_labels[label_id]
    scanned_labels[label_id] = {"ip": ip, "timestamp": time.time()}
    with open(REPLAY_TRACKER_PATH, "w") as f:
        json.dump(scanned_labels, f)
    return False, None

def log_event(event_type, payload, status, reason=None, location=None):
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "payload": payload,
        "status": status,
        "reason": reason,
        "location": location,
    }
    os.makedirs(os.path.dirname(LOG_FILE_PATH), exist_ok=True)
    with open(LOG_FILE_PATH, "a") as f:
        f.write(json.dumps(log_entry) + "\n")

# --- Main Scanner Logic ---
def scan_and_validate(image_path):
    private_key = load_key(PRIVATE_KEY_PATH)
    public_key = load_key(PUBLIC_KEY_PATH)
    hmac_key = load_hmac_key(HMAC_KEY_PATH)

    b64_data = read_qr_data(image_path)
    full_blob = base64.b64decode(fix_base64_padding(b64_data))

    signed_blob = verify_hmac(full_blob, hmac_key)
    encrypted_data = verify_signature(signed_blob, public_key)
    payload = decrypt_data(encrypted_data, private_key)

    if time.time() > payload["exp"]:
        log_event("qr_scan", payload, "expired", "expired_timestamp")
        return "⛔ Expired label."

    ip = get_public_ip()
    location = get_geo_location(ip)
    is_dup, info = is_replay(payload["label_id"], ip)
    if is_dup:
        log_event("qr_scan", payload, "replay", "repeated_label", location)
        return f"⚠️ Replay detected! Already scanned from IP: {info['ip']}"

    log_event("qr_scan", payload, "success", location=location)
    return f"✅ Valid! Address: {payload['address']}"

if __name__ == "__main__":
    try:
        latest_qr_code = get_latest_qr_code()
        print(f"Scanning the latest QR code: {latest_qr_code}")
        result = scan_and_validate(latest_qr_code)
        print(result)
    except Exception as e:
        print(f"Error: {e}")