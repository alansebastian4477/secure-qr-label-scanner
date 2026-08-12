"""
benchmark.py — SecureLabel performance benchmark.

Measures:
  1. Crypto operation latency (isolated, no network/DB overhead)
     - ECDSA P-256 sign / verify
     - AES-256-GCM encrypt / decrypt
     - HMAC-SHA256 generate / verify
     - Full build_package / unpack_package round-trip

  2. Label generation throughput (crypto only, no DB)
  3. API endpoint latency via HTTP (requires server running on :8000)
     - POST /labels/verify  (full pipeline including DB)

Hardware context is auto-detected and included in the report.
Results are saved to logs/benchmark_results.json for the paper.

Usage:
  # Crypto benchmarks only (no server needed):
  python -m benchmark

  # Full benchmark including API latency (start server first):
  python -m benchmark --api
"""

import argparse
import json
import os
import platform
import statistics
import time
import uuid
from datetime import datetime, timezone

import psutil
import requests as http_requests

from utils.config import AES_KEY, HMAC_KEY, ECDSA_PRIVATE_KEY_PATH, ECDSA_PUBLIC_KEY_PATH
from utils.crypto_utils import (
    build_package,
    decrypt_payload,
    encrypt_payload,
    generate_hmac,
    load_ecdsa_keys,
    load_public_key_only,
    sign_data,
    unpack_package,
    verify_hmac,
    verify_signature,
)

ITERATIONS = 1000
WARMUP = 50
API_BASE = "http://127.0.0.1:8000"
RESULTS_PATH = "logs/benchmark_results.json"

SAMPLE_PAYLOAD = json.dumps({
    "label_id": str(uuid.uuid4()),
    "address": "R-08-A, Ezdan 3, Al Wakra, Qatar",
    "location_hint": "DOHA, QATAR",
    "issued_at": int(time.time()),
    "exp": int(time.time()) + 600,
    "issued_by": "SecureLabel-v2",
}, separators=(",", ":")).encode()


# ---------------------------------------------------------------------------
# Timing helper
# ---------------------------------------------------------------------------

def measure(fn, iterations=ITERATIONS, warmup=WARMUP):
    """
    Run fn() for warmup+iterations calls.
    Returns dict with min/max/mean/median/p95/p99 in milliseconds.
    """
    # Warmup — not measured
    for _ in range(warmup):
        fn()

    times = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000)  # ms

    times.sort()
    return {
        "iterations": iterations,
        "min_ms":    round(min(times), 3),
        "max_ms":    round(max(times), 3),
        "mean_ms":   round(statistics.mean(times), 3),
        "median_ms": round(statistics.median(times), 3),
        "p95_ms":    round(times[int(0.95 * iterations)], 3),
        "p99_ms":    round(times[int(0.99 * iterations)], 3),
        "throughput_per_sec": round(1000 / statistics.mean(times), 1),
    }


def print_result(name, r):
    print(f"\n  {name}")
    print(f"    mean={r['mean_ms']}ms  median={r['median_ms']}ms  "
          f"p95={r['p95_ms']}ms  p99={r['p99_ms']}ms  "
          f"throughput={r['throughput_per_sec']}/sec")


# ---------------------------------------------------------------------------
# Crypto benchmarks
# ---------------------------------------------------------------------------

def run_crypto_benchmarks():
    print("\n[SecureLabel Benchmark] Loading keys...")
    private_key, public_key = load_ecdsa_keys(ECDSA_PRIVATE_KEY_PATH, ECDSA_PUBLIC_KEY_PATH)
    data = SAMPLE_PAYLOAD

    # Pre-compute intermediates for dependent operations
    encrypted = encrypt_payload(data, AES_KEY)
    signature = sign_data(encrypted, private_key)
    hmac_hex = generate_hmac(data, HMAC_KEY)
    package = build_package(data, private_key, AES_KEY, HMAC_KEY)

    results = {}

    print(f"\n[SecureLabel Benchmark] Running crypto benchmarks ({ITERATIONS} iterations each)...")

    print("  → ECDSA sign...")
    results["ecdsa_sign"] = measure(lambda: sign_data(data, private_key))
    print_result("ECDSA P-256 Sign", results["ecdsa_sign"])

    print("  → ECDSA verify...")
    results["ecdsa_verify"] = measure(lambda: verify_signature(encrypted, signature, public_key))
    print_result("ECDSA P-256 Verify", results["ecdsa_verify"])

    print("  → AES-256-GCM encrypt...")
    results["aes_encrypt"] = measure(lambda: encrypt_payload(data, AES_KEY))
    print_result("AES-256-GCM Encrypt", results["aes_encrypt"])

    print("  → AES-256-GCM decrypt...")
    results["aes_decrypt"] = measure(lambda: decrypt_payload(encrypted, AES_KEY))
    print_result("AES-256-GCM Decrypt", results["aes_decrypt"])

    print("  → HMAC-SHA256 generate...")
    results["hmac_generate"] = measure(lambda: generate_hmac(data, HMAC_KEY))
    print_result("HMAC-SHA256 Generate", results["hmac_generate"])

    print("  → HMAC-SHA256 verify...")
    results["hmac_verify"] = measure(lambda: verify_hmac(data, HMAC_KEY, hmac_hex))
    print_result("HMAC-SHA256 Verify", results["hmac_verify"])

    print("  → Full build_package (encrypt+sign+hmac)...")
    results["build_package"] = measure(lambda: build_package(data, private_key, AES_KEY, HMAC_KEY))
    print_result("Full build_package", results["build_package"])

    print("  → Full unpack_package (hmac+verify+decrypt)...")
    results["unpack_package"] = measure(lambda: unpack_package(package, public_key, AES_KEY, HMAC_KEY))
    print_result("Full unpack_package", results["unpack_package"])

    return results


# ---------------------------------------------------------------------------
# API latency benchmark (requires running server + valid JWT + org key)
# ---------------------------------------------------------------------------

def run_api_benchmark():
    print("\n[SecureLabel Benchmark] API latency benchmark")
    print("  Requires: server running, valid credentials in benchmark_config.json")

    config_path = "benchmark_config.json"
    if not os.path.exists(config_path):
        print(f"\n  Create {config_path} with:")
        print(json.dumps({
            "jwt_token": "get from POST /auth/login",
            "org_api_key": "your rotated org key from NOTES.md",
            "courier_username": "courier1"
        }, indent=2))
        print("\n  Skipping API benchmark — config not found.")
        return None

    with open(config_path) as f:
        config = json.load(f)

    headers_courier = {"Authorization": f"Bearer {config['jwt_token']}"}
    headers_org = {"X-API-Key": config["org_api_key"]}

    # Health check
    try:
        r = http_requests.get(f"{API_BASE}/health", timeout=5)
        if r.status_code != 200:
            print("  Server not reachable. Start uvicorn first.")
            return None
    except Exception:
        print("  Server not reachable. Start uvicorn first.")
        return None

    print("  Server reachable. Generating test label...")

    # Generate one label for verification latency test
    gen_body = {
        "address": "Benchmark Test Address, Qatar",
        "location_hint": "DOHA",
        "assigned_courier_username": config["courier_username"]
    }
    gen_resp = http_requests.post(
        f"{API_BASE}/labels/generate",
        json=gen_body,
        headers={**headers_courier, **headers_org},
        timeout=10
    )
    if gen_resp.status_code != 200:
        print(f"  Label generation failed: {gen_resp.text}")
        return None

    qr_data = gen_resp.json()["qr_data"]
    verify_body = {"qr_data": qr_data}

    print(f"  Running API verification latency ({ITERATIONS} iterations)...")
    api_results = {}

    # Only first call returns valid — rest return replay. Both are measured
    # since replay detection IS part of the verification pipeline.
    times = []
    warmup_done = False
    for i in range(WARMUP + ITERATIONS):
        t0 = time.perf_counter()
        r = http_requests.post(
            f"{API_BASE}/labels/verify",
            json=verify_body,
            headers=headers_courier,
            timeout=30
        )
        elapsed = (time.perf_counter() - t0) * 1000
        if i >= WARMUP:
            times.append(elapsed)

    times.sort()
    api_results["verify_endpoint"] = {
        "iterations": ITERATIONS,
        "note": "Includes network round-trip, DB query, crypto verification",
        "min_ms":    round(min(times), 3),
        "max_ms":    round(max(times), 3),
        "mean_ms":   round(statistics.mean(times), 3),
        "median_ms": round(statistics.median(times), 3),
        "p95_ms":    round(times[int(0.95 * ITERATIONS)], 3),
        "p99_ms":    round(times[int(0.99 * ITERATIONS)], 3),
        "throughput_per_sec": round(1000 / statistics.mean(times), 1),
    }
    print_result("POST /labels/verify (full pipeline)", api_results["verify_endpoint"])
    return api_results


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    global ITERATIONS
    parser = argparse.ArgumentParser(description="SecureLabel benchmark")
    parser.add_argument("--api", action="store_true", help="Include API latency benchmark")
    parser.add_argument("--iterations", type=int, default=ITERATIONS)
    args = parser.parse_args()

    ITERATIONS = args.iterations

    print("=" * 60)
    print("SecureLabel Performance Benchmark")
    print("=" * 60)

    # Hardware context
    hw = {
        "cpu": platform.processor(),
        "cpu_cores": psutil.cpu_count(logical=False),
        "cpu_threads": psutil.cpu_count(logical=True),
        "ram_gb": round(psutil.virtual_memory().total / (1024**3), 1),
        "os": platform.system() + " " + platform.version(),
        "python": platform.python_version(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    print(f"\nHardware: {hw['cpu']}")
    print(f"Cores: {hw['cpu_cores']}P / {hw['cpu_threads']} threads | RAM: {hw['ram_gb']}GB")
    print(f"OS: {hw['os']} | Python {hw['python']}")

    results = {
        "hardware": hw,
        "crypto": run_crypto_benchmarks(),
    }

    if args.api:
        api_results = run_api_benchmark()
        if api_results:
            results["api"] = api_results

    # Save results
    os.makedirs("logs", exist_ok=True)
    with open(RESULTS_PATH, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n{'=' * 60}")
    print(f"Results saved to {RESULTS_PATH}")
    print(f"{'=' * 60}")

    # Paper-ready summary
    r = results["crypto"]
    print("\n[Paper Summary — Crypto Layer Performance]")
    print(f"  Label generation (build_package): "
          f"{r['build_package']['mean_ms']}ms mean, "
          f"{r['build_package']['throughput_per_sec']} labels/sec")
    print(f"  Label verification (unpack_package): "
          f"{r['unpack_package']['mean_ms']}ms mean, "
          f"{r['unpack_package']['throughput_per_sec']} verifications/sec")
    print(f"  ECDSA sign: {r['ecdsa_sign']['mean_ms']}ms | "
          f"verify: {r['ecdsa_verify']['mean_ms']}ms")
    print(f"  AES-GCM encrypt: {r['aes_encrypt']['mean_ms']}ms | "
          f"decrypt: {r['aes_decrypt']['mean_ms']}ms")
    if "api" in results:
        print(f"\n[Paper Summary — Full Pipeline API Latency]")
        print(f"  POST /labels/verify (network+DB+crypto): "
              f"{results['api']['verify_endpoint']['mean_ms']}ms mean, "
              f"p95={results['api']['verify_endpoint']['p95_ms']}ms")


if __name__ == "__main__":
    main()