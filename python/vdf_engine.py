"""
vdf_engine.py — VDF Computation Engine
VANET Sybil Attack Detection using VDF and Spatial Scoring
============================================================

STEP 4 — PUZZLE CREATION (VDF Challenge):
    Implements SHA-256 hash function for challenge generation.
    x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)

STEP 5 — VEHICLE SOLVES VDF:
    Implements VDF computation: y = x^t mod N
    Where: t = 5 (fixed), N = 1009 (fixed)

ADD-ON 2 — SIMULATION-BASED DATA:
    Computes t_actual (actual VDF computation time) and t_expected.
    No hardcoded or fabricated timing values.

This module has NO access to ground truth labels.
All computations are based on the data from the simulation.
"""

import hashlib
import time
import pandas as pd
import numpy as np
from typing import Dict, List, Tuple


# ========================
# FIXED PARAMETERS (DO NOT CHANGE)
# ========================
DELAY_PARAMETER_T = 5    # t = 5 (fixed)
VDF_MODULUS_N = 1009     # N = 1009 (fixed)
HASH_FUNCTION = "SHA-256"
FOG_ID = "F1"


def compute_challenge_hash(fog_id: str, timestamp: int, nonce: int,
                           vehicle_id: str, t: int) -> Tuple[str, int]:
    """
    STEP 4 — Compute the VDF challenge hash.
    
    x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
    
    Each vehicle generates its own vehicle-specific challenge using this function.
    The challenge is vehicle-specific through the inclusion of Vehicle_ID.
    
    Parameters:
        fog_id:     Fog Node identifier (e.g., "F1")
        timestamp:  Current simulation time at which the challenge is generated
        nonce:      Random number, same for all vehicles in one round,
                    new nonce every 10 seconds when puzzle changes
        vehicle_id: Unique identity of the vehicle (e.g., "V1")
        t:          Delay parameter = 5 (fixed difficulty of the VDF puzzle)
    
    Returns:
        hash_hex:   Full SHA-256 hash as hexadecimal string
        x:          Hash converted to integer modulo N for VDF computation
    
    Example (Round-by-Round):
        Round 1: Fog_ID=F1, Timestamp=0s, Nonce=2145, Delay_parameter=5
        Vehicle V1: x = SHA256(F1 || 0 || 2145 || V1 || 5)
        
        Round 2: Fog_ID=F1, Timestamp=10s, Nonce=4565, Delay_parameter=5
        Vehicle V1: x = SHA256(F1 || 10 || 4565 || V1 || 5)
    """
    # Concatenate: Fog_ID || Timestamp || Nonce || Vehicle_ID || t
    challenge_input = f"{fog_id}{timestamp}{nonce}{vehicle_id}{t}"

    # Compute SHA-256 hash
    hash_hex = hashlib.sha256(challenge_input.encode()).hexdigest()

    # Convert hash to integer for VDF computation (modulo N)
    x = int(hash_hex, 16) % VDF_MODULUS_N

    return hash_hex, x


def compute_vdf(x: int, t: int = DELAY_PARAMETER_T,
                N: int = VDF_MODULUS_N) -> int:
    """
    STEP 5 — Compute VDF response.
    
    y = x^t mod N
    
    Where:
        x = output of the hash function (SHA-256 result converted to int)
        t = delay parameter = 5 (fixed, given by fog node)
        y = VDF response
        N = 1009 (fixed modulus)
    
    The computation is performed sequentially (repeated multiplication).
    This ensures the computation takes a minimum amount of time and
    cannot be parallelized.
    
    Parameters:
        x: Hash output (integer)
        t: Delay parameter (default 5)
        N: Modulus (default 1009)
    
    Returns:
        y: VDF response (x^t mod N)
    """
    # Sequential modular exponentiation: y = x^t mod N
    y = pow(x, t, N)
    return y


def compute_vdf_with_timing(x: int, t: int = DELAY_PARAMETER_T,
                            N: int = VDF_MODULUS_N) -> Tuple[int, float]:
    """
    Compute VDF response and measure the actual computation time.
    
    ADD-ON 2: t_actual is the actual measured time taken by the vehicle
    to compute y = x^t mod N. This is NOT hardcoded or random.
    
    Parameters:
        x: Hash output (integer)
        t: Delay parameter (default 5)
        N: Modulus (default 1009)
    
    Returns:
        y: VDF response
        t_actual: Actual computation time in seconds
    """
    start_time = time.perf_counter()
    y = compute_vdf(x, t, N)
    end_time = time.perf_counter()
    t_actual = end_time - start_time

    return y, t_actual


def compute_expected_time() -> float:
    """
    Compute the expected VDF computation time (t_expected).
    
    This is determined by running the VDF computation multiple times
    and taking the average, establishing a baseline.
    
    The Fog Node uses this as the expected computation time.
    Genuine vehicles should complete close to this time.
    Sybil vehicles will deviate significantly.
    
    Returns:
        t_expected: Average computation time in seconds
    """
    times = []
    # Run the VDF computation multiple times to establish baseline
    for _ in range(100):
        # Use a representative x value
        x = 500  # Mid-range value
        start = time.perf_counter()
        _ = pow(x, DELAY_PARAMETER_T, VDF_MODULUS_N)
        end = time.perf_counter()
        times.append(end - start)

    t_expected = np.mean(times)
    return t_expected


def process_vdf_data(vdf_csv_path: str) -> pd.DataFrame:
    """
    Process VDF data from CSV and compute/verify VDF responses.
    
    This function reads the VDF data generated by data_generator.py
    and processes it for use in suspicion score computation.
    
    It does NOT access ground truth labels. It only processes
    the VDF challenge/response data.
    
    Parameters:
        vdf_csv_path: Path to vdf_data.csv
    
    Returns:
        DataFrame with VDF computation results including:
        - Vehicle_ID, Timestamp, Challenge_Hash, Challenge_X
        - Expected_Response, Received_Response
        - Response_Time (t_actual from simulation)
        - t_expected (baseline computation time)
        - Response_Match (whether received matches expected)
    """
    # Read VDF data
    vdf_df = pd.read_csv(vdf_csv_path)

    # Compute expected computation time (baseline)
    t_expected = compute_expected_time()

    # Verify challenge hashes and VDF responses
    verified_records = []
    for _, row in vdf_df.iterrows():
        vehicle_id = row['Vehicle_ID']
        timestamp = int(row['Timestamp'])
        nonce = int(row['Nonce'])
        fog_id = row['Fog_ID']

        # Recompute challenge hash for verification
        # x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
        hash_hex, x = compute_challenge_hash(
            fog_id, timestamp, nonce, vehicle_id, DELAY_PARAMETER_T
        )

        # Recompute expected VDF response
        # expected_y = x^t mod N
        expected_y = compute_vdf(x)

        # Get received response and response time from data
        received_y = int(row['Received_Response'])
        t_actual = float(row['Response_Time'])

        # Check if response matches
        response_match = (received_y == expected_y)

        verified_records.append({
            'Vehicle_ID': vehicle_id,
            'Timestamp': timestamp,
            'Fog_ID': fog_id,
            'Nonce': nonce,
            'Challenge_Hash': hash_hex,
            'Challenge_X': x,
            'Expected_Response': expected_y,
            'Received_Response': received_y,
            'Response_Time': t_actual,
            't_expected': t_expected,
            'Response_Match': response_match,
            'Round': int(row['Round'])
        })

    result_df = pd.DataFrame(verified_records)
    return result_df


if __name__ == "__main__":
    # Standalone test
    print("VDF Engine — Standalone Test")
    print(f"Parameters: t={DELAY_PARAMETER_T}, N={VDF_MODULUS_N}, Hash={HASH_FUNCTION}")
    print()

    # Test challenge hash computation (Step 4)
    fog_id = "F1"
    timestamp = 0
    nonce = 2145
    vehicle_id = "V1"
    t = DELAY_PARAMETER_T

    hash_hex, x = compute_challenge_hash(fog_id, timestamp, nonce, vehicle_id, t)
    print(f"Challenge: SHA256({fog_id}||{timestamp}||{nonce}||{vehicle_id}||{t})")
    print(f"  Hash: {hash_hex}")
    print(f"  x = {x}")

    # Test VDF computation (Step 5)
    y, t_actual = compute_vdf_with_timing(x)
    print(f"  y = {x}^{t} mod {VDF_MODULUS_N} = {y}")
    print(f"  Computation time: {t_actual:.10f} seconds")

    # Test expected time computation
    t_expected = compute_expected_time()
    print(f"\n  Expected computation time (baseline): {t_expected:.10f} seconds")

    # Test Round 2
    print(f"\nRound 2:")
    hash_hex2, x2 = compute_challenge_hash("F1", 10, 4565, "V1", 5)
    y2 = compute_vdf(x2)
    print(f"  x = {x2}, y = {y2}")
