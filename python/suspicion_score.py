"""
suspicion_score.py — Suspicion Score Computation Module
VANET Sybil Attack Detection using VDF and Spatial Scoring
============================================================

STEP 6 — SUSPICION SCORE CALCULATION:
    All calculations take place in the Fog Node.
    
    Suspicion Score = 0.5 * VDF_Score + 0.5 * Spatial_Score
    
    VDF_Score = min( |t_actual - t_expected| / t_expected , 1 )
    
    Spatial Score:
        Step 1: D_i = sqrt((x1-x2)^2 + (y1-y2)^2)   — actual distance
        Step 2: E_i = Speed_i × Δt                     — expected distance
        Step 3: Error_i = |D_i - E_i| / E_i            — movement error
        Step 4: Spatial_Score = min(Error_i, 1)         — normalized [0,1]

STEP 7 — THRESHOLD CALCULATION:
    Threshold = sum(SS) / N
    
STEP 8 — CLASSIFICATION:
    SS > Threshold → Sybil
    SS <= Threshold → Genuine

CRITICAL: This module has NO access to ground truth labels.
Classification is based SOLELY on computed VDF and Spatial scores.
"""

import math
import pandas as pd
import numpy as np
from typing import Dict, List, Tuple


# ========================
# FIXED PARAMETERS (DO NOT CHANGE)
# ========================
VDF_SCORE_WEIGHT = 0.5
SPATIAL_SCORE_WEIGHT = 0.5


# ========================
# STEP 6: VDF SCORE COMPUTATION
# ========================
def compute_vdf_score(t_actual: float, t_expected: float) -> float:
    """
    Compute VDF Score for a vehicle.
    
    STEP 6 — VDF Score Formula:
        VDF_Score = min( |t_actual - t_expected| / t_expected , 1 )
    
    - t_actual:   Time taken by the vehicle to solve the puzzle
    - t_expected:  Time within which fog node expects the vehicle to solve
    
    For Genuine vehicles: t_actual ≈ t_expected → VDF_Score ≈ 0 (low score = good)
    For Sybil vehicles:   t_actual deviates → VDF_Score → higher (high score = suspicious)
    
    Parameters:
        t_actual:   Actual computation time (from simulation)
        t_expected: Expected computation time (baseline)
    
    Returns:
        VDF Score normalized between 0 and 1
    """
    if t_expected <= 0:
        return 1.0

    vdf_score = abs(t_actual - t_expected) / t_expected
    return min(vdf_score, 1.0)


# ========================
# STEP 6: SPATIAL SCORE COMPUTATION
# ========================
def compute_actual_distance(x1: float, y1: float, x2: float, y2: float) -> float:
    """
    Step 1 — Calculate actual distance travelled.
    
    D_i = sqrt( (x1 - x2)^2 + (y1 - y2)^2 )
    
    Parameters:
        (x1, y1): Position of vehicle at time t1
        (x2, y2): Position of vehicle at time t2
    
    Returns:
        D_i: Euclidean distance between two positions
    """
    return math.sqrt((x1 - x2) ** 2 + (y1 - y2) ** 2)


def compute_expected_distance(speed: float, delta_t: float) -> float:
    """
    Step 2 — Calculate expected distance using SUMO speed.
    
    E_i = Speed_i × Δt
    
    Parameters:
        speed:   Current speed of the vehicle from SUMO environment (m/s)
        delta_t: Time difference between two recorded positions (seconds)
    
    Returns:
        E_i: Expected distance based on speed and time
    """
    return speed * delta_t


def compute_movement_error(D_i: float, E_i: float) -> float:
    """
    Step 3 — Compute Movement Error.
    
    Error_i = |D_i - E_i| / E_i
    
    Parameters:
        D_i: Actual distance travelled
        E_i: Expected distance based on speed
    
    Returns:
        Error_i: Movement error (unnormalized)
    """
    if E_i <= 0:
        return 0.0
    return abs(D_i - E_i) / E_i


def compute_spatial_score(x1: float, y1: float, x2: float, y2: float,
                          speed: float, delta_t: float) -> float:
    """
    Compute complete Spatial Score for a vehicle.
    
    STEP 6 — Spatial Score (4 sub-steps):
        Step 1: D_i = sqrt((x1-x2)^2 + (y1-y2)^2)    — actual distance
        Step 2: E_i = Speed_i × Δt                      — expected distance
        Step 3: Error_i = |D_i - E_i| / E_i             — movement error
        Step 4: Spatial_Score = min(Error_i, 1)          — normalized [0,1]
    
    For Genuine vehicles: D_i ≈ E_i → Spatial_Score ≈ 0 (consistent movement)
    For Sybil vehicles:   D_i ≠ E_i → Spatial_Score → higher (inconsistent positions)
    
    Parameters:
        (x1, y1): Position at time t1 (previous)
        (x2, y2): Position at time t2 (current)
        speed:    Vehicle speed (m/s)
        delta_t:  Time difference (seconds)
    
    Returns:
        Spatial Score normalized between 0 and 1
    """
    # Step 1: Actual distance
    D_i = compute_actual_distance(x1, y1, x2, y2)

    # Step 2: Expected distance
    E_i = compute_expected_distance(speed, delta_t)

    # Step 3: Movement error
    error_i = compute_movement_error(D_i, E_i)

    # Step 4: Normalize
    spatial_score = min(error_i, 1.0)

    return spatial_score


# ========================
# STEP 6: COMBINED SUSPICION SCORE
# ========================
def compute_suspicion_score(vdf_score: float, spatial_score: float) -> float:
    """
    Compute combined Suspicion Score for a vehicle.
    
    STEP 6 — Suspicion Score Formula:
        Suspicion Score = 0.5 * VDF_Score + 0.5 * Spatial_Score
    
    Parameters:
        vdf_score:     VDF Score (0 to 1)
        spatial_score: Spatial Score (0 to 1)
    
    Returns:
        Suspicion Score (0 to 1)
    """
    return VDF_SCORE_WEIGHT * vdf_score + SPATIAL_SCORE_WEIGHT * spatial_score


# ========================
# STEP 7: THRESHOLD CALCULATION
# ========================
def compute_threshold(suspicion_scores: List[float]) -> float:
    """
    Compute threshold from all suspicion scores.
    
    STEP 7 — Threshold Formula:
        Threshold = sum(SS) / N
    
    Where:
        SS = suspicion scores of all vehicles
        N  = number of vehicles
    
    All suspicion scores are calculated and stored in the Fog Node.
    
    Parameters:
        suspicion_scores: List of all suspicion scores
    
    Returns:
        Threshold value (average of all scores)
    """
    if not suspicion_scores:
        return 0.0
    return sum(suspicion_scores) / len(suspicion_scores)


# ========================
# STEP 8: CLASSIFICATION
# ========================
def classify_vehicle(suspicion_score: float, threshold: float) -> str:
    """
    Classify a vehicle as Sybil or Genuine based on its suspicion score.
    
    STEP 8 — Classification Rule:
        If Suspicion Score > Threshold → Vehicle is classified as Sybil node
        If Suspicion Score <= Threshold → Vehicle is classified as Genuine node
    
    CRITICAL: This classification is based SOLELY on computed values.
    The Fog Node has NO access to ground truth labels.
    
    Parameters:
        suspicion_score: Vehicle's computed suspicion score
        threshold:       Average of all suspicion scores
    
    Returns:
        'Sybil' or 'Genuine'
    """
    if suspicion_score > threshold:
        return 'Sybil'
    else:
        return 'Genuine'


# ========================
# MAIN PROCESSING FUNCTION
# ========================
def process_suspicion_scores(vehicle_csv_path: str, vdf_processed_df: pd.DataFrame) -> pd.DataFrame:
    """
    Process all vehicles and compute suspicion scores, threshold, and classifications.
    
    This implements Steps 6, 7, and 8 of the methodology.
    
    IMPORTANT: This function does NOT receive or use ground truth labels.
    It classifies vehicles purely based on VDF and Spatial score computations.
    
    Parameters:
        vehicle_csv_path:   Path to vehicle_data.csv
        vdf_processed_df:   DataFrame from vdf_engine.process_vdf_data()
    
    Returns:
        DataFrame with per-vehicle results:
        - Vehicle_ID, VDF_Score, Spatial_Score, Suspicion_Score
        - Threshold, Predicted_Label
    """
    # Read vehicle position/speed data
    vehicle_df = pd.read_csv(vehicle_csv_path)

    # Get unique vehicle IDs
    vehicle_ids = vehicle_df['Vehicle_ID'].unique()

    # Get t_expected from VDF data
    t_expected = vdf_processed_df['t_expected'].iloc[0] if len(vdf_processed_df) > 0 else 1e-6

    results = []

    for vid in vehicle_ids:
        # ========================
        # STEP 6: VDF Score
        # ========================
        # Get VDF data for this vehicle (average across all rounds)
        vid_vdf = vdf_processed_df[vdf_processed_df['Vehicle_ID'] == vid]

        if len(vid_vdf) > 0:
            # Average response time across all rounds
            avg_t_actual = vid_vdf['Response_Time'].mean()
            vdf_score = compute_vdf_score(avg_t_actual, t_expected)
        else:
            vdf_score = 0.0

        # ========================
        # STEP 6: Spatial Score
        # ========================
        # Get position data for this vehicle (sorted by timestamp)
        vid_positions = vehicle_df[vehicle_df['Vehicle_ID'] == vid].sort_values('Timestamp')

        spatial_scores = []
        for i in range(1, len(vid_positions)):
            row_prev = vid_positions.iloc[i - 1]
            row_curr = vid_positions.iloc[i]

            x1 = float(row_prev['Position_X'])
            y1 = float(row_prev['Position_Y'])
            x2 = float(row_curr['Position_X'])
            y2 = float(row_curr['Position_Y'])
            speed = float(row_curr['Speed'])
            delta_t = float(row_curr['Timestamp'] - row_prev['Timestamp'])

            if delta_t > 0 and speed > 0:
                ss = compute_spatial_score(x1, y1, x2, y2, speed, delta_t)
                spatial_scores.append(ss)

        # Average spatial score across all timesteps
        avg_spatial_score = np.mean(spatial_scores) if spatial_scores else 0.0

        # ========================
        # STEP 6: Combined Suspicion Score
        # ========================
        suspicion_score = compute_suspicion_score(vdf_score, avg_spatial_score)

        results.append({
            'Vehicle_ID': vid,
            'VDF_Score': round(vdf_score, 6),
            'Spatial_Score': round(avg_spatial_score, 6),
            'Suspicion_Score': round(suspicion_score, 6)
        })

    results_df = pd.DataFrame(results)

    # ========================
    # STEP 7: Compute Threshold
    # ========================
    all_scores = results_df['Suspicion_Score'].tolist()
    threshold = compute_threshold(all_scores)

    print(f"  Threshold (average SS): {threshold:.6f}")

    # ========================
    # STEP 8: Classify Vehicles
    # ========================
    results_df['Threshold'] = round(threshold, 6)
    results_df['Predicted_Label'] = results_df['Suspicion_Score'].apply(
        lambda ss: classify_vehicle(ss, threshold)
    )

    # Count predictions
    pred_sybil = (results_df['Predicted_Label'] == 'Sybil').sum()
    pred_genuine = (results_df['Predicted_Label'] == 'Genuine').sum()
    print(f"  Predicted: {pred_sybil} Sybil, {pred_genuine} Genuine")

    return results_df


if __name__ == "__main__":
    # Standalone test
    print("Suspicion Score Module — Standalone Test")
    print()

    # Test VDF Score
    print("VDF Score Tests:")
    print(f"  t_actual=0.001, t_expected=0.001 → VDF_Score = {compute_vdf_score(0.001, 0.001):.4f}")
    print(f"  t_actual=0.002, t_expected=0.001 → VDF_Score = {compute_vdf_score(0.002, 0.001):.4f}")
    print(f"  t_actual=0.005, t_expected=0.001 → VDF_Score = {compute_vdf_score(0.005, 0.001):.4f}")

    # Test Spatial Score
    print("\nSpatial Score Tests:")
    print(f"  D=(0,0)→(10,0), speed=10, dt=1 → Spatial = {compute_spatial_score(0, 0, 10, 0, 10, 1):.4f}")
    print(f"  D=(0,0)→(20,0), speed=10, dt=1 → Spatial = {compute_spatial_score(0, 0, 20, 0, 10, 1):.4f}")
    print(f"  D=(0,0)→(50,50), speed=10, dt=1 → Spatial = {compute_spatial_score(0, 0, 50, 50, 10, 1):.4f}")

    # Test Suspicion Score
    print("\nSuspicion Score Tests:")
    print(f"  VDF=0.1, Spatial=0.1 → SS = {compute_suspicion_score(0.1, 0.1):.4f}")
    print(f"  VDF=0.8, Spatial=0.9 → SS = {compute_suspicion_score(0.8, 0.9):.4f}")

    # Test Threshold and Classification
    scores = [0.1, 0.15, 0.12, 0.8, 0.85]
    threshold = compute_threshold(scores)
    print(f"\nThreshold Test:")
    print(f"  Scores: {scores}")
    print(f"  Threshold: {threshold:.4f}")
    for s in scores:
        print(f"  SS={s:.2f} → {classify_vehicle(s, threshold)}")
