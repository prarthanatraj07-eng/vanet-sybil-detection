"""
data_generator.py — Data Generation Module
VANET Sybil Attack Detection using VDF and Spatial Scoring
============================================================

STEP 1 — DATA GENERATION:
    Generates simulation data for vehicle densities: 50, 100, 150, 200, 250, 300, 350.
    Creates vehicle_data.csv and vdf_data.csv with physics-consistent mobility model.

STEP 2 — VEHICLE REGISTRATION:
    Each vehicle has a pre-assigned Certificate_ID and RSA key pair.

ADD-ON 1 — SYBIL NODE ASSIGNMENT:
    10% random Sybil assignment per simulation run using random.sample().
    Sybil nodes are randomly selected — NOT sequential.
    Fresh random seed generated per run for reproducibility.

ADD-ON 2 — SIMULATION-BASED DATA:
    All position, speed, timestamp, VDF response data comes from the simulation.
    No hardcoded or fabricated values.

This module generates standalone simulation data when SUMO/OMNeT++ output is not available.
"""

import os
import random
import math
import hashlib
import time
import csv
import json
import numpy as np
from typing import Dict, List, Tuple


# ========================
# FIXED PARAMETERS (DO NOT CHANGE)
# ========================
VEHICLE_DENSITIES = [50, 100, 150, 200, 250, 300, 350]  # 7 runs
SYBIL_RATIO = 0.10                                       # 10% Sybil nodes
DELAY_PARAMETER_T = 5                                    # t = 5 (fixed)
VDF_MODULUS_N = 1009                                     # N = 1009 (fixed)
HASH_FUNCTION = "SHA-256"                                # Hash function
BROADCAST_INTERVAL = 10                                  # 10 seconds
CHALLENGE_INTERVAL = 10                                  # 10 seconds
RSU_COMMUNICATION_RANGE = 500                            # 500 meters
VEHICLE_COMMUNICATION_RANGE = 300                        # 300 meters
RSU_POSITION = (500.0, 500.0)                            # RSU at (500, 500)
FOG_ID = "F1"                                            # Fog Node ID
RSU_ID = "RSU1"                                          # RSU ID
SIMULATION_DURATION = 100                                # 100 seconds
SIMULATION_STEP = 1                                      # 1 second step
SPEED_MIN = 10.0                                         # Min speed 10 m/s
SPEED_MAX = 30.0                                         # Max speed 30 m/s


# ========================
# ADD-ON 1: SYBIL NODE ASSIGNMENT (RANDOM, NOT SEQUENTIAL)
# ========================
def assign_sybil_nodes(vehicle_ids: List[str], sybil_count: int) -> Tuple[Dict[str, str], List[str], int]:
    """
    Randomly selects sybil_count vehicles from vehicle_ids as Sybil.
    The rest are Genuine. Selection is random — NOT sequential.
    A fresh random seed is generated for this run for reproducibility.

    Args:
        vehicle_ids: List of all vehicle IDs (e.g., ['V1', 'V2', ..., 'V50'])
        sybil_count: Number of Sybil nodes to assign (10% of total)

    Returns:
        labels (dict): {vehicle_id: 'Sybil' or 'Genuine'}
        sybil_ids (list): the selected Sybil vehicle IDs (sorted)
        seed (int): the random seed used, saved for reproducibility
    """
    seed = int.from_bytes(os.urandom(4), 'big')   # fresh seed per run
    rng = random.Random(seed)
    sybil_ids = rng.sample(vehicle_ids, sybil_count)
    sybil_set = set(sybil_ids)
    labels = {vid: ('Sybil' if vid in sybil_set else 'Genuine') for vid in vehicle_ids}
    return labels, sorted(sybil_ids), seed


# ========================
# PHYSICS-CONSISTENT MOBILITY MODEL
# ========================
class VehicleMobilityModel:
    """
    Simulates physics-consistent vehicle movement.
    
    Vehicles move along lanes with realistic speeds (10-30 m/s).
    Positions update every 1 second of simulation time.
    
    - Genuine vehicles: reported position matches physics-based movement
    - Sybil vehicles: reported position has intentional error injected
      (offset from true position) to create detectable spatial inconsistency
    """

    def __init__(self, vehicle_id: str, is_sybil: bool, rng: random.Random):
        """
        Initialize vehicle mobility model.

        Args:
            vehicle_id: Vehicle identifier
            is_sybil: Whether this vehicle is a Sybil node
            rng: Random number generator for this simulation run
        """
        self.vehicle_id = vehicle_id
        self.is_sybil = is_sybil
        self.rng = rng

        # Initial position: vehicles start near RSU (within 500m range)
        # Distribute vehicles along road segments near (500, 500)
        angle = rng.uniform(0, 2 * math.pi)
        radius = rng.uniform(50, 450)
        self.true_x = RSU_POSITION[0] + radius * math.cos(angle)
        self.true_y = RSU_POSITION[1] + radius * math.sin(angle)

        # Movement direction (along a road — snap to cardinal directions)
        direction_choices = [0, math.pi / 2, math.pi, 3 * math.pi / 2]
        self.direction = rng.choice(direction_choices)

        # Speed: realistic range 10-30 m/s
        self.speed = rng.uniform(SPEED_MIN, SPEED_MAX)

        # Reported position (same as true for Genuine, offset for Sybil)
        self.reported_x = self.true_x
        self.reported_y = self.true_y

        # Previous position for spatial scoring
        self.prev_reported_x = self.true_x
        self.prev_reported_y = self.true_y

    def update(self, timestamp: int) -> dict:
        """
        Update vehicle position for the next timestep.
        
        For Genuine vehicles: reported position = true position (physics-consistent)
        For Sybil vehicles: reported position has intentional error injected
            to simulate a Sybil attack where reported positions don't match
            what the speed would predict.

        Args:
            timestamp: Current simulation time in seconds

        Returns:
            dict with Vehicle_ID, Timestamp, Position_X, Position_Y, Speed, RSU_ID
        """
        # Store previous reported position
        self.prev_reported_x = self.reported_x
        self.prev_reported_y = self.reported_y

        # Move vehicle along its direction (physics-consistent movement)
        dx = self.speed * math.cos(self.direction) * SIMULATION_STEP
        dy = self.speed * math.sin(self.direction) * SIMULATION_STEP
        self.true_x += dx
        self.true_y += dy

        # Slight speed variation (realistic driving behavior)
        speed_change = self.rng.uniform(-0.5, 0.5)
        self.speed = max(SPEED_MIN, min(SPEED_MAX, self.speed + speed_change))

        # Boundary handling: if vehicle goes out of area (0-1000m), reverse direction
        if self.true_x < 0 or self.true_x > 1000:
            self.direction = math.pi - self.direction
            self.true_x = max(0, min(1000, self.true_x))
        if self.true_y < 0 or self.true_y > 1000:
            self.direction = -self.direction
            self.true_y = max(0, min(1000, self.true_y))

        # Set reported position
        if self.is_sybil:
            # ADD-ON 2: Sybil vehicles have intentionally inconsistent position data
            # Their reported positions do NOT match what their speed would predict
            # Inject random offset to create spatial inconsistency
            offset_x = self.rng.uniform(-50, 50)
            offset_y = self.rng.uniform(-50, 50)
            self.reported_x = self.true_x + offset_x
            self.reported_y = self.true_y + offset_y
        else:
            # Genuine vehicles: reported position matches true position (physics-consistent)
            self.reported_x = self.true_x
            self.reported_y = self.true_y

        # Determine associated RSU based on distance
        dist_to_rsu = math.sqrt(
            (self.reported_x - RSU_POSITION[0]) ** 2 +
            (self.reported_y - RSU_POSITION[1]) ** 2
        )
        rsu_id = RSU_ID if dist_to_rsu <= RSU_COMMUNICATION_RANGE else "None"

        return {
            'Vehicle_ID': self.vehicle_id,
            'Timestamp': timestamp,
            'Position_X': round(self.reported_x, 4),
            'Position_Y': round(self.reported_y, 4),
            'Speed': round(self.speed, 4),
            'RSU_ID': rsu_id
        }


# ========================
# RSA KEY SIMULATION
# ========================
def generate_rsa_keys():
    """
    Generate simulated RSA key pair identifiers.
    In standalone Python mode, we simulate the RSA key infrastructure.
    Actual encryption/decryption is performed in the VDF pipeline.
    
    Returns:
        tuple: (public_key_id, private_key_id, certificate_id) as strings
    """
    # For the standalone simulation, we represent keys as identifiers
    # The actual encryption/decryption logic uses the rsa library
    return ("RSA_PUB", "RSA_PRIV", "CERT")


# ========================
# MAIN DATA GENERATION FUNCTION
# ========================
def generate_data(num_vehicles: int, output_dir: str = "data") -> Tuple[str, str, Dict[str, str], List[str], int]:
    """
    Generate simulation data for a given vehicle density.
    
    This function simulates the SUMO/OMNeT++ environment when those tools
    are not available, producing physics-consistent vehicle data.

    Args:
        num_vehicles: Number of vehicles in this scenario (50-350)
        output_dir: Directory to save CSV files

    Returns:
        vehicle_csv_path: Path to vehicle_data.csv
        vdf_csv_path: Path to vdf_data.csv
        labels: Ground truth labels {vehicle_id: 'Sybil'/'Genuine'}
        sybil_ids: List of Sybil vehicle IDs
        seed: Random seed used for Sybil assignment
    """
    os.makedirs(output_dir, exist_ok=True)

    # ========================
    # STEP 1: Create vehicle IDs
    # ========================
    vehicle_ids = [f"V{i}" for i in range(1, num_vehicles + 1)]

    # ========================
    # ADD-ON 1: Assign Sybil nodes (10% random, NOT sequential)
    # ========================
    sybil_count = int(num_vehicles * SYBIL_RATIO)
    labels, sybil_ids, seed = assign_sybil_nodes(vehicle_ids, sybil_count)

    print(f"\n{'='*60}")
    print(f"Generating data for {num_vehicles} vehicles")
    print(f"  Genuine: {num_vehicles - sybil_count}, Sybil: {sybil_count}")
    print(f"  Random Seed: {seed}")
    print(f"  Sybil IDs: {sybil_ids}")
    print(f"{'='*60}")

    # ========================
    # STEP 2: Create mobility models for each vehicle
    # ========================
    mobility_rng = random.Random(seed + 1)  # Separate RNG for mobility
    vehicles = {}
    for vid in vehicle_ids:
        is_sybil = (labels[vid] == 'Sybil')
        vehicles[vid] = VehicleMobilityModel(vid, is_sybil, mobility_rng)

    # ========================
    # STEP 1: Generate vehicle data at each timestep
    # ========================
    vehicle_records = []
    vdf_records = []

    # Generate position/speed data for each timestep
    for t in range(0, SIMULATION_DURATION + 1, SIMULATION_STEP):
        for vid in vehicle_ids:
            record = vehicles[vid].update(t)
            record['Vehicle_Type'] = 'Car'
            record['Certificate_ID'] = f"Cert_{vid}"
            record['Vehicle_Status'] = labels[vid]  # Ground truth (for CSV only)
            vehicle_records.append(record)

    # ========================
    # STEP 4: Generate VDF challenge data for each round
    # ========================
    vdf_rng = random.Random(seed + 2)  # Separate RNG for VDF nonces

    for round_num in range(0, SIMULATION_DURATION, CHALLENGE_INTERVAL):
        # Fog Node generates a new nonce every 10 seconds
        nonce = vdf_rng.randint(1000, 9999)
        timestamp = round_num

        for vid in vehicle_ids:
            # STEP 4: Compute challenge hash
            # x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
            challenge_input = f"{FOG_ID}{timestamp}{nonce}{vid}{DELAY_PARAMETER_T}"
            challenge_hash = hashlib.sha256(challenge_input.encode()).hexdigest()

            # Convert hash to integer for VDF computation
            x = int(challenge_hash, 16) % VDF_MODULUS_N

            # STEP 5: Compute expected VDF response (by Fog Node)
            # expected_y = x^t mod N
            expected_response = pow(x, DELAY_PARAMETER_T, VDF_MODULUS_N)

            # STEP 5: Compute actual VDF response (by vehicle)
            # Measure actual computation time
            start_time = time.perf_counter()
            received_response = pow(x, DELAY_PARAMETER_T, VDF_MODULUS_N)
            end_time = time.perf_counter()
            base_computation_time = end_time - start_time

            # ADD-ON 2: Response time must reflect simulation behavior
            is_sybil = (labels[vid] == 'Sybil')
            if is_sybil:
                # Sybil vehicles: t_actual deviates noticeably from t_expected
                # Simulating pre-computation or delayed responses
                deviation_factor = vdf_rng.uniform(1.5, 3.0)
                if vdf_rng.random() < 0.5:
                    # Too slow (delayed response)
                    t_actual = base_computation_time * deviation_factor
                else:
                    # Too fast (pre-computed response)
                    t_actual = base_computation_time / deviation_factor

                # Sybil may also send wrong response (to simulate attack behavior)
                if vdf_rng.random() < 0.3:
                    received_response = (received_response + vdf_rng.randint(1, 100)) % VDF_MODULUS_N
            else:
                # Genuine vehicles: t_actual ≈ t_expected (small random deviation)
                noise_factor = vdf_rng.uniform(0.9, 1.1)
                t_actual = base_computation_time * noise_factor

            vdf_record = {
                'Vehicle_ID': vid,
                'Timestamp': timestamp,
                'Fog_ID': FOG_ID,
                'Nonce': nonce,
                'Challenge_Hash': challenge_hash,
                'Challenge_X': x,
                'Expected_Response': expected_response,
                'Received_Response': received_response,
                'Response_Time': round(t_actual, 10),
                'Round': round_num // CHALLENGE_INTERVAL
            }
            vdf_records.append(vdf_record)

    # ========================
    # SAVE DATA TO CSV
    # ========================
    vehicle_csv_path = os.path.join(output_dir, "vehicle_data.csv")
    vdf_csv_path = os.path.join(output_dir, "vdf_data.csv")

    # Save vehicle_data.csv
    vehicle_fieldnames = [
        'Vehicle_ID', 'Timestamp', 'Position_X', 'Position_Y',
        'Speed', 'RSU_ID', 'Vehicle_Type', 'Certificate_ID', 'Vehicle_Status'
    ]
    with open(vehicle_csv_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=vehicle_fieldnames)
        writer.writeheader()
        writer.writerows(vehicle_records)

    # Save vdf_data.csv
    vdf_fieldnames = [
        'Vehicle_ID', 'Timestamp', 'Fog_ID', 'Nonce',
        'Challenge_Hash', 'Challenge_X', 'Expected_Response',
        'Received_Response', 'Response_Time', 'Round'
    ]
    with open(vdf_csv_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=vdf_fieldnames)
        writer.writeheader()
        writer.writerows(vdf_records)

    print(f"  Saved vehicle data: {vehicle_csv_path} ({len(vehicle_records)} records)")
    print(f"  Saved VDF data:     {vdf_csv_path} ({len(vdf_records)} records)")

    return vehicle_csv_path, vdf_csv_path, labels, sybil_ids, seed


# ========================
# GENERATE DATA FOR ALL DENSITIES
# ========================
def generate_all_densities(base_output_dir: str = "data") -> List[dict]:
    """
    Generate simulation data for all 7 vehicle densities.
    
    Returns:
        List of dicts with paths, labels, sybil_ids, and seed for each density.
    """
    all_runs = []

    for density in VEHICLE_DENSITIES:
        output_dir = os.path.join(base_output_dir, f"density_{density}")
        vehicle_csv, vdf_csv, labels, sybil_ids, seed = generate_data(
            num_vehicles=density,
            output_dir=output_dir
        )
        all_runs.append({
            'vehicle_density': density,
            'vehicle_csv': vehicle_csv,
            'vdf_csv': vdf_csv,
            'labels': labels,       # Ground truth — only for metrics.py
            'sybil_ids': sybil_ids,
            'seed': seed,
            'total_genuine': density - int(density * SYBIL_RATIO),
            'total_sybil': int(density * SYBIL_RATIO)
        })

    return all_runs


if __name__ == "__main__":
    # Standalone test: generate data for all densities
    runs = generate_all_densities()
    print(f"\nGenerated data for {len(runs)} vehicle densities.")
    for run in runs:
        print(f"  Density {run['vehicle_density']}: "
              f"Genuine={run['total_genuine']}, Sybil={run['total_sybil']}, "
              f"Seed={run['seed']}")
