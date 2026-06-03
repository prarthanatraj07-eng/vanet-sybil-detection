# VANET Sybil Attack Detection — Implementation Plan

## Goal

Build a complete simulation and analysis project for detecting Sybil attacks in a VANET using Verifiable Delay Functions (VDF) and Spatial Scoring. The project spans SUMO configs, OMNeT++/Veins simulation scaffolding, and a fully runnable Python pipeline that generates data, computes VDF challenges/responses, calculates suspicion scores, classifies vehicles, evaluates metrics, and produces 10 graphs.

---

## Proposed Changes

### 1. SUMO Configuration Files

#### [NEW] [map.net.xml](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/sumo/map.net.xml)
- Road network XML with a grid/highway layout centered around RSU position (500, 500).
- Includes edges, junctions, and lanes for vehicle movement.

#### [NEW] [vehicles.rou.xml](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/sumo/vehicles.rou.xml)
- Vehicle route definitions for up to 350 vehicles with type "Car".
- Routes along the defined road network.

#### [NEW] [simulation.sumocfg](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/sumo/simulation.sumocfg)
- SUMO configuration referencing `map.net.xml` and `vehicles.rou.xml`.
- Simulation time settings.

---

### 2. OMNeT++ Simulation Files

#### [NEW] [omnetpp.ini](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/omnetpp.ini)
- OMNeT++ simulation config with parameters for vehicle count, RSU range, Fog Node settings.

#### [NEW] [vanet.ned](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/vanet.ned)
- Network description defining VehicleApp, FogNode, RSU modules and their connections.

#### [NEW] [VehicleApp.cc](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/VehicleApp.cc) / [VehicleApp.h](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/VehicleApp.h)
- C++ vehicle application logic: receives broadcast challenge, computes VDF, sends encrypted response.

#### [NEW] [FogNode.cc](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/FogNode.cc) / [FogNode.h](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/FogNode.h)
- Fog Node logic: generates VDF puzzles every 10s, receives responses, computes suspicion scores, classifies vehicles.

#### [NEW] [RSU.cc](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/RSU.cc) / [RSU.h](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/omnetpp/RSU.h)
- RSU logic: relays encrypted data between vehicles and Fog Node, broadcasts challenge parameters.

---

### 3. Veins Bridge Configuration

#### [NEW] [veins_config.xml](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/veins/veins_config.xml)
- TraCI bridge configuration connecting SUMO to OMNeT++.

---

### 4. Python Pipeline (Core — Fully Runnable Standalone)

This is the main deliverable. All modules must work standalone without SUMO/OMNeT++ installed.

#### [NEW] [data_generator.py](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/python/data_generator.py)
- Generates `vehicle_data.csv` and `vdf_data.csv` for 7 vehicle densities (50–350, step 50).
- Physics-consistent mobility model: vehicles move along lanes with realistic speeds (10–30 m/s).
- 10% random Sybil assignment per density using `random.sample()` with fresh `os.urandom` seed.
- Sybil vehicles get intentionally inconsistent positions (reported position ≠ expected from speed).
- RSA key pair generation for each entity (vehicles, RSU, Fog Node).
- VDF challenge generation every 10s with fresh nonce.
- Ground truth labels stored separately, never passed to detection modules.
- Returns `labels`, `sybil_ids`, `seed` per run.

#### [NEW] [vdf_engine.py](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/python/vdf_engine.py)
- `compute_challenge(fog_id, timestamp, nonce, vehicle_id, t)` → SHA-256 hash `x`.
- `compute_vdf(x, t, N)` → `y = x^t mod N` where `t=5`, `N=1009`.
- Measures actual computation time (`t_actual`) for each vehicle.
- Sybil vehicles: `t_actual` deviates from `t_expected` (simulated delay/speedup).
- No access to ground truth labels.

#### [NEW] [suspicion_score.py](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/python/suspicion_score.py)
- `compute_vdf_score(t_actual, t_expected)` → `min(|t_actual - t_expected| / t_expected, 1)`.
- `compute_spatial_score(pos1, pos2, speed, delta_t)` → computes `D_i`, `E_i`, `Error_i`, normalized to [0,1].
- `compute_suspicion_score(vdf_score, spatial_score)` → `0.5 * VDF_Score + 0.5 * Spatial_Score`.
- `compute_threshold(scores)` → `sum(SS) / N`.
- `classify(score, threshold)` → "Sybil" if `SS > Threshold`, else "Genuine".
- No access to ground truth labels.

#### [NEW] [metrics.py](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/python/metrics.py)
- Compares predicted labels against ground truth labels.
- Computes per-density: Detection Accuracy, Precision, Recall, F1-Score, Detection Delay, PDR, Throughput, Communication Overhead, Average Suspicion Score, Number of Detected Sybil Nodes.
- Only module that receives ground truth labels.

#### [NEW] [graphs.py](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/python/graphs.py)
- Generates 10 PNG graphs (matplotlib), all with X-axis = Vehicle Density (50–350):
  1. Detection Accuracy vs Vehicle Density
  2. Precision vs Vehicle Density
  3. Recall vs Vehicle Density
  4. F1-Score vs Vehicle Density
  5. Detection Delay vs Vehicle Density
  6. PDR vs Vehicle Density
  7. Throughput vs Vehicle Density
  8. Communication Overhead vs Vehicle Density
  9. Average Suspicion Score vs Vehicle Density
  10. Number of Detected Sybil Nodes vs Vehicle Density
- Saved to `outputs/graphs/`.

#### [NEW] [main.py](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/python/main.py)
- Entry point running full pipeline in order:
  1. Data generation (all 7 densities)
  2. VDF computation
  3. Suspicion score calculation
  4. Threshold calculation
  5. Sybil classification
  6. Metric computation
  7. Graph generation
- Saves `outputs/results.csv` with columns: `Vehicle_Density`, `Random_Seed`, `Sybil_Vehicle_IDs`, `Detection_Accuracy`, `Precision`, `Recall`, `F1_Score`, `Detection_Delay`, `PDR`, `Throughput`, `Communication_Overhead`, `Avg_Suspicion_Score`, `Detected_Sybil_Count`.
- Saves `outputs/sybil_assignment_log.json`.

---

### 5. Data Directory (Initial Placeholders)

#### [NEW] [data/](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/data/)
- Will be populated at runtime with `vehicle_data.csv` and `vdf_data.csv`.

---

### 6. Output Directory

#### [NEW] [outputs/graphs/](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/outputs/graphs/)
- All 10 graph PNGs generated here.

#### [NEW] [outputs/results.csv](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/outputs/results.csv)
- Final metrics per vehicle density + seed + Sybil IDs.

#### [NEW] [outputs/sybil_assignment_log.json](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/outputs/sybil_assignment_log.json)
- Full reproducibility record.

---

### 7. Documentation

#### [NEW] [README.md](file:///c:/Users/pooja/OneDrive/Desktop/vanet-sybil-detection/README.md)
- Project title, description, methodology, how to run SUMO/OMNeT++/Veins, how to run Python pipeline (`python main.py`), dependencies list.

---

## Key Design Decisions

### Mobility Model (Standalone Python)
- Vehicles start at random positions along a simulated road segment near RSU (500,500).
- Vehicles move in consistent directions with speeds 10–30 m/s.
- Positions update every 1 second of simulation time.
- **Genuine vehicles**: reported position matches physics-based movement.
- **Sybil vehicles**: reported position has intentional error injected (offset from true position) to create detectable spatial inconsistency.

### VDF Timing Simulation
- `t_expected` is computed as a baseline VDF computation time (measured once).
- **Genuine vehicles**: `t_actual ≈ t_expected` with small random noise.
- **Sybil vehicles**: `t_actual` deviates significantly (1.5x–3x slower or faster) to simulate pre-computation or delayed responses.

### RSA Encryption
- Uses `rsa` Python library for key generation and encrypt/decrypt.
- Key size: 512-bit (sufficient for simulation purposes, fast generation).
- All vehicle→RSU, RSU→FogNode communications are encrypted/decrypted as specified.

### Simulation Duration
- 100 seconds of simulation time per density scenario.
- VDF challenges every 10 seconds = 10 rounds per scenario.

---

## Fixed Parameters (From Spec — Not Changed)

| Parameter | Value |
|-----------|-------|
| Vehicle densities | 50, 100, 150, 200, 250, 300, 350 |
| Sybil ratio | 10% |
| Delay parameter t | 5 |
| N (modulus) | 1009 |
| Hash function | SHA-256 |
| Broadcast/Challenge interval | 10 sec |
| RSU range | 500 m |
| Vehicle range | 300 m |
| RSU position | (500, 500) |
| Threshold | Average of all suspicion scores |

---

## Verification Plan

### Automated Tests
1. **Run `python main.py`** end-to-end and verify:
   - No errors/exceptions
   - `data/vehicle_data.csv` and `data/vdf_data.csv` are generated with correct columns
   - `outputs/results.csv` has 7 rows (one per density) with all metric columns
   - `outputs/sybil_assignment_log.json` has 7 entries with correct Sybil counts
   - All 10 PNG graphs are generated in `outputs/graphs/`
2. **Reproducibility check**: Re-run with saved seed and verify identical Sybil assignment.
3. **Ground truth isolation check**: Verify that `suspicion_score.py` and `vdf_engine.py` never import or reference ground truth labels.
4. **Formula verification**: Spot-check VDF Score, Spatial Score, and Suspicion Score computations against hand-calculated values.

### Manual Verification
- Inspect generated graphs for reasonable trends (e.g., detection accuracy should be meaningful, not random).
- Verify Sybil IDs in log are non-sequential and randomly distributed.
