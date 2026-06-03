# VANET Sybil Attack Detection using VDF and Spatial Scoring

This project implements a complete simulation and analysis system for detecting Sybil attacks in Vehicular Ad-Hoc Networks (VANETs). The detection framework leverages **Verifiable Delay Functions (VDF)** to verify vehicle computation latency and **Spatial Scoring** to verify physical mobility consistency.

The project is structured in two major parts:
1. **OMNeT++ / Veins / SUMO Simulation Scaffolding**: C++ application modules and configuration files for network and road traffic simulation.
2. **Standalone Python Pipeline**: A fully runnable, modular Python pipeline that simulates vehicle mobility, generates cryptographic parameters, calculates suspicion scores, classifies vehicles, evaluates metrics, and plots evaluation graphs.

---

## Directory Structure

```directory
vanet-sybil-detection/
├── README.md                 # Project documentation
├── implementation_plan.md    # Detail design and plan
├── sumo/                     # SUMO Traffic Simulation
│   ├── map.net.xml           # 5x5 road network layout centered at (500, 500)
│   ├── vehicles.rou.xml      # Route and type definitions for up to 350 vehicles
│   └── simulation.sumocfg    # SUMO configuration file
├── veins/                    # Veins Bridge Configuration
│   └── veins_config.xml      # TraCI config mapping SUMO to OMNeT++
├── omnetpp/                  # OMNeT++ Network Simulation
│   ├── omnetpp.ini           # Simulation parameters and configs per density
│   ├── vanet.ned             # Network description topology
│   ├── VehicleApp.h/.cc      # Vehicle application logic (RSA encryption, VDF solution)
│   ├── RSU.h/.cc             # RSU relay/broadcast logic
│   └── FogNode.h/.cc         # Fog Node logic (puzzles generation, scoring, classification)
└── python/                   # Core Python Pipeline (Standalone)
    ├── data_generator.py     # Physics-consistent mobility and challenge simulator
    ├── vdf_engine.py         # SHA-256 challenge hash & modular squaring engine
    ├── suspicion_score.py    # VDF discrepancy & spatial consistency scorer
    ├── metrics.py            # Evaluation metrics (Accuracy, F1, Recall, PDR, Delay, etc.)
    ├── graphs.py             # 10 performance graph generator (matplotlib)
    └── main.py               # Main pipeline execution runner
```

---

## Methodology

The detection scheme runs in cycles (default: every 10 seconds):
1. **Vehicle Initialization / Registration**: Vehicles register with a Certificate Authority, receiving a Certificate ID and an RSA key pair.
2. **Spatial Data Collection**: Vehicles move along roads (10–30 m/s). They regularly report their encrypted Position and Timestamp to the nearest Roadside Unit (RSU).
3. **VDF Puzzle Creation**: The Fog Node generates a random nonce, timestamps it, and constructs a challenge broadcasted by the RSU to all vehicles:
   $$\text{Challenge } x = \text{SHA-256}(\text{Fog\_ID} \parallel \text{Timestamp} \parallel \text{Nonce} \parallel \text{Vehicle\_ID} \parallel t) \pmod N$$
4. **VDF Solution**: Each vehicle sequentially computes:
   $$y = x^t \pmod N$$
   and sends the encrypted response $y$ back to the RSU, which forwards it to the Fog Node.
5. **Suspicion Scoring**: The Fog Node calculates:
   - **VDF Score**: Detects response time anomalies (e.g. sharing computations, delayed replies).
     $$\text{VDF\_Score} = \min\left(\frac{|t_{\text{actual}} - t_{\text{expected}}|}{t_{\text{expected}}}, 1\right)$$
   - **Spatial Score**: Detects mobility discrepancy where a Sybil identity reports physical coordinates inconsistent with its speed.
     $$\text{Movement Error} = \frac{|D_{\text{actual}} - E_{\text{expected}}|}{E_{\text{expected}}}$$
     $$\text{Spatial\_Score} = \min(\text{Movement Error}, 1)$$
   - **Combined Suspicion Score (SS)**:
     $$\text{SS} = 0.5 \times \text{VDF\_Score} + 0.5 \times \text{Spatial\_Score}$$
6. **Threshold & Classification**:
   - The Fog Node computes the dynamic threshold:
     $$\text{Threshold} = \frac{\sum_{i=1}^M \text{SS}_i}{M}$$
   - Any vehicle with $\text{SS} > \text{Threshold}$ is classified as **Sybil**, else **Genuine**.

---

## System Configuration & Parameters

| Parameter | Value | Description |
|---|---|---|
| **Vehicle Densities** | 50, 100, 150, 200, 250, 300, 350 | Number of vehicles evaluated across 7 runs |
| **Sybil Ratio** | 10% | Percentage of vehicles configured as Sybil nodes |
| **Delay Parameter $t$** | 5 | Difficulty parameter for Verifiable Delay Function |
| **Modulus $N$** | 1009 | Prime modulus for VDF calculations |
| **Hash Function** | SHA-256 | Cryptographic hash for challenge parameters |
| **Challenge Interval** | 10 seconds | Interval at which Fog Node releases new VDF puzzle |
| **RSU Range** | 500 meters | Communication range of RSU |
| **Vehicle Range** | 300 meters | Communication range of Vehicles |
| **RSU Position** | (500, 500) | Position coordinate of RSU1 |
| **RSA Key Size** | 512 bits | RSA Key size used for simulation encryption |

---

## Dependencies

### Standalone Python Pipeline
- Python 3.8+
- Dependencies: `numpy`, `pandas`, `matplotlib`

Install dependencies via:
```bash
pip install -r requirements.txt
```

### Full Simulation Environment
- **SUMO** (Simulation of Urban MObility)
- **OMNeT++** (Discrete event simulator)
- **Veins** (Vehicular network simulation framework)

---

## Running the Project

### 1. Running the Standalone Python Pipeline
The Python pipeline simulates mobility and VDF events internally and runs without OMNeT++ or SUMO installed. It runs all 7 density scenarios, evaluates metrics, and generates 10 graphs.

To run:
```bash
cd python
python main.py
```

#### Outputs Generated:
- `data/density_*/vehicle_data.csv`: Simulated trajectory logs.
- `data/density_*/vdf_data.csv`: VDF computation times and challenges.
- `outputs/results.csv`: Evaluation metrics table across all densities.
- `outputs/sybil_assignment_log.json`: Reproducibility metadata (seeds and Sybil IDs).
- `outputs/graphs/*.png`: Matplotlib plots of the 10 core performance metrics vs. vehicle density.

### 2. Running the SUMO Simulation
To run the traffic mobility simulation manually inside SUMO GUI:
```bash
cd sumo
sumo-gui -c simulation.sumocfg
```

### 3. Running the OMNeT++ / Veins Simulation
1. Import the `omnetpp` directory as an OMNeT++ project.
2. Link the project with the `veins` framework.
3. Configure the path to the SUMO executable and launch connection in `veins_config.xml`.
4. Run `omnetpp.ini` inside the OMNeT++ IDE (choose one of the `Density` configs).
