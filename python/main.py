"""
main.py — Entry Point for VANET Sybil Attack Detection Pipeline
================================================================

This is the main entry point that runs the full pipeline in order:
    1. Data generation (all 7 vehicle densities)
    2. VDF computation
    3. Suspicion score calculation
    4. Threshold calculation
    5. Sybil classification
    6. Metric computation
    7. Graph generation

The Python pipeline is fully runnable standalone — it simulates data internally
when SUMO/OMNeT++ output CSVs are not present.

Usage:
    python main.py

Output:
    - data/density_*/vehicle_data.csv     — Vehicle position/speed data per density
    - data/density_*/vdf_data.csv         — VDF challenge/response data per density
    - outputs/results.csv                  — Final metrics per vehicle density
    - outputs/sybil_assignment_log.json    — Reproducibility log with seeds & Sybil IDs
    - outputs/graphs/*.png                 — All 10 performance graphs
"""

import os
import sys
import csv
import json
import time
import pandas as pd

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import pipeline modules
from data_generator import generate_all_densities, VEHICLE_DENSITIES
from vdf_engine import process_vdf_data
from suspicion_score import process_suspicion_scores
from metrics import compute_all_metrics
from graphs import generate_all_graphs


def main():
    """
    Run the complete VANET Sybil Attack Detection pipeline.
    
    Pipeline Steps:
        1. Data Generation — Generate vehicle and VDF data for all 7 densities
        2. VDF Computation — Process and verify VDF challenge/responses
        3. Suspicion Score — Compute VDF Score, Spatial Score, Suspicion Score
        4. Threshold — Compute average of all suspicion scores
        5. Classification — Classify vehicles as Sybil/Genuine (SS > Threshold)
        6. Metrics — Compare predicted vs ground truth, compute all 10 metrics
        7. Graphs — Generate all 10 performance graphs
    
    Ground Truth Isolation:
        - Ground truth labels from data_generator are ONLY passed to metrics.py
        - Detection modules (vdf_engine, suspicion_score) NEVER see ground truth
        - Fog Node classifies based SOLELY on VDF Score + Spatial Score
    """
    print("=" * 70)
    print("  VANET Sybil Attack Detection using VDF and Spatial Scoring")
    print("  Full Pipeline Execution")
    print("=" * 70)

    start_time = time.time()

    # Determine project root directory
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_dir = os.path.join(project_root, "data")
    outputs_dir = os.path.join(project_root, "outputs")
    graphs_dir = os.path.join(outputs_dir, "graphs")

    # Create output directories
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(outputs_dir, exist_ok=True)
    os.makedirs(graphs_dir, exist_ok=True)

    # ================================================================
    # STEP 1: DATA GENERATION
    # ================================================================
    print("\n" + "=" * 70)
    print("  STEP 1: Data Generation")
    print("  Generating data for vehicle densities: 50, 100, 150, 200, 250, 300, 350")
    print("=" * 70)

    all_runs = generate_all_densities(base_output_dir=data_dir)

    # ================================================================
    # STEPS 2-8: Process each vehicle density
    # ================================================================
    all_metrics = []
    sybil_assignment_log = {"runs": []}

    for run in all_runs:
        density = run['vehicle_density']
        vehicle_csv = run['vehicle_csv']
        vdf_csv = run['vdf_csv']
        ground_truth = run['labels']       # Only for metrics — NOT passed to detection
        sybil_ids = run['sybil_ids']
        seed = run['seed']

        print(f"\n{'='*70}")
        print(f"  Processing Vehicle Density: {density}")
        print(f"  Genuine: {run['total_genuine']}, Sybil: {run['total_sybil']}")
        print(f"{'='*70}")

        # ============================================================
        # STEP 2: VDF COMPUTATION (vdf_engine.py)
        # ============================================================
        print(f"\n  STEP 2: VDF Computation...")
        # vdf_engine has NO access to ground_truth labels
        vdf_processed_df = process_vdf_data(vdf_csv)
        print(f"  Processed {len(vdf_processed_df)} VDF records")

        # ============================================================
        # STEPS 3-5: SUSPICION SCORE + THRESHOLD + CLASSIFICATION
        # (suspicion_score.py)
        # ============================================================
        print(f"\n  STEPS 3-5: Suspicion Score, Threshold, Classification...")
        # suspicion_score has NO access to ground_truth labels
        results_df = process_suspicion_scores(vehicle_csv, vdf_processed_df)
        print(f"  Processed {len(results_df)} vehicles")

        # ============================================================
        # STEP 6: METRIC COMPUTATION (metrics.py)
        # ============================================================
        print(f"\n  STEP 6: Metric Computation...")
        # metrics.py is the ONLY module that receives ground_truth
        metrics = compute_all_metrics(results_df, ground_truth, density)

        # Add density and reproducibility info to metrics
        metrics['Vehicle_Density'] = density
        metrics['Random_Seed'] = seed
        metrics['Sybil_Vehicle_IDs'] = ';'.join(sybil_ids)
        all_metrics.append(metrics)

        # ============================================================
        # ADD-ON 3: Save Sybil assignment to log
        # ============================================================
        sybil_assignment_log['runs'].append({
            'vehicle_density': density,
            'total_genuine': run['total_genuine'],
            'total_sybil': run['total_sybil'],
            'random_seed': seed,
            'sybil_vehicle_ids': sybil_ids
        })

    # ================================================================
    # SAVE RESULTS CSV
    # ================================================================
    print(f"\n{'='*70}")
    print("  Saving Results...")
    print(f"{'='*70}")

    results_csv_path = os.path.join(outputs_dir, "results.csv")
    results_fieldnames = [
        'Vehicle_Density', 'Random_Seed', 'Sybil_Vehicle_IDs',
        'Detection_Accuracy', 'Precision', 'Recall', 'F1_Score',
        'Detection_Delay', 'PDR', 'Throughput', 'Communication_Overhead',
        'Avg_Suspicion_Score', 'Detected_Sybil_Count'
    ]

    with open(results_csv_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=results_fieldnames)
        writer.writeheader()
        for m in all_metrics:
            row = {k: m[k] for k in results_fieldnames}
            writer.writerow(row)

    print(f"  Saved: {results_csv_path}")

    # ================================================================
    # SAVE SYBIL ASSIGNMENT LOG (ADD-ON 3)
    # ================================================================
    sybil_log_path = os.path.join(outputs_dir, "sybil_assignment_log.json")
    with open(sybil_log_path, 'w') as f:
        json.dump(sybil_assignment_log, f, indent=2)

    print(f"  Saved: {sybil_log_path}")

    # ================================================================
    # STEP 7: GRAPH GENERATION
    # ================================================================
    print(f"\n{'='*70}")
    print("  STEP 7: Graph Generation")
    print(f"{'='*70}")

    generate_all_graphs(all_metrics, output_dir=graphs_dir)

    # ================================================================
    # PIPELINE COMPLETE
    # ================================================================
    elapsed = time.time() - start_time
    print(f"\n{'='*70}")
    print(f"  PIPELINE COMPLETE")
    print(f"  Total time: {elapsed:.2f} seconds")
    print(f"{'='*70}")
    print(f"\nOutputs:")
    print(f"  Results:        {results_csv_path}")
    print(f"  Sybil Log:      {sybil_log_path}")
    print(f"  Graphs:         {graphs_dir}/")
    print(f"  Data:           {data_dir}/")

    # Print results summary table
    print(f"\n{'='*70}")
    print(f"  RESULTS SUMMARY")
    print(f"{'='*70}")
    print(f"{'Density':>8} {'Accuracy':>10} {'Precision':>10} {'Recall':>8} "
          f"{'F1':>8} {'Delay(s)':>10} {'PDR':>8} {'Sybil':>8}")
    print("-" * 75)
    for m in all_metrics:
        print(f"{m['Vehicle_Density']:>8} "
              f"{m['Detection_Accuracy']:>10.4f} "
              f"{m['Precision']:>10.4f} "
              f"{m['Recall']:>8.4f} "
              f"{m['F1_Score']:>8.4f} "
              f"{m['Detection_Delay']:>10.2f} "
              f"{m['PDR']:>8.4f} "
              f"{m['Detected_Sybil_Count']:>8}")

    return all_metrics


if __name__ == "__main__":
    main()
