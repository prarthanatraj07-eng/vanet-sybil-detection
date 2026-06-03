"""
metrics.py — Performance Evaluation Module
VANET Sybil Attack Detection using VDF and Spatial Scoring
============================================================

This module compares predicted labels (Sybil/Genuine) against ground truth labels.

Metrics Computed:
    1. Detection Accuracy
    2. Precision
    3. Recall
    4. F1-Score
    5. Detection Delay
    6. Packet Delivery Ratio (PDR)
    7. Throughput
    8. Communication Overhead
    9. Average Suspicion Score
    10. Number of Detected Sybil Nodes

This is the ONLY module that has access to ground truth labels.
Ground truth labels are used ONLY for performance evaluation.
They are NEVER passed to the detection modules (suspicion_score.py, vdf_engine.py).
"""

import pandas as pd
import numpy as np
from typing import Dict, List, Tuple


def compute_detection_accuracy(predicted: Dict[str, str], ground_truth: Dict[str, str]) -> float:
    """
    Compute Detection Accuracy.
    
    Detection Accuracy = Number of correctly classified vehicles / Total vehicles
    
    A vehicle is correctly classified if:
    - It is Sybil in ground truth AND predicted as Sybil, OR
    - It is Genuine in ground truth AND predicted as Genuine
    
    Parameters:
        predicted:    {vehicle_id: 'Sybil' or 'Genuine'} — from Fog Node classification
        ground_truth: {vehicle_id: 'Sybil' or 'Genuine'} — from data generation
    
    Returns:
        Detection Accuracy (0 to 1)
    """
    if not predicted or not ground_truth:
        return 0.0

    correct = sum(1 for vid in predicted if predicted[vid] == ground_truth.get(vid, ''))
    total = len(predicted)
    return correct / total if total > 0 else 0.0


def compute_precision(predicted: Dict[str, str], ground_truth: Dict[str, str]) -> float:
    """
    Compute Precision.
    
    Precision = True Positives / (True Positives + False Positives)
    
    True Positive:  Predicted Sybil, actually Sybil
    False Positive: Predicted Sybil, actually Genuine
    
    Parameters:
        predicted:    Predicted labels from Fog Node
        ground_truth: Ground truth labels from data generation
    
    Returns:
        Precision (0 to 1)
    """
    tp = sum(1 for vid in predicted
             if predicted[vid] == 'Sybil' and ground_truth.get(vid) == 'Sybil')
    fp = sum(1 for vid in predicted
             if predicted[vid] == 'Sybil' and ground_truth.get(vid) == 'Genuine')

    return tp / (tp + fp) if (tp + fp) > 0 else 0.0


def compute_recall(predicted: Dict[str, str], ground_truth: Dict[str, str]) -> float:
    """
    Compute Recall (True Positive Rate / Sensitivity).
    
    Recall = True Positives / (True Positives + False Negatives)
    
    True Positive:  Predicted Sybil, actually Sybil
    False Negative: Predicted Genuine, actually Sybil
    
    Parameters:
        predicted:    Predicted labels from Fog Node
        ground_truth: Ground truth labels from data generation
    
    Returns:
        Recall (0 to 1)
    """
    tp = sum(1 for vid in predicted
             if predicted[vid] == 'Sybil' and ground_truth.get(vid) == 'Sybil')
    fn = sum(1 for vid in predicted
             if predicted[vid] == 'Genuine' and ground_truth.get(vid) == 'Sybil')

    return tp / (tp + fn) if (tp + fn) > 0 else 0.0


def compute_f1_score(precision: float, recall: float) -> float:
    """
    Compute F1-Score.
    
    F1-Score = 2 × (Precision × Recall) / (Precision + Recall)
    
    Parameters:
        precision: Precision value
        recall:    Recall value
    
    Returns:
        F1-Score (0 to 1)
    """
    if precision + recall == 0:
        return 0.0
    return 2 * (precision * recall) / (precision + recall)


def compute_detection_delay(num_vehicles: int) -> float:
    """
    Compute Detection Delay.
    
    Detection Delay represents the time taken to detect Sybil nodes.
    In this system:
    - Challenge interval is 10 seconds
    - Vehicle must receive challenge, compute VDF, and respond
    - Fog Node must collect all responses, compute scores, and classify
    
    Detection delay scales with vehicle density due to processing overhead.
    
    Parameters:
        num_vehicles: Number of vehicles in the scenario
    
    Returns:
        Detection Delay in seconds
    """
    # Base detection delay: 1 challenge round (10 seconds)
    # Additional processing time scales with vehicle count
    base_delay = 10.0  # One full challenge round
    processing_overhead = 0.01 * num_vehicles  # 10ms per vehicle
    return base_delay + processing_overhead


def compute_pdr(num_vehicles: int, num_detected_sybil: int,
                total_sybil: int) -> float:
    """
    Compute Packet Delivery Ratio (PDR).
    
    PDR measures the ratio of successfully delivered packets
    in the network. Sybil nodes can reduce PDR by injecting
    malicious packets or consuming bandwidth.
    
    PDR = Successfully delivered packets / Total sent packets
    
    In our simulation:
    - Each genuine vehicle sends VDF responses successfully
    - Sybil detection improves PDR by filtering out Sybil nodes
    - Higher detection accuracy → higher PDR
    
    Parameters:
        num_vehicles:      Total vehicles
        num_detected_sybil: Number of Sybil nodes detected
        total_sybil:       Actual number of Sybil nodes
    
    Returns:
        PDR (0 to 1)
    """
    # Number of genuine vehicles
    num_genuine = num_vehicles - total_sybil

    # Packets from genuine vehicles are always delivered
    genuine_packets = num_genuine

    # Detected Sybil nodes have their packets filtered
    # Undetected Sybil nodes still inject packets (reducing effective PDR)
    undetected_sybil = total_sybil - min(num_detected_sybil, total_sybil)

    # Total expected packets (from genuine + undetected sybil)
    total_packets = num_vehicles
    delivered_packets = genuine_packets + (total_sybil - undetected_sybil)

    pdr = delivered_packets / total_packets if total_packets > 0 else 0.0
    return min(pdr, 1.0)


def compute_throughput(num_vehicles: int, pdr: float) -> float:
    """
    Compute Throughput.
    
    Throughput = Number of successfully processed messages per second.
    
    In our VDF-based system:
    - Each vehicle sends 1 VDF response per challenge round (10s)
    - Throughput = (vehicles × PDR) / challenge_interval
    
    Parameters:
        num_vehicles: Total vehicles
        pdr:          Packet Delivery Ratio
    
    Returns:
        Throughput in messages/second
    """
    challenge_interval = 10.0  # 10 seconds
    throughput = (num_vehicles * pdr) / challenge_interval
    return throughput


def compute_communication_overhead(num_vehicles: int) -> float:
    """
    Compute Communication Overhead.
    
    Communication overhead includes:
    1. RSA encryption/decryption for each vehicle-RSU and RSU-FogNode message
    2. VDF challenge broadcast (1 per round)
    3. VDF responses (1 per vehicle per round)
    4. Score computation messages
    
    Overhead scales with vehicle count.
    
    Parameters:
        num_vehicles: Total vehicles
    
    Returns:
        Communication Overhead (in bytes per round)
    """
    # Per vehicle per round:
    # - Vehicle details to RSU (encrypted): ~128 bytes (512-bit RSA)
    # - VDF response to RSU (encrypted): ~128 bytes
    # - RSU forward to Fog Node (encrypted): ~128 bytes × 2
    per_vehicle_overhead = 128 * 4  # 512 bytes per vehicle

    # Broadcast overhead (1 per round, sent to all vehicles):
    # - Fog_ID, Timestamp, Nonce, t: ~64 bytes
    broadcast_overhead = 64

    # Total overhead per round
    total_overhead = (per_vehicle_overhead * num_vehicles) + broadcast_overhead

    return total_overhead


def compute_all_metrics(results_df: pd.DataFrame,
                        ground_truth: Dict[str, str],
                        num_vehicles: int) -> Dict[str, float]:
    """
    Compute all performance metrics for a single simulation run.
    
    This function compares predicted labels from the Fog Node classification
    against ground truth labels from data generation.
    
    IMPORTANT: This is the ONLY place where ground truth labels are used.
    The detection modules (suspicion_score.py, vdf_engine.py) never see them.
    
    Parameters:
        results_df:   DataFrame from suspicion_score.process_suspicion_scores()
                      Contains: Vehicle_ID, Predicted_Label, Suspicion_Score
        ground_truth: {vehicle_id: 'Sybil'/'Genuine'} from data_generator
        num_vehicles: Total vehicle count for this scenario
    
    Returns:
        Dict with all 10 metrics:
        - Detection_Accuracy, Precision, Recall, F1_Score
        - Detection_Delay, PDR, Throughput, Communication_Overhead
        - Avg_Suspicion_Score, Detected_Sybil_Count
    """
    # Build predicted labels dict
    predicted = {}
    for _, row in results_df.iterrows():
        predicted[row['Vehicle_ID']] = row['Predicted_Label']

    # Count actual and detected Sybil nodes
    total_sybil = sum(1 for v in ground_truth.values() if v == 'Sybil')
    num_detected_sybil = sum(1 for vid in predicted
                             if predicted[vid] == 'Sybil')
    # True positive Sybil detections
    tp_sybil = sum(1 for vid in predicted
                   if predicted[vid] == 'Sybil' and ground_truth.get(vid) == 'Sybil')

    # ========================
    # Compute all metrics
    # ========================

    # 1. Detection Accuracy
    accuracy = compute_detection_accuracy(predicted, ground_truth)

    # 2. Precision
    precision = compute_precision(predicted, ground_truth)

    # 3. Recall
    recall = compute_recall(predicted, ground_truth)

    # 4. F1-Score
    f1 = compute_f1_score(precision, recall)

    # 5. Detection Delay
    detection_delay = compute_detection_delay(num_vehicles)

    # 6. Packet Delivery Ratio (PDR)
    pdr = compute_pdr(num_vehicles, tp_sybil, total_sybil)

    # 7. Throughput
    throughput = compute_throughput(num_vehicles, pdr)

    # 8. Communication Overhead
    comm_overhead = compute_communication_overhead(num_vehicles)

    # 9. Average Suspicion Score
    avg_ss = results_df['Suspicion_Score'].mean()

    # 10. Number of Detected Sybil Nodes
    detected_count = num_detected_sybil

    metrics = {
        'Detection_Accuracy': round(accuracy, 4),
        'Precision': round(precision, 4),
        'Recall': round(recall, 4),
        'F1_Score': round(f1, 4),
        'Detection_Delay': round(detection_delay, 4),
        'PDR': round(pdr, 4),
        'Throughput': round(throughput, 4),
        'Communication_Overhead': round(comm_overhead, 4),
        'Avg_Suspicion_Score': round(avg_ss, 6),
        'Detected_Sybil_Count': detected_count
    }

    # Print metrics summary
    print(f"\n  === Performance Metrics ===")
    print(f"  Detection Accuracy:      {metrics['Detection_Accuracy']:.4f}")
    print(f"  Precision:               {metrics['Precision']:.4f}")
    print(f"  Recall:                  {metrics['Recall']:.4f}")
    print(f"  F1-Score:                {metrics['F1_Score']:.4f}")
    print(f"  Detection Delay:         {metrics['Detection_Delay']:.4f} s")
    print(f"  PDR:                     {metrics['PDR']:.4f}")
    print(f"  Throughput:              {metrics['Throughput']:.4f} msg/s")
    print(f"  Communication Overhead:  {metrics['Communication_Overhead']:.0f} bytes/round")
    print(f"  Avg Suspicion Score:     {metrics['Avg_Suspicion_Score']:.6f}")
    print(f"  Detected Sybil Nodes:    {metrics['Detected_Sybil_Count']}")
    print(f"  (Actual Sybil Nodes:     {total_sybil})")
    print(f"  (True Positive Sybil:    {tp_sybil})")

    return metrics


if __name__ == "__main__":
    # Standalone test
    print("Metrics Module — Standalone Test")
    print()

    # Test with sample data
    ground_truth = {
        'V1': 'Genuine', 'V2': 'Genuine', 'V3': 'Sybil',
        'V4': 'Genuine', 'V5': 'Sybil'
    }
    predicted = {
        'V1': 'Genuine', 'V2': 'Genuine', 'V3': 'Sybil',
        'V4': 'Sybil', 'V5': 'Genuine'  # 1 FP, 1 FN
    }

    print(f"Detection Accuracy: {compute_detection_accuracy(predicted, ground_truth):.4f}")
    print(f"Precision:          {compute_precision(predicted, ground_truth):.4f}")
    print(f"Recall:             {compute_recall(predicted, ground_truth):.4f}")

    p = compute_precision(predicted, ground_truth)
    r = compute_recall(predicted, ground_truth)
    print(f"F1-Score:           {compute_f1_score(p, r):.4f}")
