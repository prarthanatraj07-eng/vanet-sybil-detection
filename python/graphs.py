"""
graphs.py — Graph Generation Module
VANET Sybil Attack Detection using VDF and Spatial Scoring
============================================================

Generates all 10 graphs using matplotlib.
X-axis for all graphs: Vehicle Density (50, 100, 150, 200, 250, 300, 350)
Each graph saved as PNG in outputs/graphs/

Graphs Generated:
    1. Detection Accuracy vs Vehicle Density
    2. Precision vs Vehicle Density
    3. Recall vs Vehicle Density
    4. F1-Score vs Vehicle Density
    5. Detection Delay vs Vehicle Density
    6. Packet Delivery Ratio (PDR) vs Vehicle Density
    7. Throughput vs Vehicle Density
    8. Communication Overhead vs Vehicle Density
    9. Average Suspicion Score vs Vehicle Density
    10. Number of Detected Sybil Nodes vs Vehicle Density
"""

import os
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend for saving PNGs
import matplotlib.pyplot as plt
import numpy as np
from typing import Dict, List


# ========================
# GRAPH STYLING
# ========================
# Professional, publication-quality graph style
plt.rcParams.update({
    'figure.figsize': (10, 6),
    'figure.dpi': 150,
    'font.size': 12,
    'font.family': 'serif',
    'axes.labelsize': 14,
    'axes.titlesize': 16,
    'axes.grid': True,
    'grid.alpha': 0.3,
    'lines.linewidth': 2,
    'lines.markersize': 8,
    'legend.fontsize': 11,
    'xtick.labelsize': 12,
    'ytick.labelsize': 12,
})

# Vehicle densities (X-axis for all graphs)
VEHICLE_DENSITIES = [50, 100, 150, 200, 250, 300, 350]


def _create_plot(x_values: List[int], y_values: List[float],
                 title: str, xlabel: str, ylabel: str,
                 filename: str, output_dir: str,
                 color: str = '#2196F3', marker: str = 'o',
                 y_format: str = None):
    """
    Create and save a single graph.
    
    Parameters:
        x_values:   X-axis data (vehicle densities)
        y_values:   Y-axis data (metric values)
        title:      Graph title
        xlabel:     X-axis label
        ylabel:     Y-axis label
        filename:   Output filename (e.g., 'detection_accuracy.png')
        output_dir: Directory to save the graph
        color:      Line color
        marker:     Data point marker style
        y_format:   Y-axis format ('percent' for 0-1 values, None for auto)
    """
    fig, ax = plt.subplots()

    # Plot data with markers
    ax.plot(x_values, y_values, color=color, marker=marker,
            linewidth=2.5, markersize=9, markerfacecolor='white',
            markeredgewidth=2, markeredgecolor=color)

    # Fill area under the curve
    ax.fill_between(x_values, y_values, alpha=0.1, color=color)

    # Labels and title
    ax.set_title(title, fontweight='bold', pad=15)
    ax.set_xlabel(xlabel, fontweight='bold')
    ax.set_ylabel(ylabel, fontweight='bold')

    # X-axis ticks at vehicle densities
    ax.set_xticks(VEHICLE_DENSITIES)

    # Y-axis formatting
    if y_format == 'percent':
        ax.set_ylim([0, 1.05])
        ax.set_yticks(np.arange(0, 1.1, 0.1))

    # Grid
    ax.grid(True, alpha=0.3, linestyle='--')

    # Annotate data points with values
    for x, y in zip(x_values, y_values):
        if y_format == 'percent':
            label = f'{y:.2%}' if y <= 1 else f'{y:.2f}'
        elif isinstance(y, int) or (isinstance(y, float) and y == int(y)):
            label = f'{int(y)}'
        else:
            label = f'{y:.2f}'
        ax.annotate(label, (x, y), textcoords="offset points",
                    xytext=(0, 12), ha='center', fontsize=9,
                    fontweight='bold', color=color)

    # Tight layout
    plt.tight_layout()

    # Save
    filepath = os.path.join(output_dir, filename)
    plt.savefig(filepath, bbox_inches='tight', dpi=150)
    plt.close()

    print(f"  Saved: {filepath}")


def generate_all_graphs(all_metrics: List[Dict], output_dir: str = "outputs/graphs"):
    """
    Generate all 10 graphs from the computed metrics.
    
    Parameters:
        all_metrics: List of metric dicts (one per vehicle density),
                     each containing all 10 metric values.
                     Ordered by vehicle density (50 to 350).
        output_dir:  Directory to save graph PNGs
    """
    os.makedirs(output_dir, exist_ok=True)

    print(f"\n{'='*60}")
    print("Generating graphs...")
    print(f"{'='*60}")

    # Extract metric values from all runs
    densities = [m['Vehicle_Density'] for m in all_metrics]
    accuracies = [m['Detection_Accuracy'] for m in all_metrics]
    precisions = [m['Precision'] for m in all_metrics]
    recalls = [m['Recall'] for m in all_metrics]
    f1_scores = [m['F1_Score'] for m in all_metrics]
    detection_delays = [m['Detection_Delay'] for m in all_metrics]
    pdrs = [m['PDR'] for m in all_metrics]
    throughputs = [m['Throughput'] for m in all_metrics]
    comm_overheads = [m['Communication_Overhead'] for m in all_metrics]
    avg_ss = [m['Avg_Suspicion_Score'] for m in all_metrics]
    detected_counts = [m['Detected_Sybil_Count'] for m in all_metrics]

    # ========================
    # GRAPH 1: Detection Accuracy vs Vehicle Density
    # ========================
    _create_plot(
        densities, accuracies,
        title="Detection Accuracy vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Detection Accuracy",
        filename="1_detection_accuracy.png",
        output_dir=output_dir,
        color='#4CAF50',
        marker='o',
        y_format='percent'
    )

    # ========================
    # GRAPH 2: Precision vs Vehicle Density
    # ========================
    _create_plot(
        densities, precisions,
        title="Precision vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Precision",
        filename="2_precision.png",
        output_dir=output_dir,
        color='#2196F3',
        marker='s',
        y_format='percent'
    )

    # ========================
    # GRAPH 3: Recall vs Vehicle Density
    # ========================
    _create_plot(
        densities, recalls,
        title="Recall vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Recall",
        filename="3_recall.png",
        output_dir=output_dir,
        color='#FF9800',
        marker='^',
        y_format='percent'
    )

    # ========================
    # GRAPH 4: F1-Score vs Vehicle Density
    # ========================
    _create_plot(
        densities, f1_scores,
        title="F1-Score vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="F1-Score",
        filename="4_f1_score.png",
        output_dir=output_dir,
        color='#9C27B0',
        marker='D',
        y_format='percent'
    )

    # ========================
    # GRAPH 5: Detection Delay vs Vehicle Density
    # ========================
    _create_plot(
        densities, detection_delays,
        title="Detection Delay vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Detection Delay (seconds)",
        filename="5_detection_delay.png",
        output_dir=output_dir,
        color='#F44336',
        marker='v'
    )

    # ========================
    # GRAPH 6: Packet Delivery Ratio (PDR) vs Vehicle Density
    # ========================
    _create_plot(
        densities, pdrs,
        title="Packet Delivery Ratio (PDR) vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="PDR",
        filename="6_pdr.png",
        output_dir=output_dir,
        color='#00BCD4',
        marker='p',
        y_format='percent'
    )

    # ========================
    # GRAPH 7: Throughput vs Vehicle Density
    # ========================
    _create_plot(
        densities, throughputs,
        title="Throughput vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Throughput (messages/sec)",
        filename="7_throughput.png",
        output_dir=output_dir,
        color='#795548',
        marker='h'
    )

    # ========================
    # GRAPH 8: Communication Overhead vs Vehicle Density
    # ========================
    _create_plot(
        densities, comm_overheads,
        title="Communication Overhead vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Communication Overhead (bytes/round)",
        filename="8_communication_overhead.png",
        output_dir=output_dir,
        color='#607D8B',
        marker='*'
    )

    # ========================
    # GRAPH 9: Average Suspicion Score vs Vehicle Density
    # ========================
    _create_plot(
        densities, avg_ss,
        title="Average Suspicion Score vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Average Suspicion Score",
        filename="9_avg_suspicion_score.png",
        output_dir=output_dir,
        color='#E91E63',
        marker='X'
    )

    # ========================
    # GRAPH 10: Number of Detected Sybil Nodes vs Vehicle Density
    # ========================
    _create_plot(
        densities, detected_counts,
        title="Number of Detected Sybil Nodes vs Vehicle Density",
        xlabel="Vehicle Density",
        ylabel="Number of Detected Sybil Nodes",
        filename="10_detected_sybil_nodes.png",
        output_dir=output_dir,
        color='#FF5722',
        marker='P'
    )

    print(f"\nAll 10 graphs saved to: {output_dir}")


if __name__ == "__main__":
    # Standalone test with sample data
    print("Graphs Module — Standalone Test")

    sample_metrics = [
        {'Vehicle_Density': 50, 'Detection_Accuracy': 0.92, 'Precision': 0.80,
         'Recall': 0.80, 'F1_Score': 0.80, 'Detection_Delay': 10.5,
         'PDR': 0.95, 'Throughput': 4.75, 'Communication_Overhead': 25664,
         'Avg_Suspicion_Score': 0.15, 'Detected_Sybil_Count': 5},
        {'Vehicle_Density': 100, 'Detection_Accuracy': 0.93, 'Precision': 0.82,
         'Recall': 0.80, 'F1_Score': 0.81, 'Detection_Delay': 11.0,
         'PDR': 0.94, 'Throughput': 9.4, 'Communication_Overhead': 51264,
         'Avg_Suspicion_Score': 0.14, 'Detected_Sybil_Count': 10},
        {'Vehicle_Density': 150, 'Detection_Accuracy': 0.93, 'Precision': 0.83,
         'Recall': 0.80, 'F1_Score': 0.81, 'Detection_Delay': 11.5,
         'PDR': 0.94, 'Throughput': 14.1, 'Communication_Overhead': 76864,
         'Avg_Suspicion_Score': 0.14, 'Detected_Sybil_Count': 15},
        {'Vehicle_Density': 200, 'Detection_Accuracy': 0.94, 'Precision': 0.85,
         'Recall': 0.80, 'F1_Score': 0.82, 'Detection_Delay': 12.0,
         'PDR': 0.93, 'Throughput': 18.6, 'Communication_Overhead': 102464,
         'Avg_Suspicion_Score': 0.13, 'Detected_Sybil_Count': 20},
        {'Vehicle_Density': 250, 'Detection_Accuracy': 0.94, 'Precision': 0.84,
         'Recall': 0.80, 'F1_Score': 0.82, 'Detection_Delay': 12.5,
         'PDR': 0.93, 'Throughput': 23.25, 'Communication_Overhead': 128064,
         'Avg_Suspicion_Score': 0.13, 'Detected_Sybil_Count': 25},
        {'Vehicle_Density': 300, 'Detection_Accuracy': 0.94, 'Precision': 0.85,
         'Recall': 0.80, 'F1_Score': 0.82, 'Detection_Delay': 13.0,
         'PDR': 0.92, 'Throughput': 27.6, 'Communication_Overhead': 153664,
         'Avg_Suspicion_Score': 0.13, 'Detected_Sybil_Count': 29},
        {'Vehicle_Density': 350, 'Detection_Accuracy': 0.94, 'Precision': 0.86,
         'Recall': 0.80, 'F1_Score': 0.83, 'Detection_Delay': 13.5,
         'PDR': 0.92, 'Throughput': 32.2, 'Communication_Overhead': 179264,
         'Avg_Suspicion_Score': 0.12, 'Detected_Sybil_Count': 34},
    ]

    generate_all_graphs(sample_metrics, output_dir="outputs/graphs")
