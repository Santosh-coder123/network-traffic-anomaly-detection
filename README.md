# Network Traffic Anomaly Detection

## Project Description
This project implements a machine learning-based system to detect anomalies in network traffic. Using a Random Forest Classifier trained on network datasets (NSL-KDD/CICIDS), the system distinguishes between normal connections and potential cyber-attacks such as DDoS, brute-force, and ping floods.

## Features
- **Real-time Detection Simulation**: Processes network traffic logs to identify malicious patterns.
- **Automated Preprocessing**: Handles missing data, categorical encoding, and feature scaling.
- **Performance Evaluation**: Provides detailed accuracy metrics and confusion matrices.
- **Visual Documentation**: Automatically generated execution screenshots for academic reporting.

## Technologies Used
- **Python 3.10+**
- **Pandas & Numpy**: Data manipulation and numerical processing.
- **Scikit-learn**: Machine learning model training and evaluation.
- **Matplotlib & Seaborn**: Data visualization and heatmap generation.
- **Pillow**: Programmatic terminal screenshot capture.

## Project Structure
- `main.py`: The primary execution script.
- `requirements.txt`: Project dependencies.
- `dataset/`: Contains `network_traffic.json`.
- `screenshots/`: Automatically generated execution figures (Fig5.1 - Fig5.6).

## How to Run
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the detection pipeline:
   ```bash
   python main.py
   ```

## Screenshots Included
The following screenshots are generated during execution and saved in the `/screenshots` folder:
- **Fig 5.1**: Data Loading Stage
- **Fig 5.2**: Data Preprocessing Stage
- **Fig 5.3**: Model Training Process
- **Fig 5.4**: Prediction & Testing Results
- **Fig 5.5**: Performance Metrics (Accuracy, Precision, Recall)
- **Fig 5.6**: Confusion Matrix Heatmap

---
**Author**: Santosh-coder123
**Course**: B.Tech (Computer Science / Cybersecurity) Final Year Project
