# Project-VIGIL: XDR Simulation Engine

Project-VIGIL is an Extended Detection and Response (XDR) simulation that correlates identity-based security events (logins) with endpoint-based telemetry (process execution).

## 🎯 Objective
To detect and prioritize attack chains where a suspicious login is followed by the execution of administrative or discovery tools within a critical time window (5 minutes).

## 🛠️ Architecture

### 1. Data Silos (CSV)
- **`auth_logs.csv`**: Contains login metadata (User ID, IP, Location, Status).
- **`endpoint_logs.csv`**: Contains process execution details (Process Name, Arguments).

### 2. Core Components
- **`engine.py`**: Uses Pandas to cross-reference the two data silos. It identifies "Successful Logins" from "Foreign Locations" and searches for matching process activity.
- **`scoring.py`**: Assigns risk levels based on:
    - **Whitelist**: Admin IPs are automatically downgraded.
    - **Activity**: Presence of endpoint activity elevates risk.
    - **Tooling**: Use of `powershell`, `net user`, `whoami`, etc., triggers a **CRITICAL** alert.
- **`reporter.py`**: Formats the correlated events into a human-readable **Forensic Timeline**.

## 🚀 Usage

1. **Install Dependencies**:
   ```bash
   pip install pandas
   ```

2. **Generate Simulation Data**:
   ```bash
   python data_generator.py
   ```

3. **Run the XDR Engine**:
   ```bash
   python main.py
   ```

## 📊 Sample Output
```text
INCIDENT #1 | RISK: CRITICAL - Lateral Movement / Discovery Tools (powershell.exe, whoami)
  [2026-05-02 20:10:00] USER 'user_99' logged in from Russia (45.11.22.33)
  [2026-05-02 20:12:00] EXECUTED: powershell.exe -enc EncodedPayload...
  [2026-05-02 20:13:00] EXECUTED: whoami /all
```

## 🛡️ License
Distributed under the MIT License.
