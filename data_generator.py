import pandas as pd
import random
from datetime import datetime, timedelta

def generate_telemetry():
    # Configuration
    users = ["user_99", "admin_01", "dev_42", "hr_12"]
    locations = ["Local", "UK", "Russia", "China", "Brazil"]
    admin_tools = ["powershell.exe", "cmd.exe", "net user", "whoami", "mimikatz.exe"]
    
    auth_data = []
    endpoint_data = []
    base_time = datetime.now()

    # 1. Generate Normal Background Noise
    for i in range(50):
        ts = base_time - timedelta(minutes=random.randint(1, 1000))
        user = random.choice(users)
        auth_data.append([ts, user, f"192.168.1.{random.randint(2, 254)}", "Local", "Success"])
        
        # Random process noise
        endpoint_data.append([ts + timedelta(seconds=30), user, "chrome.exe", "C:\\Program Files\\Google\\Chrome.exe", "--new-window"])

    # 2. Seed Attack Chain 1: Critical (External IP + Powershell)
    attack_ts = base_time - timedelta(minutes=10)
    attacker_user = "user_99"
    auth_data.append([attack_ts, attacker_user, "45.11.22.33", "Russia", "Success"])
    endpoint_data.append([attack_ts + timedelta(minutes=2), attacker_user, "powershell.exe", "C:\\Windows\\System32\\powershell.exe", "-enc EncodedPayload..."])
    endpoint_data.append([attack_ts + timedelta(minutes=3), attacker_user, "whoami", "C:\\Windows\\System32\\whoami.exe", "/all"])

    # 3. Seed Attack Chain 2: Low (Foreign Login + No Activity)
    auth_data.append([base_time - timedelta(minutes=20), "dev_42", "88.77.66.55", "China", "Success"])

    # 4. Seed Attack Chain 3: False Positive (Whitelist Admin)
    auth_data.append([base_time - timedelta(minutes=5), "admin_01", "10.0.0.50", "UK", "Success"])
    endpoint_data.append([base_time - timedelta(minutes=3), "admin_01", "net user", "C:\\Windows\\System32\\net.exe", "administrator /active:yes"])

    # Create DataFrames
    auth_df = pd.DataFrame(auth_data, columns=["Timestamp", "User_ID", "Source_IP", "Location", "Login_Status"])
    endpoint_df = pd.DataFrame(endpoint_data, columns=["Timestamp", "User_ID", "Process_Name", "File_Path", "Command_Arguments"])

    # Save to CSV
    auth_df.to_csv("auth_logs.csv", index=False)
    endpoint_df.to_csv("endpoint_logs.csv", index=False)
    print("Siloed data generated: auth_logs.csv, endpoint_logs.csv")

if __name__ == "__main__":
    generate_telemetry()
