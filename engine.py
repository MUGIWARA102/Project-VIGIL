import pandas as pd
from datetime import timedelta

class XDREngine:
    def __init__(self, auth_csv, endpoint_csv):
        self.auth_df = pd.read_csv(auth_csv)
        self.endpoint_df = pd.read_csv(endpoint_csv)
        
        # Convert timestamps to datetime objects
        self.auth_df['Timestamp'] = pd.to_datetime(self.auth_df['Timestamp'])
        self.endpoint_df['Timestamp'] = pd.to_datetime(self.endpoint_df['Timestamp'])

    def correlate(self):
        # 1. Identify suspicious logins (Success + Foreign)
        suspicious_logins = self.auth_df[
            (self.auth_df['Login_Status'] == 'Success') & 
            (self.auth_df['Location'] != 'Local')
        ]
        
        chains = []

        # 2. Link with endpoint activity
        for _, login in suspicious_logins.iterrows():
            user = login['User_ID']
            login_time = login['Timestamp']
            window_end = login_time + timedelta(minutes=5)
            
            # Find activity by this user in the 5-min window AFTER login
            related_activity = self.endpoint_df[
                (self.endpoint_df['User_ID'] == user) &
                (self.endpoint_df['Timestamp'] >= login_time) &
                (self.endpoint_df['Timestamp'] <= window_end)
            ]
            
            chains.append({
                "login_event": login.to_dict(),
                "endpoint_events": related_activity.to_dict('records')
            })
            
        return chains
