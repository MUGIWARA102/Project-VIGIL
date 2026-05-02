class RiskScorer:
    ADMIN_WHITELIST = ["10.0.0.50", "127.0.0.1"]
    SENSITIVE_PROCESSES = ["powershell.exe", "cmd.exe", "net user", "whoami", "mimikatz.exe", "psexec.exe"]

    @staticmethod
    def calculate_risk(chain):
        login = chain['login_event']
        processes = chain['endpoint_events']
        
        # 1. Whitelist Check
        if login['Source_IP'] in RiskScorer.ADMIN_WHITELIST:
            return "Low - Admin Authorized (Whitelisted)"
            
        # 2. Activity Check
        if not processes:
            return "Low - Suspicious Login (No Activity)"
            
        # 3. Process Check
        triggered_tools = [p['Process_Name'] for p in processes if p['Process_Name'].lower() in RiskScorer.SENSITIVE_PROCESSES]
        
        if triggered_tools:
            return f"CRITICAL - Lateral Movement / Discovery Tools ({', '.join(triggered_tools)})"
            
        return "Medium - Unusual Activity Post-Login"
