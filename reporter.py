import json

class XDRReporter:
    @staticmethod
    def print_timeline(chains, scoring_module):
        print("\n" + "="*60)
        print(" PROJECT-VIGIL: XDR CORRELATION REPORT")
        print("="*60 + "\n")
        
        for i, chain in enumerate(chains, 1):
            login = chain['login_event']
            processes = chain['endpoint_events']
            risk = scoring_module.calculate_risk(chain)
            
            print(f"INCIDENT #{i} | RISK: {risk}")
            print(f"  [{login['Timestamp']}] USER '{login['User_ID']}' logged in from {login['Location']} ({login['Source_IP']})")
            
            if processes:
                for p in processes:
                    print(f"  [{p['Timestamp']}] EXECUTED: {p['Process_Name']} {p['Command_Arguments']}")
            else:
                print("  (No subsequent endpoint activity detected)")
            
            print("-" * 40)

    @staticmethod
    def export_json(chains, scoring_module, filename="xdr_alerts.json"):
        final_alerts = []
        for chain in chains:
            alert = chain.copy()
            alert['risk_score'] = scoring_module.calculate_risk(chain)
            # Serialize timestamps
            alert['login_event']['Timestamp'] = alert['login_event']['Timestamp'].isoformat()
            for p in alert['endpoint_events']:
                p['Timestamp'] = p['Timestamp'].isoformat()
            final_alerts.append(alert)
            
        with open(filename, 'w') as f:
            json.dump(final_alerts, f, indent=4)
        print(f"\n[+] Full XDR forensic data exported to {filename}")
