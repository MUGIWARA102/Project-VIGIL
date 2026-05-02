import os
from data_generator import generate_telemetry
from engine import XDREngine
from scoring import RiskScorer
from reporter import XDRReporter

def main():
    print("Project-VIGIL: Starting XDR Simulation...")
    
    # 1. Ensure data exists
    if not os.path.exists("auth_logs.csv"):
        generate_telemetry()
        
    # 2. Ingest and Correlate
    engine = XDREngine("auth_logs.csv", "endpoint_logs.csv")
    chains = engine.correlate()
    
    # 3. Report
    reporter = XDRReporter()
    scorer = RiskScorer()
    
    reporter.print_timeline(chains, scorer)
    reporter.export_json(chains, scorer)

if __name__ == "__main__":
    main()
