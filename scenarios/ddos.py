
from scripts.ddos_simulator import run_ddos_simulation


def execute_ddos(config):
    print("\n==========================================")
    print("          AI ATTACKER SIMULATOR")
    print("==========================================")
    print("\nSCENARIO: CONTROLLED HTTP TRAFFIC SIMULATION")
    print("------------------------------------------")

    try:
        result = run_ddos_simulation(config)
        return result

    except (ValueError, TypeError) as error:
        print(f"\n[!] Configuration error: {error}")
        return {
            "success": False,
            "error": str(error)
        }
