from scripts.slowloris_simulator import (
    generate_slowloris_features
)


def execute_slowloris(sample_count):

    print("\n==========================================")
    print("          AI ATTACKER SIMULATOR")
    print("==========================================")

    print("\nSCENARIO: SLOWLORIS SIMULATION")
    print("------------------------------------------")

    print(f"Samples : {sample_count}")
    print("Mode    : Synthetic telemetry")

    if not isinstance(sample_count, int) or sample_count <= 0:

        return {
            "success": False,
            "error": "Invalid sample count"
        }

    samples = generate_slowloris_features(
        sample_count
    )

    for index, sample in enumerate(samples, 1):

        print(f"\nSample {index}")
        print(sample)

    print("\n[+] Simulation completed")

    return {
        "success": True,
        "attack_type": "slowloris",
        "samples": samples
    }