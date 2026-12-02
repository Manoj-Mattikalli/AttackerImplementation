import random


def generate_slowloris_features(sample_count):

    samples = []

    for _ in range(sample_count):

        sample = {
            "protocol": "TCP",
            "unique_destination_ports": 1,
            "connection_duration": random.uniform(30, 120),
            "packet_size": random.randint(40, 100),
            "packets_per_second": random.uniform(0.1, 1),
            "http_request_complete": False,
            "label": "slowloris"
        }

        samples.append(sample)

    return samples