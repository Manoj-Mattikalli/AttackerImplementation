
import ipaddress
import time
import urllib.request
import urllib.error


def run_ddos_simulation(config):
    """
    Controlled HTTP traffic simulation for an authorized lab.
    Uses the target and port supplied by config.json.
    """

    target = config.get("target")
    port = int(config.get("port", 8080))
    duration = int(config.get("ddos_duration", 15))
    requests_per_second = float(
        config.get("ddos_requests_per_second", 2)
    )
    max_requests = int(config.get("ddos_max_requests", 30))
    timeout = int(config.get("ddos_timeout", 3))

    # Validate the target address.
    try:
        target_ip = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Target must be a valid IP address.")

    # Keep this simulator restricted to local/private lab networks.
    if not (target_ip.is_private or target_ip.is_loopback):
        raise ValueError(
            "Only private or loopback lab IP addresses are allowed."
        )

    # Enforce conservative safety limits.
    if not 1 <= port <= 65535:
        raise ValueError("Invalid target port.")

    if not 1 <= duration <= 30:
        raise ValueError("Duration must be between 1 and 30 seconds.")

    if not 0 < requests_per_second <= 5:
        raise ValueError("Request rate must be between 0 and 5 per second.")

    if not 1 <= max_requests <= 150:
        raise ValueError("Maximum requests must be between 1 and 150.")

    if not 1 <= timeout <= 10:
        raise ValueError("Timeout must be between 1 and 10 seconds.")

    url = f"http://{target}:{port}/"

    print("\n==========================================")
    print("       CONTROLLED HTTP TRAFFIC TEST")
    print("==========================================")
    print(f"Target       : {target}")
    print(f"Port         : {port}")
    print(f"Duration     : {duration} seconds")
    print(f"Request rate : {requests_per_second} per second")
    print(f"Max requests : {max_requests}")
    print("------------------------------------------")

    sent = 0
    successful = 0
    failed = 0

    interval = 1.0 / requests_per_second
    start_time = time.monotonic()

    while sent < max_requests:
        elapsed = time.monotonic() - start_time

        if elapsed >= duration:
            break

        request = urllib.request.Request(
            url,
            headers={"User-Agent": "Firewall-Lab-Traffic-Test"}
        )

        try:
            with urllib.request.urlopen(
                request, timeout=timeout
            ) as response:
                print(
                    f"Request {sent + 1}: HTTP {response.status}"
                )
                successful += 1

        except urllib.error.HTTPError as error:
            print(f"Request {sent + 1}: HTTP {error.code}")
            successful += 1

        except Exception as error:
            print(f"Request {sent + 1}: Failed - {error}")
            failed += 1

        sent += 1

        next_request_time = start_time + sent * interval
        remaining = next_request_time - time.monotonic()

        if remaining > 0:
            time.sleep(remaining)

    print("\n--------------- SUMMARY ----------------")
    print(f"Total requests : {sent}")
    print(f"Successful     : {successful}")
    print(f"Failed         : {failed}")
    print("Simulation completed.")
    print("----------------------------------------")

    return {
        "success": True,
        "target": target,
        "port": port,
        "total_requests": sent,
        "successful": successful,
        "failed": failed
    }
