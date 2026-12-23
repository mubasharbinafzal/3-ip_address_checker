import socket
import requests


def get_local_ip() -> str:
    """
    Retrieves the local network IP address of the current machine.
    Uses a UDP socket connection trick that does not actually transmit data.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Connects to a public DNS IP purely to let the OS select the outbound interface
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
        return local_ip
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def get_public_ip(timeout: int = 5) -> str:
    """
    Retrieves the public IP address using the ipify API.
    Falls back gracefully if offline or blocked.
    """
    services = [
        "https://api.ipify.org?format=json",
        "https://api64.ipify.org?format=json",
    ]
    for url in services:
        try:
            response = requests.get(url, timeout=timeout)
            response.raise_for_status()
            data = response.json()
            ip = data.get("ip")
            if ip:
                return ip
        except requests.RequestException:
            continue

    return "Unavailable (Offline)"
