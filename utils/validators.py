import ipaddress
from typing import Tuple


def validate_ip(ip_string: str) -> Tuple[bool, str]:
    """
    Validates whether a given string is a valid IPv4 or IPv6 address.

    Args:
        ip_string (str): The IP address entered by the user.

    Returns:
        Tuple[bool, str]: (True/False, message describing the result or error)
    """
    if not ip_string or not isinstance(ip_string, str):
        return False, "IP address cannot be empty."

    cleaned = ip_string.strip()

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        version = f"IPv{ip_obj.version}"
        return True, f"Valid {version} address."
    except ValueError:
        return False, f"'{cleaned}' is not a valid IPv4 or IPv6 address."


def get_ip_type(ip_string: str) -> str:
    """
    Determines whether a valid IP address is Public, Private, Loopback, or Reserved.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_string.strip())
        if ip_obj.is_loopback:
            return "Loopback"
        if ip_obj.is_private:
            return "Private"
        if ip_obj.is_multicast:
            return "Multicast"
        if ip_obj.is_reserved:
            return "Reserved"
        if ip_obj.is_link_local:
            return "Link-Local"
        return "Public"
    except ValueError:
        return "Invalid"
