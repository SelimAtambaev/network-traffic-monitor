import psutil


def format_address(address):
    if not address:
        return "-", "-"
    return address.ip, str(address.port)


def get_process_name(pid):
    if not pid:
        return "Unknown"

    try:
        return psutil.Process(pid).name()
    except psutil.Error:
        return "AccessDenied"


def is_external_ip(ip_address):
    if ip_address == "-":
        return False

    local_prefixes = (
        "127.",
        "192.168.",
        "10.",
        "172.16.",
        "172.17.",
        "172.18.",
        "172.19.",
        "172.20.",
        "172.21.",
        "172.22.",
        "172.23.",
        "172.24.",
        "172.25.",
        "172.26.",
        "172.27.",
        "172.28.",
        "172.29.",
        "172.30.",
        "172.31.",
        "::1",
        "fe80:"
    )

    return not ip_address.startswith(local_prefixes)
