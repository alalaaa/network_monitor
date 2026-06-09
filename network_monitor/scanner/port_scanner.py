import socket


COMMON_PORTS = {
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    110: 'POP3',
    139: 'NetBIOS',
    143: 'IMAP',
    443: 'HTTPS',
    445: 'SMB',
    5000: 'UPnP/AirPlay',
    5357: 'WSDAPI',
    62078: 'iPhone sync',
    3389: 'RDP',
    8080: 'HTTP-alt',
}


def parse_ports(value):
    ports = []
    for item in str(value or '').split(','):
        item = item.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports


def scan_common_ports(ip_address, ports=None, timeout=0.9):
    if not ip_address:
        return {
            'open_ports': [],
            'checked': 0,
            'closed_or_filtered': 0,
            'errors': 0,
            'status': 'Brak adresu IP.',
        }

    selected_ports = ports or list(COMMON_PORTS.keys())
    open_ports = []
    errors = 0

    for port in selected_ports:
        service = COMMON_PORTS.get(port, 'custom')
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((str(ip_address), port))
            if result == 0:
                open_ports.append({'port': port, 'service': service})
        except OSError:
            errors += 1
        finally:
            sock.close()

    checked = len(selected_ports)
    closed_or_filtered = checked - len(open_ports) - errors

    if open_ports:
        status = f"Otwarte: {len(open_ports)} z {checked} sprawdzonych portow."
    elif errors == checked:
        status = "Nie udalo sie polaczyc z hostem. Mozliwe: firewall, inna podsiec albo host nie odpowiada."
    else:
        status = f"Brak otwartych typowych portow. Sprawdzono {checked}; zamkniete/filtrowane: {closed_or_filtered}."

    return {
        'open_ports': open_ports,
        'checked': checked,
        'closed_or_filtered': closed_or_filtered,
        'errors': errors,
        'status': status,
    }
