import socket
import ipaddress
from scapy.all import ARP, Ether, srp


def detect_local_network() -> str:
    """Wykrywa lokalną sieć na podstawie adresu IP interfejsu wychodzącego."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
    except OSError:
        return '192.168.1.0/24'
    finally:
        s.close()
    network = ipaddress.IPv4Network(f'{local_ip}/24', strict=False)
    return str(network)


def get_vendor(mac: str) -> str:
    oui = mac.upper().replace(':', '').replace('-', '')[:6]
    try:
        with open('scanner/data/oui.txt', 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if line.startswith(oui):
                    parts = line.split('\t')
                    if len(parts) >= 3:
                        return parts[2].strip()
    except FileNotFoundError:
        pass
    return ''


def get_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return ''


def scan_network(network: str = '192.168.1.0/24') -> list[dict]:
    try:
        ipaddress.ip_network(network, strict=False)
    except ValueError as exc:
        raise ValueError(f"Niepoprawny zakres sieci: {network}. Uzyj formatu np. 192.168.1.0/24.") from exc

    arp_request = ARP(pdst=network)
    broadcast   = Ether(dst='ff:ff:ff:ff:ff:ff')
    packet      = broadcast / arp_request
    try:
        answered, _ = srp(packet, timeout=3, verbose=False)
    except PermissionError as exc:
        raise RuntimeError("Brak uprawnien do skanowania ARP. Uruchom terminal jako administrator i upewnij sie, ze Npcap jest zainstalowany.") from exc
    except OSError as exc:
        raise RuntimeError(f"Nie udalo sie wykonac skanu ARP: {exc}") from exc

    devices = []
    for _, response in answered:
        mac = response.hwsrc.lower()
        ip  = response.psrc
        devices.append({
            'ip':       ip,
            'mac':      mac,
            'hostname': get_hostname(ip),
            'vendor':   get_vendor(mac),
        })
    return devices
