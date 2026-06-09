from devices.models import PacketEvent


def _packet_to_event(packet):
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP

    if packet.haslayer(ARP):
        arp = packet[ARP]
        return {
            'protocol': 'ARP',
            'source': f'{arp.psrc} / {arp.hwsrc}',
            'destination': f'{arp.pdst} / {arp.hwdst}',
            'summary': 'ARP request/response',
        }

    if packet.haslayer(ICMP) and packet.haslayer(IP):
        ip = packet[IP]
        return {
            'protocol': 'ICMP',
            'source': ip.src,
            'destination': ip.dst,
            'summary': 'Ping / ICMP traffic',
        }

    if packet.haslayer(DNS) and packet.haslayer(IP):
        ip = packet[IP]
        query = ''
        if packet.haslayer(DNSQR):
            raw_query = packet[DNSQR].qname
            query = raw_query.decode(errors='ignore').rstrip('.') if isinstance(raw_query, bytes) else str(raw_query)
        return {
            'protocol': 'DNS',
            'source': ip.src,
            'destination': ip.dst,
            'summary': query or 'DNS traffic',
        }

    if packet.haslayer(TCP) and packet.haslayer(IP):
        tcp = packet[TCP]
        if tcp.sport == 80 or tcp.dport == 80:
            ip = packet[IP]
            return {
                'protocol': 'HTTP',
                'source': f'{ip.src}:{tcp.sport}',
                'destination': f'{ip.dst}:{tcp.dport}',
                'summary': 'HTTP traffic',
            }

    if packet.haslayer(UDP) and packet.haslayer(IP):
        udp = packet[UDP]
        if udp.sport == 53 or udp.dport == 53:
            ip = packet[IP]
            return {
                'protocol': 'DNS',
                'source': f'{ip.src}:{udp.sport}',
                'destination': f'{ip.dst}:{udp.dport}',
                'summary': 'DNS traffic',
            }

    return None


def capture_selected_packets(timeout=8, limit=80):
    try:
        from scapy.sendrecv import sniff
    except Exception as exc:
        return {'ok': False, 'seen': 0, 'saved': 0, 'error': f'Scapy nie jest dostepne: {exc}'}

    seen_count = 0
    saved_count = 0

    def handle_packet(packet):
        nonlocal seen_count, saved_count
        event = _packet_to_event(packet)
        if not event:
            return

        seen_count += 1
        if saved_count >= limit:
            return

        PacketEvent.objects.create(**event)
        saved_count += 1

    try:
        sniff(
            filter='arp or icmp or udp port 53 or tcp port 80',
            prn=handle_packet,
            store=False,
            timeout=timeout,
        )
    except PermissionError as exc:
        return {
            'ok': False,
            'seen': seen_count,
            'saved': saved_count,
            'error': 'Brak uprawnien. Uruchom PowerShell jako administrator i sprawdz Npcap.',
        }
    except Exception as exc:
        return {'ok': False, 'seen': seen_count, 'saved': saved_count, 'error': str(exc)}

    return {'ok': True, 'seen': seen_count, 'saved': saved_count, 'error': ''}
