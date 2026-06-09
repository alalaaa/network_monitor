from devices.models import Device


def infer_device_type(device):
    text = " ".join([
        device.hostname or "",
        device.vendor or "",
        device.open_ports or "",
    ]).lower()

    rules = [
        (Device.DeviceType.ROUTER, ["router", "gateway", "fritz", "tplink", "tp-link", "mikrotik", "ubiquiti", "openwrt", "53 dns"]),
        (Device.DeviceType.PRINTER, ["printer", "drukarka", "hp ", "epson", "brother", "canon", "9100"]),
        (Device.DeviceType.CAMERA, ["camera", "kamera", "hikvision", "dahua", "rtsp", "554"]),
        (Device.DeviceType.TV, ["tv", "bravia", "chromecast", "roku", "samsung", "lg webos"]),
        (Device.DeviceType.PHONE, ["iphone", "android", "phone", "telefon", "samsung", "xiaomi", "huawei", "oneplus"]),
        (Device.DeviceType.LAPTOP, ["desktop", "laptop", "thinkpad", "macbook", "windows", "445 smb", "3389 rdp", "22 ssh"]),
        (Device.DeviceType.IOT, ["esp", "iot", "shelly", "tuya", "sonoff", "home", "smart"]),
    ]
    for device_type, needles in rules:
        if any(needle in text for needle in needles):
            return device_type
    return Device.DeviceType.UNKNOWN


def build_device_assistant(device):
    inferred_type = infer_device_type(device)
    confidence = "niska"
    reasons = []
    actions = []

    if device.device_type != Device.DeviceType.UNKNOWN:
        title = f"Oznaczone jako: {device.get_device_type_display()}"
        confidence = "wysoka"
        reasons.append("Typ zostal ustawiony recznie, wiec traktuje go jako najbardziej wiarygodny.")
    elif inferred_type != Device.DeviceType.UNKNOWN:
        title = f"Prawdopodobnie: {Device.DeviceType(inferred_type).label}"
        confidence = "srednia"
        reasons.append("Wniosek wynika z nazwy hosta, producenta albo wykrytych portow.")
    else:
        title = "Nie da sie jeszcze pewnie rozpoznac urzadzenia"
        reasons.append("Brakuje czytelnej nazwy, producenta albo charakterystycznych portow.")

    if device.vendor:
        reasons.append(f"Producent: {device.vendor}.")
    if device.hostname:
        reasons.append(f"Nazwa hosta: {device.hostname}.")
    if device.open_ports:
        reasons.append(f"Otwarte porty: {device.open_ports}.")
    elif not device.ports_scanned_at:
        actions.append("Uruchom skan portow, jesli chcesz lepiej rozpoznac uslugi urzadzenia.")

    if not device.label:
        actions.append("Nadaj wlasna nazwe, zeby latwiej rozpoznawac je w przyszlych skanach.")
    if not device.is_known:
        actions.append("Jesli to Twoje urzadzenie, oznacz je jako znane.")
    if device.device_type == Device.DeviceType.UNKNOWN and inferred_type != Device.DeviceType.UNKNOWN:
        actions.append("Zapisz sugerowany typ albo wybierz inny recznie.")
    if not actions:
        actions.append("Urzadzenie jest opisane wystarczajaco dobrze do dalszego monitorowania.")

    return {
        "title": title,
        "confidence": confidence,
        "suggested_type": inferred_type,
        "reasons": reasons,
        "actions": actions,
    }
