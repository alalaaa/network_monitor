from datetime import datetime


def _clean(text):
    value = str(text or "")
    replacements = {
        "ą": "a", "ć": "c", "ę": "e", "ł": "l", "ń": "n", "ó": "o", "ś": "s", "ż": "z", "ź": "z",
        "Ą": "A", "Ć": "C", "Ę": "E", "Ł": "L", "Ń": "N", "Ó": "O", "Ś": "S", "Ż": "Z", "Ź": "Z",
    }
    for source, target in replacements.items():
        value = value.replace(source, target)
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text, limit):
    words = str(text or "").split()
    lines = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if len(candidate) > limit and current:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines or [""]


class SimplePdf:
    def __init__(self):
        self.pages = []
        self.commands = []
        self.y = 780
        self.page_no = 0
        self.new_page()

    def new_page(self):
        if getattr(self, "commands", None):
            self.pages.append("\n".join(self.commands))
        self.page_no += 1
        self.commands = [
            "0.96 0.92 0.87 rg 0 0 595 842 re f",
            "1 1 1 rg 42 42 511 758 re f",
            "0.08 0.07 0.07 rg",
        ]
        self.y = 760
        self.text(48, 32, f"Network Monitor / strona {self.page_no}", size=8, color=(0.45, 0.40, 0.35))

    def ensure_space(self, height):
        if self.y - height < 70:
            self.new_page()

    def text(self, x, y, text, size=11, bold=False, color=(0.08, 0.07, 0.07)):
        font = "F2" if bold else "F1"
        r, g, b = color
        self.commands.append(f"{r:.3f} {g:.3f} {b:.3f} rg BT /{font} {size} Tf {x} {y} Td ({_clean(text)}) Tj ET")

    def line(self, x1, y1, x2, y2, color=(0.86, 0.80, 0.74)):
        r, g, b = color
        self.commands.append(f"{r:.3f} {g:.3f} {b:.3f} RG {x1} {y1} m {x2} {y2} l S")

    def box(self, x, y, width, height, fill=(0.98, 0.96, 0.93), stroke=(0.88, 0.82, 0.76)):
        fr, fg, fb = fill
        sr, sg, sb = stroke
        self.commands.append(f"{fr:.3f} {fg:.3f} {fb:.3f} rg {sr:.3f} {sg:.3f} {sb:.3f} RG {x} {y} {width} {height} re B")

    def title(self, text):
        self.ensure_space(46)
        self.text(48, self.y, text, size=24, bold=True)
        self.y -= 34

    def subtitle(self, text):
        self.ensure_space(24)
        self.text(48, self.y, text, size=10, color=(0.45, 0.40, 0.35))
        self.y -= 24

    def section(self, text):
        self.ensure_space(34)
        self.y -= 6
        self.text(48, self.y, text, size=15, bold=True)
        self.line(48, self.y - 8, 545, self.y - 8)
        self.y -= 26

    def metric_row(self, metrics):
        self.ensure_space(74)
        x = 48
        width = 94
        for label, value in metrics:
            self.box(x, self.y - 54, width, 54)
            self.text(x + 10, self.y - 20, label, size=8, color=(0.45, 0.40, 0.35))
            self.text(x + 10, self.y - 43, value, size=19, bold=True)
            x += width + 6
        self.y -= 72

    def paragraph(self, text, limit=92):
        lines = _wrap(text, limit)
        self.ensure_space(16 * len(lines))
        for line in lines:
            self.text(48, self.y, line, size=10, color=(0.20, 0.18, 0.16))
            self.y -= 14
        self.y -= 4

    def table(self, headers, rows, widths):
        header_height = 22
        row_height = 34
        self.ensure_space(header_height + row_height)
        x = 48
        self.box(48, self.y - header_height + 5, sum(widths), header_height, fill=(0.10, 0.09, 0.08), stroke=(0.10, 0.09, 0.08))
        for header, width in zip(headers, widths):
            self.text(x + 5, self.y - 10, header, size=8, bold=True, color=(1, 1, 1))
            x += width
        self.y -= header_height

        for row in rows:
            self.ensure_space(row_height)
            x = 48
            self.box(48, self.y - row_height + 4, sum(widths), row_height, fill=(1, 0.99, 0.97), stroke=(0.91, 0.86, 0.80))
            for value, width in zip(row, widths):
                lines = _wrap(value, max(8, int(width / 5.6)))[:2]
                offset = 0
                for line in lines:
                    self.text(x + 5, self.y - 10 - offset, line, size=8, color=(0.16, 0.14, 0.13))
                    offset += 10
                x += width
            self.y -= row_height
        self.y -= 8

    def build(self):
        self.pages.append("\n".join(self.commands))
        objects = []
        objects.append("<< /Type /Catalog /Pages 2 0 R >>")
        page_refs = " ".join(f"{3 + idx * 2} 0 R" for idx in range(len(self.pages)))
        objects.append(f"<< /Type /Pages /Kids [{page_refs}] /Count {len(self.pages)} >>")

        for idx, content in enumerate(self.pages):
            page_obj = 3 + idx * 2
            content_obj = page_obj + 1
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                f"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> "
                f"/F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> >> >> "
                f"/Contents {content_obj} 0 R >>"
            )
            encoded = content.encode("latin-1", "replace")
            objects.append(f"<< /Length {len(encoded)} >>\nstream\n{content}\nendstream")

        result = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(result))
            result.extend(f"{idx} 0 obj\n{obj}\nendobj\n".encode("latin-1", "replace"))
        xref = len(result)
        result.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("latin-1"))
        for offset in offsets[1:]:
            result.extend(f"{offset:010d} 00000 n \n".encode("latin-1"))
        result.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode("latin-1")
        )
        return bytes(result)


def build_network_report_pdf(context):
    pdf = SimplePdf()
    pdf.title("Raport audytu sieci")
    pdf.subtitle(f"Wygenerowano: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} / Siec: {context['network_address']}")
    pdf.metric_row([
        ("Wszystkie", str(context["devices_total"])),
        ("Znane", str(context["devices_known"])),
        ("Nieznane", str(context["devices_unknown"])),
        ("Blacklist", str(context["devices_blacklisted"])),
        ("Otwarte porty", str(context["devices_with_ports"])),
    ])

    pdf.section("Podsumowanie")
    pdf.paragraph(context["summary"])

    pdf.section("Rekomendacje")
    for recommendation in context["recommendations"]:
        pdf.paragraph(f"- {recommendation}")

    pdf.section("Urzadzenia")
    rows = [
        [
            str(device),
            device.get_device_type_display(),
            str(device.ip_address or "-"),
            "blacklist" if device.is_blacklisted else ("znane" if device.is_known else "nieznane"),
            device.open_ports or "-",
        ]
        for device in context["devices"]
    ]
    pdf.table(["Nazwa", "Typ", "IP", "Status", "Porty"], rows, [145, 75, 85, 75, 117])

    if context["alerts"]:
        pdf.section("Alerty")
        rows = [
            [
                alert.created_at.strftime("%Y-%m-%d %H:%M"),
                str(alert.device),
                alert.message,
            ]
            for alert in context["alerts"]
        ]
        pdf.table(["Czas", "Urzadzenie", "Wiadomosc"], rows, [110, 140, 247])

    return pdf.build()


def build_snapshot_report_pdf(snapshot, diff=None):
    pdf = SimplePdf()
    pdf.title("Raport snapshotu sieci")
    pdf.subtitle(f"Snapshot: {snapshot.created_at.strftime('%Y-%m-%d %H:%M:%S')} / Siec: {snapshot.network_address}")
    pdf.metric_row([
        ("Wszystkie", str(snapshot.devices_total)),
        ("Znane", str(snapshot.devices_known)),
        ("Nieznane", str(snapshot.devices_unknown)),
        ("Blacklist", str(snapshot.devices_blacklisted)),
        ("Bez typu", str(snapshot.devices_without_type)),
    ])

    if diff:
        pdf.section("Zmiany wzgledem poprzedniego snapshotu")
        if diff["has_changes"]:
            pdf.paragraph(f"Nowe urzadzenia: {len(diff['added'])}. Usuniete: {len(diff['removed'])}. Zmiany IP: {len(diff['ip_changed'])}. Zmiany statusu: {len(diff['status_changed'])}.")
            for item in diff["added"][:12]:
                pdf.paragraph(f"+ {item.get('name')} / {item.get('ip_address')} / {item.get('mac_address')}")
            for item in diff["removed"][:12]:
                pdf.paragraph(f"- {item.get('name')} / {item.get('ip_address')} / {item.get('mac_address')}")
            for item in diff["ip_changed"][:12]:
                pdf.paragraph(f"IP: {item['name']} {item['old_ip']} -> {item['new_ip']}")
        else:
            pdf.paragraph("Brak roznic wzgledem poprzedniego snapshotu.")

    pdf.section("Urzadzenia w snapshocie")
    rows = [
        [
            item.get("name", "-"),
            item.get("device_type", "-"),
            item.get("ip_address", "-"),
            "blacklist" if item.get("is_blacklisted") else ("znane" if item.get("is_known") else "nieznane"),
            item.get("open_ports") or "-",
        ]
        for item in snapshot.payload
    ]
    pdf.table(["Nazwa", "Typ", "IP", "Status", "Porty"], rows, [145, 75, 85, 75, 117])
    return pdf.build()
