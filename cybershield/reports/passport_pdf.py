"""Branded PDF Hardware Digital Passport exporter (preserves unavailable markers honestly)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cybershield.core.time_utils import format_local, utc_now_iso
from cybershield.database.connection import Database


def export_hardware_passport_pdf(db: Database, device_uuid: str, output_path: Path, tz_name: str = "local") -> Path:
    """Export a single device's consolidated lifetime Hardware Security Passport to PDF."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    row = db.fetch_one("SELECT * FROM hardware_devices WHERE device_uuid = ?", (device_uuid,))
    if not row:
        raise LookupError(f"Device not found: {device_uuid}")
    d = dict(row)

    sess_count = db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE device_uuid = ?", (device_uuid,))
    total_dur = db.fetch_scalar("SELECT COALESCE(SUM(duration_seconds), 0) FROM device_sessions WHERE device_uuid = ?", (device_uuid,), default=0.0)
    alerts = db.fetch_all("SELECT created_at, rule_id, severity, title, status FROM security_alerts WHERE asset_id = ? ORDER BY created_at DESC LIMIT 15", (device_uuid,))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(output_path), pagesize=A4, title=f"Hardware Passport — {d.get('name')}")
    styles = getSampleStyleSheet()

    def _v(x: Any) -> str:
        return "Unavailable" if x is None or x == "" else str(x)

    summary_rows = [
        ["Field", "Value"],
        ["Device Name", _v(d.get("name"))],
        ["Device UUID", device_uuid],
        ["Asset Tag / Owner / Dept", f"{_v(d.get('asset_tag'))} / {_v(d.get('owner'))} / {_v(d.get('department'))}"],
        ["Manufacturer / Model", f"{_v(d.get('manufacturer'))} / {_v(d.get('model'))}"],
        ["Hardware Class / Bus", f"{_v(d.get('hardware_class'))} / {_v(d.get('bus_type'))}"],
        ["Serial / Instance ID", _v(d.get("serial_number") or d.get("instance_id"))],
        ["Hardware Revision / Firmware", f"{_v(d.get('hardware_revision'))} / {_v(d.get('firmware_version'))}"],
        ["First / Last Observed", f"{format_local(d.get('first_observed'), tz_name)}  ->  {format_local(d.get('last_observed'), tz_name)}"],
        ["Total Sessions / Duration", f"{sess_count} session(s), {round(float(total_dur or 0), 1)} s"],
        ["Approval / Integrity Status", f"{_v(d.get('approval_status'))} / {_v(d.get('integrity_status'))}"],
        ["Identity Confidence / Risk", f"{_v(d.get('identity_confidence'))} / {_v(d.get('risk_score'))}"],
    ]
    tbl = Table(summary_rows, colWidths=[180, 320])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142136")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#263954")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))

    elems: list[Any] = [
        Paragraph("Centorion Consultancies — Hardware Digital Passport", styles["Title"]),
        Paragraph(f"CyberShield Sentinel Pro v1.2.0 | Exported (UTC): {utc_now_iso()}", styles["Normal"]),
        Spacer(1, 12),
        tbl,
        Spacer(1, 14),
        Paragraph("Associated Security Alerts", styles["Heading2"]),
    ]
    a_rows = [["Timestamp", "Rule", "Severity", "Title", "Status"]]
    for a in alerts:
        a_rows.append([format_local(a[0], tz_name)[:19], str(a[1]), str(a[2]), str(a[3])[:38], str(a[4])])
    if len(a_rows) == 1:
        a_rows.append(["-", "-", "-", "No security alerts linked to this device.", "-"])
    at = Table(a_rows, colWidths=[110, 55, 65, 200, 65])
    at.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0E1728")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    elems.append(at)
    doc.build(elems)
    return output_path
