"""Generate branded PDF, CSV, JSON, and HTML security reports offline with optional identifier redaction."""

from __future__ import annotations

import csv
import html
import json
import uuid
from pathlib import Path
from typing import Any

from cybershield.core.time_utils import utc_now, utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.crypto import compute_file_sha256
from cybershield.security.secrets import redact_dict, redact_identifier


class ReportGenerator:
    def __init__(self, db: Database, reports_dir: Path, organization: str = "Centorion Consultancies") -> None:
        self.db = db
        self.reports_dir = reports_dir
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.organization = organization

    def collect_report_data(self, report_type: str, redact_ids: bool = False) -> dict[str, Any]:
        devices = [dict(r) for r in self.db.fetch_all("SELECT * FROM hardware_devices ORDER BY hardware_class, name")]
        net_assets = [dict(r) for r in self.db.fetch_all("SELECT * FROM network_assets ORDER BY last_observed DESC")]
        infra = [dict(r) for r in self.db.fetch_all("SELECT * FROM managed_infrastructure ORDER BY name")]
        diffs = [dict(r) for r in self.db.fetch_all("SELECT * FROM configuration_differences ORDER BY observed_at DESC LIMIT 200")]
        alerts = [dict(r) for r in self.db.fetch_all("SELECT * FROM security_alerts ORDER BY created_at DESC LIMIT 200")]
        events = [dict(r) for r in self.db.fetch_all("SELECT * FROM security_events ORDER BY timestamp DESC LIMIT 500")]
        fw = [dict(r) for r in self.db.fetch_all("SELECT * FROM firmware_inventory ORDER BY device_name")]
        inspections = [dict(r) for r in self.db.fetch_all("SELECT * FROM physical_inspections ORDER BY inspection_date DESC")]
        audits = [dict(r) for r in self.db.fetch_all("SELECT * FROM administrative_audit ORDER BY timestamp DESC LIMIT 200")]

        if redact_ids:
            for d in devices:
                d["serial_number"] = redact_identifier(d.get("serial_number"))
                d["mac_address"] = redact_identifier(d.get("mac_address"))
            for n in net_assets:
                n["mac_address"] = redact_identifier(n.get("mac_address"))

        return redact_dict({
            "report_id": str(uuid.uuid4()),
            "organization": self.organization,
            "product": "CyberShield Sentinel Pro v1.0.0",
            "report_type": report_type,
            "generated_at": utc_now_iso(),
            "redacted": redact_ids,
            "executive_summary": {
                "hardware_devices": len(devices),
                "network_assets": len(net_assets),
                "managed_infrastructure": len(infra),
                "open_alerts": sum(1 for a in alerts if a.get("status") == "open"),
                "config_differences": len(diffs),
                "firmware_records": len(fw),
                "pending_inspections": sum(1 for i in inspections if "pending" in str(i.get("status", "")).lower()),
                "events_included": len(events),
            },
            "monitoring_limitations": (
                "Software cannot detect completely passive hardware interposers, hidden spy chips "
                "exposing no digital interface, or modified firmware retaining identical version numbers "
                "without independent hardware-backed attestation. Missing evidence is never treated as secure."
            ),
            "hardware_devices": devices,
            "network_assets": net_assets,
            "managed_infrastructure": infra,
            "configuration_differences": diffs,
            "security_alerts": alerts,
            "security_events": events,
            "firmware_inventory": fw,
            "physical_inspections": inspections,
            "administrative_audit": audits,
        })

    def generate(
        self,
        report_type: str = "executive_summary",
        fmt: str = "json",
        *,
        redact_ids: bool = False,
        generated_by: str = "local-admin",
    ) -> Path:
        fmt = fmt.lower()
        data = self.collect_report_data(report_type, redact_ids=redact_ids)
        stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
        safe_type = report_type.replace(" ", "_").lower()
        out_path = self.reports_dir / f"cybershield_{safe_type}_{stamp}.{fmt}"

        if fmt == "json":
            out_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        elif fmt == "csv":
            self._write_csv(out_path, data)
        elif fmt == "html":
            self._write_html(out_path, data)
        elif fmt == "pdf":
            self._write_pdf(out_path, data)
        else:
            raise ValueError(f"Unsupported report format: {fmt}")

        digest = compute_file_sha256(out_path)
        self.db.execute(
            """
            INSERT INTO report_history
                (report_uuid, report_type, format, file_path, sha256_digest, generated_by, redacted, generated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (data["report_id"], report_type, fmt, str(out_path), digest, generated_by, 1 if redact_ids else 0, data["generated_at"]),
        )
        return out_path

    @staticmethod
    def _write_csv(out_path: Path, data: dict[str, Any]) -> None:
        rows = data["hardware_devices"]
        if data["report_type"] in ("router_config", "configuration_comparison"):
            rows = data["configuration_differences"]
        elif data["report_type"] == "network_inventory":
            rows = data["network_assets"]
        elif data["report_type"] == "security_alerts":
            rows = data["security_alerts"]
        elif data["report_type"] == "firmware_integrity":
            rows = data["firmware_inventory"]

        def _csv_safe(val: Any) -> Any:
            if isinstance(val, str) and val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
                return "'" + val
            return val

        fieldnames = list(rows[0].keys()) if rows else ["notice"]
        with out_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            if rows:
                for r in rows:
                    writer.writerow({k: _csv_safe(v) for k, v in r.items()})
            else:
                writer.writerow({"notice": "No records available for selected report type."})

    @staticmethod
    def _write_html(out_path: Path, data: dict[str, Any]) -> None:
        summary_cards = "".join(
            f"<div class='card'><div class='val'>{html.escape(str(v))}</div>"
            f"<div class='lbl'>{html.escape(k.replace('_', ' ').title())}</div></div>"
            for k, v in data["executive_summary"].items()
        )
        alert_rows = "".join(
            f"<tr><td>{html.escape(str(a.get('created_at','')))}</td>"
            f"<td>{html.escape(str(a.get('asset_name','')))}</td>"
            f"<td>{html.escape(str(a.get('title','')))}</td>"
            f"<td>{html.escape(str(a.get('severity','')))}</td></tr>"
            for a in data["security_alerts"][:50]
        ) or "<tr><td colspan='4'>No alerts recorded.</td></tr>"
        doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>CyberShield Sentinel Pro — {html.escape(data['report_type'])}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#080F1E;color:#F1F5F9;margin:28px;}}
h1,h2{{color:#38BDF8;}} .meta{{color:#94A3B8;font-size:13px;margin-bottom:18px;}}
.grid{{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0;}}
.card{{background:#142136;border:1px solid #263954;border-radius:8px;padding:12px 18px;min-width:160px;}}
.val{{font-size:24px;font-weight:700;}} .lbl{{font-size:12px;color:#94A3B8;}}
table{{width:100%;border-collapse:collapse;margin-top:12px;background:#0E1728;}}
th,td{{border:1px solid #263954;padding:8px 10px;text-align:left;font-size:13px;}}
th{{background:#142136;color:#38BDF8;}}
.note{{background:#142136;border-left:4px solid #F59E0B;padding:12px;margin-top:24px;font-size:13px;color:#CBD5E1;}}
</style></head><body>
<h1>{html.escape(data['organization'])} — CyberShield Sentinel Pro</h1>
<div class="meta">Report: {html.escape(data['report_type'])} | ID: {html.escape(data['report_id'])} | Generated: {html.escape(data['generated_at'])} | Redacted: {data['redacted']}</div>
<div class="grid">{summary_cards}</div>
<h2>Recent Security Alerts</h2>
<table><thead><tr><th>Timestamp (UTC)</th><th>Asset</th><th>Title</th><th>Severity</th></tr></thead><tbody>{alert_rows}</tbody></table>
<div class="note"><strong>Monitoring Limitations:</strong> {html.escape(data['monitoring_limitations'])}</div>
</body></html>"""
        out_path.write_text(doc, encoding="utf-8")

    @staticmethod
    def _write_pdf(out_path: Path, data: dict[str, Any]) -> None:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

        doc = SimpleDocTemplate(str(out_path), pagesize=A4, title="CyberShield Sentinel Pro Report")
        styles = getSampleStyleSheet()
        elems: list[Any] = [
            Paragraph(f"{data['organization']} — CyberShield Sentinel Pro", styles["Title"]),
            Paragraph(
                f"Report Type: {data['report_type']} | ID: {data['report_id']}<br/>"
                f"Generated (UTC): {data['generated_at']} | Redacted: {data['redacted']}",
                styles["Normal"],
            ),
            Spacer(1, 12),
            Paragraph("Executive Summary", styles["Heading2"]),
        ]
        sum_rows = [["Metric", "Count"]] + [
            [k.replace("_", " ").title(), str(v)] for k, v in data["executive_summary"].items()
        ]
        t = Table(sum_rows, colWidths=[280, 120])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142136")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#263954")),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
        ]))
        elems.extend([t, Spacer(1, 14), Paragraph("Recent Security Alerts", styles["Heading2"])])

        alert_rows = [["Timestamp", "Asset", "Alert", "Severity"]]
        for a in data["security_alerts"][:30]:
            alert_rows.append([
                str(a.get("created_at", ""))[:19],
                str(a.get("asset_name", ""))[:26],
                str(a.get("title", ""))[:36],
                str(a.get("severity", "")),
            ])
        if len(alert_rows) == 1:
            alert_rows.append(["-", "-", "No security alerts recorded.", "-"])
        at = Table(alert_rows, colWidths=[110, 120, 190, 70])
        at.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0E1728")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        elems.extend([
            at, Spacer(1, 16),
            Paragraph("Monitoring Limitations", styles["Heading3"]),
            Paragraph(data["monitoring_limitations"], styles["Normal"]),
        ])

        def _add_page_number(canvas: Any, _doc: Any) -> None:
            canvas.saveState()
            canvas.setFont("Helvetica", 8)
            canvas.drawRightString(A4[0] - 40, 24, f"Page {canvas.getPageNumber()} — CyberShield Sentinel Pro")
            canvas.restoreState()

        doc.build(elems, onFirstPage=_add_page_number, onLaterPages=_add_page_number)
