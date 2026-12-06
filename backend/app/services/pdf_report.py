"""
On-Demand Graphical PDF Security Report Generator.

Generates a multi-page A4 PDF 1.4 security report with embedded charts
(Risk Score Breakdown bar chart + Explainable AI TreeSHAP diverging bar chart)
using Matplotlib PdfPages, with a pure-Python PDF fallback.
"""

from __future__ import annotations

import io
import os
import tempfile
import textwrap
from typing import Any, Dict, List

os.environ.setdefault("MPLCONFIGDIR", tempfile.gettempdir())


def _escape_pdf_text(text: str) -> str:
    safe = text.encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pure_python_pdf(lines: List[tuple[str, bool]]) -> bytes:
    """Minimal pure-Python PDF 1.4 fallback."""
    page_w, page_h = 595, 842
    margin_x, top_y, bottom_y = 48, 790, 55
    pages_ops: List[List[str]] = [[]]
    y = top_y

    for text, is_heading in lines:
        font_size = 13 if is_heading else 10
        line_height = 20 if is_heading else 14
        wrap_width = 72 if is_heading else 88
        for wline in textwrap.wrap(text, width=wrap_width) or [""]:
            if y - line_height < bottom_y:
                pages_ops.append([])
                y = top_y
            font_ref = "/F2" if is_heading else "/F1"
            pages_ops[-1].append(
                f"BT {font_ref} {font_size} Tf {margin_x} {y} Td ({_escape_pdf_text(wline)}) Tj ET"
            )
            y -= line_height
        if is_heading:
            y -= 4

    objects: List[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    f1_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    f2_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    pages_placeholder_id = add_obj(b"")
    page_ids: List[int] = []

    for ops in pages_ops:
        stream_bytes = "\n".join(ops).encode("latin-1", "replace")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_placeholder_id} 0 R /MediaBox [0 0 {page_w} {page_h}] "
            f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R >> >> /Contents {content_id} 0 R >>".encode(
                "ascii"
            )
        )
        page_ids.append(page_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_placeholder_id - 1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode(
        "ascii"
    )
    catalog_id = add_obj(f"<< /Type /Catalog /Pages {pages_placeholder_id} 0 R >>".encode("ascii"))

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(buf.tell())
        buf.write(f"{idx} 0 obj\n".encode("ascii"))
        buf.write(obj)
        buf.write(b"\nendobj\n")

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return buf.getvalue()


def _verdict_palette(verdict: str) -> tuple[str, str]:
    return {
        "SAFE": ("#16a34a", "#dcfce7"),
        "SUSPICIOUS": ("#d97706", "#fef3c7"),
        "UNSAFE": ("#dc2626", "#fee2e2"),
        "INCONCLUSIVE": ("#475569", "#e2e8f0"),
    }.get(verdict, ("#475569", "#e2e8f0"))


def _build_graphical_pdf(scan: Dict[str, Any]) -> bytes:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_pdf import PdfPages
    from matplotlib.patches import FancyBboxPatch

    verdict = str(scan.get("verdict") or "INCONCLUSIVE")
    accent_color, badge_bg = _verdict_palette(verdict)
    buf = io.BytesIO()

    with PdfPages(buf) as pdf:
        # ---------------- PAGE 1: Executive Summary & Risk Breakdown Chart ----------------
        fig = plt.figure(figsize=(8.27, 11.69), facecolor="#ffffff")

        # Top header band
        ax_hdr = fig.add_axes([0.0, 0.885, 1.0, 0.115])
        ax_hdr.set_facecolor("#0b1220")
        ax_hdr.set_xticks([])
        ax_hdr.set_yticks([])
        for sp in ax_hdr.spines.values():
            sp.set_visible(False)
        ax_hdr.text(0.06, 0.62, "SentinelAI Security Assessment Report", color="#f8fafc", fontsize=19, fontweight="bold")
        ax_hdr.text(
            0.06,
            0.25,
            f"Scan ID: {scan.get('scan_id', 'N/A')}   |   Analyzed (UTC): {scan.get('analyzed_at', scan.get('created_at', 'N/A'))}",
            color="#94a3b8",
            fontsize=9.5,
        )

        # Verdict Pill on Header
        pill = FancyBboxPatch(
            (0.74, 0.30), 0.21, 0.44,
            boxstyle="round,pad=0.02,rounding_size=0.06",
            facecolor=badge_bg, edgecolor=accent_color, linewidth=1.8,
            transform=ax_hdr.transAxes,
        )
        ax_hdr.add_patch(pill)
        ax_hdr.text(
            0.845, 0.52, verdict,
            color=accent_color, fontsize=12, fontweight="bold",
            ha="center", va="center", transform=ax_hdr.transAxes,
        )

        # Target summary block
        ax_meta = fig.add_axes([0.06, 0.76, 0.88, 0.105])
        ax_meta.axis("off")
        risk_val = scan.get("risk_score")
        conf_val = scan.get("model_confidence")
        conf_str = f"{round(float(conf_val) * 100, 1)}%" if conf_val is not None else "N/A"
        risk_str = f"{risk_val}/100" if risk_val is not None else "N/A"
        sanitized = "\n".join(textwrap.wrap(str(scan.get("sanitized_url", "N/A")), width=82)[:2])
        ax_meta.text(0.0, 0.82, f"Domain: {scan.get('domain', 'N/A')}", fontsize=11.5, fontweight="bold", color="#0f172a")
        ax_meta.text(0.0, 0.46, f"Sanitized URL: {sanitized}", fontsize=9.5, color="#334155")
        ax_meta.text(0.0, 0.12, f"Combined Risk Score: {risk_str}     |     ML Confidence: {conf_str}", fontsize=10.5, fontweight="bold", color=accent_color)

        # Chart 1: Risk Component Breakdown
        ax_risk = fig.add_axes([0.24, 0.50, 0.68, 0.21])
        breakdown = scan.get("score_breakdown") or {}
        labels = [
            "Combined Risk (R)",
            "ML Classifier (M)",
            "Threat Intel (T)",
            "URL / Domain Indicators (D)",
        ]
        raw_vals = [
            scan.get("risk_score"),
            breakdown.get("ml_risk"),
            breakdown.get("threat_risk"),
            breakdown.get("domain_indicator_risk"),
        ]
        plot_vals = [float(v) if v is not None else 0.0 for v in raw_vals]
        bar_colors = [
            "#dc2626" if v >= 70 else ("#d97706" if v >= 30 else "#16a34a")
            for v in plot_vals
        ]
        y_pos = list(range(len(labels)))[::-1]
        bars = ax_risk.barh(y_pos, plot_vals, color=bar_colors, height=0.55, edgecolor="#1e293b", linewidth=0.5)
        ax_risk.set_yticks(y_pos)
        ax_risk.set_yticklabels(labels, fontsize=9.5, color="#1e293b")
        ax_risk.set_xlim(0, 112)
        ax_risk.set_xlabel("Normalized Risk Score (0 – 100)", fontsize=9, color="#475569")
        ax_risk.set_title("Risk Score Breakdown (R = 0.50M + 0.30T + 0.20D)", fontsize=11, fontweight="bold", color="#0f172a", loc="left", pad=10)
        ax_risk.axvline(30, color="#d97706", linestyle="--", linewidth=0.9, alpha=0.7)
        ax_risk.axvline(70, color="#dc2626", linestyle="--", linewidth=0.9, alpha=0.7)
        ax_risk.grid(axis="x", linestyle=":", alpha=0.5)
        ax_risk.spines["top"].set_visible(False)
        ax_risk.spines["right"].set_visible(False)
        for bar, orig in zip(bars, raw_vals):
            txt = f"{orig:.1f}" if orig is not None else "UNKNOWN"
            ax_risk.text(bar.get_width() + 2, bar.get_y() + bar.get_height() / 2, txt, va="center", fontsize=9, fontweight="bold", color="#0f172a")

        # Assessment Reasons & Technical Checks
        ax_txt = fig.add_axes([0.06, 0.06, 0.88, 0.39])
        ax_txt.axis("off")
        y_cursor = 0.96
        ax_txt.text(0.0, y_cursor, "Key Assessment Reasons", fontsize=11.5, fontweight="bold", color="#0f172a")
        y_cursor -= 0.07
        for reason in (scan.get("reasons") or ["No specific indicators recorded."])[:6]:
            for line in textwrap.wrap(f"• {reason}", width=92):
                ax_txt.text(0.01, y_cursor, line, fontsize=9.5, color="#334155")
                y_cursor -= 0.055

        y_cursor -= 0.04
        ax_txt.text(0.0, y_cursor, "Technical Checks", fontsize=11.5, fontweight="bold", color="#0f172a")
        y_cursor -= 0.065
        checks = scan.get("checks") or {}
        for k, v in list(checks.items())[:8]:
            ax_txt.text(0.01, y_cursor, f"• {k}: {v}", fontsize=9.2, color="#475569")
            y_cursor -= 0.05

        ax_txt.text(
            0.0, 0.02,
            "Disclaimer: SentinelAI provides a risk assessment, not a guarantee of safety. Missing intelligence is reported as UNKNOWN/INCONCLUSIVE.",
            fontsize=8.2, color="#64748b", style="italic",
        )

        pdf.savefig(fig)
        plt.close(fig)

        # ---------------- PAGE 2: Explainable AI (SHAP) Chart & Domain Intelligence ----------------
        fig2 = plt.figure(figsize=(8.27, 11.69), facecolor="#ffffff")
        ax_hdr2 = fig2.add_axes([0.0, 0.91, 1.0, 0.09])
        ax_hdr2.set_facecolor("#0f172a")
        ax_hdr2.set_xticks([])
        ax_hdr2.set_yticks([])
        for sp in ax_hdr2.spines.values():
            sp.set_visible(False)
        ax_hdr2.text(0.06, 0.52, "Explainable AI (SHAP) & Domain Intelligence", color="#f8fafc", fontsize=16, fontweight="bold", va="center")

        explanation = scan.get("explanation") or {}
        inc = explanation.get("top_risk_increasing") or []
        dec = explanation.get("top_risk_decreasing") or []
        combined_shap = inc + dec

        if combined_shap:
            ax_shap = fig2.add_axes([0.30, 0.50, 0.62, 0.34])
            combined_shap_sorted = sorted(combined_shap, key=lambda x: x["shap_impact"])
            f_labels = [f"{item['feature']} ({item['value']})" for item in combined_shap_sorted]
            f_vals = [float(item["shap_impact"]) for item in combined_shap_sorted]
            f_colors = ["#dc2626" if v > 0 else "#16a34a" for v in f_vals]
            y_idx = list(range(len(f_labels)))
            ax_shap.barh(y_idx, f_vals, color=f_colors, height=0.58)
            ax_shap.set_yticks(y_idx)
            ax_shap.set_yticklabels(f_labels, fontsize=8.8, color="#1e293b")
            ax_shap.axvline(0, color="#0f172a", linewidth=1.0)
            ax_shap.set_xlabel("SHAP Log-Odds Impact (Negative = Safer, Positive = Riskier)", fontsize=9, color="#475569")
            ax_shap.set_title(
                f"Top Feature Attributions ({explanation.get('model_name', 'ML')} — {explanation.get('method', 'SHAP')})",
                fontsize=11, fontweight="bold", color="#0f172a", loc="left", pad=10,
            )
            ax_shap.grid(axis="x", linestyle=":", alpha=0.5)
            ax_shap.spines["top"].set_visible(False)
            ax_shap.spines["right"].set_visible(False)
        else:
            ax_empty = fig2.add_axes([0.06, 0.60, 0.88, 0.20])
            ax_empty.axis("off")
            ax_empty.text(0.0, 0.5, "Explainable AI (SHAP) data was not requested or unavailable for this scan.", fontsize=10.5, color="#475569")

        ax_dom = fig2.add_axes([0.06, 0.08, 0.88, 0.36])
        ax_dom.axis("off")
        y2 = 0.94
        dom_intel = scan.get("domain_intelligence") or {}
        ax_dom.text(0.0, y2, f"Domain Intelligence (Status: {dom_intel.get('status', 'unavailable')})", fontsize=11.5, fontweight="bold", color="#0f172a")
        y2 -= 0.08
        rdap = dom_intel.get("rdap") or {}
        dns = dom_intel.get("dns") or {}
        tls = dom_intel.get("tls") or {}
        dom_lines = [
            f"• RDAP Registration Date: {rdap.get('registration_date', 'Unavailable')}",
            f"• RDAP Domain Age (days): {rdap.get('domain_age_days', 'Unavailable')}",
            f"• Nameservers: {', '.join(rdap.get('nameservers', [])) or 'Unavailable'}",
            f"• DNS Resolved IPs: {', '.join(dns.get('resolved_ips', [])) or 'Unavailable'}",
            f"• TLS Certificate Issuer: {tls.get('issuer_organization', 'Unavailable')}",
            f"• TLS Valid Until: {tls.get('not_after', 'Unavailable')}",
        ]
        for line in dom_lines:
            ax_dom.text(0.01, y2, line, fontsize=9.5, color="#334155")
            y2 -= 0.065

        y2 -= 0.04
        ax_dom.text(0.0, y2, "Explainable AI & Model Limitations", fontsize=11, fontweight="bold", color="#0f172a")
        y2 -= 0.07
        for lim in explanation.get("limitations") or [
            "Feature attributions reflect statistical associations in URL patterns, not causal proof."
        ]:
            for w in textwrap.wrap(f"• {lim}", width=92):
                ax_dom.text(0.01, y2, w, fontsize=8.8, color="#475569")
                y2 -= 0.055

        pdf.savefig(fig2)
        plt.close(fig2)

    return buf.getvalue()


def generate_scan_pdf_report(scan_data: Dict[str, Any]) -> bytes:
    """Build a detailed SentinelAI PDF security report with graphs for a scan record."""
    try:
        return _build_graphical_pdf(scan_data)
    except Exception:
        return _build_pure_python_pdf(_format_report_lines(scan_data))


def _format_report_lines(scan: Dict[str, Any]) -> List[tuple[str, bool]]:
    lines: List[tuple[str, bool]] = [
        ("SentinelAI - Website Security Assessment Report", True),
        (f"Scan ID: {scan.get('scan_id', 'N/A')}", False),
        (f"Analyzed At (UTC): {scan.get('analyzed_at', scan.get('created_at', 'N/A'))}", False),
        (f"Domain: {scan.get('domain', 'N/A')}", False),
        (f"Sanitized URL: {scan.get('sanitized_url', 'N/A')}", False),
        ("1. Verdict & Risk Summary", True),
        (f"Verdict: {scan.get('verdict', 'INCONCLUSIVE')}", False),
        (f"Combined Risk Score (0-100): {scan.get('risk_score', 'N/A')}", False),
        (f"ML Model Confidence: {scan.get('model_confidence', 'N/A')}", False),
    ]
    for reason in scan.get("reasons") or ["No specific indicators recorded."]:
        lines.append((f"- {reason}", False))
    return lines
