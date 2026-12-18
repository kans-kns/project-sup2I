"""Génération d'un rapport PDF à partir des résultats réellement collectés."""

from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from math import isfinite, isnan
from numbers import Real
import re
from typing import Any, Iterable, List, Mapping, Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .prioritization import display_priority_label


PRIORITY_ORDER = ("P1", "P2", "P3", "P4", "Données insuffisantes")
SOURCE_FIELDS = (
    ("NVD", "source_nvd_status"),
    ("FIRST EPSS", "source_epss_status"),
    ("CISA KEV", "source_kev_status"),
)
REMEDIATION_SECTIONS = {
    "P1": "Procédure CRITIQUE (P1)",
    "P2": "Procédure ÉLEVÉE (P2)",
    "P3": "Procédure MODÉRÉE (P3)",
    "P4": "Procédure FAIBLE (P4)",
    "Données insuffisantes": "Cas À ÉVALUER",
}
PRIORITY_COLORS = {
    "P1": colors.HexColor("#b42318"),
    "P2": colors.HexColor("#c2410c"),
    "P3": colors.HexColor("#0369a1"),
    "P4": colors.HexColor("#15803d"),
    "Données insuffisantes": colors.HexColor("#64748b"),
}
NAVY = colors.HexColor("#10243a")
BLUE = colors.HexColor("#0369a1")
PALE_BLUE = colors.HexColor("#eaf2f8")
GRID = colors.HexColor("#cbd5e1")
UNAVAILABLE = "Non disponible"


def _is_missing(value: Any) -> bool:
    """Reconnaît les valeurs manquantes usuelles sans confondre False et None."""
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    return (
        isinstance(value, Real)
        and not isinstance(value, bool)
        and isnan(float(value))
    )


def _format_score(value: Any, maximum: float, decimals: int, field: str) -> str:
    """Formate un score disponible et refuse les valeurs invalides."""
    if _is_missing(value):
        return UNAVAILABLE
    if (
        isinstance(value, bool)
        or not isinstance(value, Real)
        or not isfinite(value)
        or not 0 <= value <= maximum
    ):
        raise ValueError("{} contient un score invalide.".format(field))
    return "{:.{}f}".format(value, decimals)


def _format_keV_status(value: Any) -> str:
    """Conserve la distinction entre présence, absence et statut inconnu."""
    if _is_missing(value):
        return "Inconnue ({})".format(UNAVAILABLE)
    if value is True:
        return "Présente dans le catalogue"
    if value is False:
        return "Absente du catalogue valide"
    raise ValueError("in_kev doit être True, False ou None.")


def _format_source_status(value: Any) -> str:
    """Affiche les erreurs de collecte au lieu de les convertir en absence."""
    if _is_missing(value) or value == "unknown":
        return UNAVAILABLE
    if value == "ok":
        return "Collecte réussie"
    if value == "error":
        return "Erreur de collecte"
    return "État source non reconnu : {}".format(value)


def _format_collected_at(value: Any) -> str:
    """Retourne la date réelle de collecte ou un libellé explicite."""
    if _is_missing(value):
        return UNAVAILABLE
    return str(value)


def _format_text(value: Any) -> str:
    """Affiche les valeurs textuelles absentes avec un libellé explicite."""
    if _is_missing(value):
        return UNAVAILABLE
    return str(value)


def _extract_remediation_steps(plan: str, heading: str) -> List[str]:
    """Extrait les recommandations de la section correspondante du Markdown."""
    lines = plan.splitlines()
    section_start = "## " + heading
    active = False
    steps = []
    current_step = ""

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("## "):
            if active:
                break
            active = stripped == section_start
            continue
        if not active or not stripped or stripped == "---":
            continue

        numbered_step = re.match(r"^\d+\.\s+(.*)$", stripped)
        bullet_step = re.match(r"^-\s+(.*)$", stripped)
        if numbered_step or bullet_step:
            if current_step:
                steps.append(current_step)
            current_step = (
                numbered_step.group(1)
                if numbered_step
                else bullet_step.group(1)
            )
        elif current_step:
            current_step = "{} {}".format(current_step, stripped)
        else:
            current_step = stripped

    if current_step:
        steps.append(current_step)
    return steps


def _paragraph(text: Any, style: ParagraphStyle) -> Paragraph:
    """Protège les données externes avant de les insérer dans un paragraphe."""
    return Paragraph(escape(str(text)).replace("\n", "<br/>"), style)


def _source_status_rows(row: Mapping[str, Any]) -> List[tuple]:
    """Construit les lignes d'état des trois sources pour une CVE."""
    return [
        (source_name, _format_source_status(row.get(field_name)))
        for source_name, field_name in SOURCE_FIELDS
    ]


def generate_pdf_report(
    rows: Iterable[Mapping[str, Any]],
    remediation_plan: Optional[str] = None,
) -> bytes:
    """Crée un PDF français depuis les lignes filtrées fournies par l'application."""
    results = list(rows)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = Counter(row["priority"] for row in results)

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title="Rapport d'analyse des vulnérabilités",
        author="Projet 42",
        pageCompression=0,
    )
    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=base_styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=25,
        textColor=NAVY,
        alignment=TA_CENTER,
        spaceAfter=5 * mm,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#475569"),
        alignment=TA_CENTER,
        spaceAfter=8 * mm,
    )
    section_style = ParagraphStyle(
        "ReportSection",
        parent=base_styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=16,
        textColor=NAVY,
        spaceBefore=5 * mm,
        spaceAfter=3 * mm,
    )
    cve_style = ParagraphStyle(
        "CveHeading",
        parent=section_style,
        fontSize=11,
        leading=14,
        textColor=BLUE,
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=base_styles["BodyText"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#1e293b"),
    )
    label_style = ParagraphStyle(
        "ReportLabel",
        parent=body_style,
        fontName="Helvetica-Bold",
    )
    table_header_style = ParagraphStyle(
        "ReportTableHeader",
        parent=body_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    story = [
        Paragraph("Rapport d'analyse des vulnérabilités", title_style),
        Paragraph(
            "Généré le {} - {} résultat(s) correspondant aux filtres actifs.".format(
                generated_at,
                len(results),
            ),
            subtitle_style,
        ),
        Paragraph("Résumé statistique des résultats filtrés", section_style),
    ]

    summary_data = [[
        _paragraph("Priorité", table_header_style),
        _paragraph("Nombre de CVE", table_header_style),
    ]]
    for priority in PRIORITY_ORDER:
        summary_data.append([
            _paragraph(display_priority_label(priority), body_style),
            _paragraph(counts.get(priority, 0), body_style),
        ])
    summary_data.append([
        _paragraph("Total", label_style),
        _paragraph(len(results), label_style),
    ])
    summary_table = Table(
        summary_data,
        colWidths=[125 * mm, 49 * mm],
        repeatRows=1,
        hAlign="LEFT",
    )
    summary_style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("BACKGROUND", (0, -1), (-1, -1), PALE_BLUE),
    ]
    for index, priority in enumerate(PRIORITY_ORDER, start=1):
        summary_style.append(
            ("TEXTCOLOR", (0, index), (0, index), PRIORITY_COLORS[priority])
        )
    summary_table.setStyle(TableStyle(summary_style))
    story.append(summary_table)

    if not results:
        story.extend([
            Spacer(1, 4 * mm),
            _paragraph(
                "Aucun résultat ne correspond aux filtres actifs.",
                body_style,
            ),
        ])

    for row in results:
        priority = row["priority"]
        priority_label = display_priority_label(priority)
        cvss_version = row.get("cvss_version")
        cvss_score = (
            _format_score(row.get("cvss_score"), 10, 1, "CVSS 4.0")
            if cvss_version == "4.0"
            else UNAVAILABLE
        )
        source_version = (
            str(cvss_version) if not _is_missing(cvss_version) else UNAVAILABLE
        )
        epss_score = _format_score(row.get("epss_score"), 1, 3, "EPSS")
        details = [
            ("Priorité", priority_label),
            ("Date de collecte", _format_collected_at(row.get("collected_at"))),
            (
                "Justification",
                _format_text(row.get("justification")),
            ),
            ("CVSS 4.0", cvss_score),
            ("Version CVSS reçue", source_version),
            ("EPSS", epss_score),
            ("Statut CISA KEV", _format_keV_status(row.get("in_kev"))),
        ]
        details.extend(_source_status_rows(row))
        detail_data = [
            [_paragraph(label, label_style), _paragraph(value, body_style)]
            for label, value in details
        ]
        detail_table = Table(
            detail_data,
            colWidths=[42 * mm, 132 * mm],
            hAlign="LEFT",
        )
        detail_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, GRID),
            ("BACKGROUND", (0, 0), (0, -1), PALE_BLUE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.extend([
            Spacer(1, 5 * mm),
            Paragraph(escape(str(row["cve_id"])), cve_style),
            detail_table,
        ])

    story.append(Paragraph("Plan de remédiation pertinent", section_style))
    if not remediation_plan or not remediation_plan.strip():
        story.append(_paragraph(UNAVAILABLE, body_style))
    elif not results:
        story.append(
            _paragraph(
                "Aucune recommandation spécifique pour un export sans résultat.",
                body_style,
            )
        )
    else:
        included_sections = set()
        for priority in PRIORITY_ORDER:
            if priority not in counts:
                continue
            heading = REMEDIATION_SECTIONS[priority]
            steps = _extract_remediation_steps(remediation_plan, heading)
            if not steps:
                continue
            included_sections.add(priority)
            story.append(
                Paragraph(
                    "{} ({})".format(
                        escape(display_priority_label(priority)),
                        escape(priority),
                    ),
                    ParagraphStyle(
                        "RemediationHeading{}".format(priority),
                        parent=body_style,
                        fontName="Helvetica-Bold",
                        fontSize=9.5,
                        leading=12,
                        textColor=PRIORITY_COLORS[priority],
                        spaceBefore=2 * mm,
                    ),
                )
            )
            for step in steps:
                story.append(
                    _paragraph("- " + step, body_style)
                )
                story.append(Spacer(1, 1.5 * mm))
        if not included_sections:
            story.append(
                _paragraph(
                    "Aucune recommandation pertinente trouvée dans le plan fourni.",
                    body_style,
                )
            )

    def draw_footer(canvas: Any, doc: Any) -> None:
        """Ajoute un pied de page discret et une pagination."""
        canvas.saveState()
        canvas.setStrokeColor(GRID)
        canvas.line(18 * mm, 15 * mm, A4[0] - 18 * mm, 15 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(18 * mm, 10 * mm, "Projet 42 - Rapport pédagogique")
        canvas.drawRightString(
            A4[0] - 18 * mm,
            10 * mm,
            "Page {}".format(doc.page),
        )
        canvas.restoreState()

    document.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return buffer.getvalue()
