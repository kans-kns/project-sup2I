"""Interface Streamlit pour analyser et prioriser des identifiants CVE."""

import logging
import re
from collections import Counter
from math import isfinite
from numbers import Real
from pathlib import Path
from typing import Any, Dict, Optional

import pandas as pd
import streamlit as st

from vuln_prioritizer.collection import collect_and_merge_vulnerability
from vuln_prioritizer.input_parser import parse_cve_input
from vuln_prioritizer.inventory import list_assets, load_inventory
from vuln_prioritizer.normalization import normalize_vulnerability
from vuln_prioritizer.pdf_report import generate_pdf_report
from vuln_prioritizer.prioritization import (
    display_priority_label,
    prioritize_vulnerability,
)


LOGGER = logging.getLogger(__name__)
SOURCE_NAMES = ("NVD", "FIRST EPSS", "CISA KEV")
SOURCE_STATUS_FIELDS = (
    ("NVD", "source_nvd_status"),
    ("FIRST EPSS", "source_epss_status"),
    ("CISA KEV", "source_kev_status"),
)
PRIORITIES = ("P1", "P2", "P3", "P4", "Données insuffisantes")
PROJECT_ROOT = Path(__file__).resolve().parent
INVENTORY_PATH = PROJECT_ROOT / "data" / "parc_informatique.csv"
PRIORITY_MATRIX_PATH = PROJECT_ROOT / "docs" / "matrice_priorisation.md"
REMEDIATION_PLAN_PATH = PROJECT_ROOT / "docs" / "plan_remediation.md"


@st.cache_data(ttl="1h")
def _load_simulated_inventory() -> list:
    """Charge uniquement l'inventaire local simulé."""
    return load_inventory(str(INVENTORY_PATH))


def _format_score(value: Any, decimals: int = 2) -> str:
    """Affiche un nombre ou indique clairement qu'il est indisponible."""
    if isinstance(value, bool) or not isinstance(value, Real) or not isfinite(value):
        return "Non disponible"
    return "{:.{}f}".format(value, decimals)


def build_cve_result_rows(
    normalized: Dict[str, Any], decision: Dict[str, str]
) -> Dict[str, Any]:
    """Transforme un résultat métier en ligne lisible pour le tableau."""
    sources = normalized.get("sources")
    epss_percentile = None
    if isinstance(sources, dict):
        epss_details = sources.get("FIRST EPSS", {})
        if isinstance(epss_details, dict):
            epss_metadata = epss_details.get("metadata", {})
            if isinstance(epss_metadata, dict):
                epss_percentile = epss_metadata.get("epss_percentile")

    row = {
        "cve_id": normalized["cve_id"],
        "priority": decision["priority"],
        "justification": decision["justification"],
        "cvss_version": normalized["cvss_version"],
        "cvss_score": normalized["cvss_score"],
        "epss_score": normalized["epss_score"],
        "epss_percentile": epss_percentile,
        "in_kev": normalized["in_kev"],
        "collected_at": normalized["collected_at"],
    }
    for source_name, field_name in SOURCE_STATUS_FIELDS:
        details = sources.get(source_name, {}) if isinstance(sources, dict) else {}
        status = details.get("status") if isinstance(details, dict) else None
        row[field_name] = status if status in {"ok", "error"} else "unknown"
    return row


def present_cve_result_rows(rows: pd.DataFrame) -> pd.DataFrame:
    """Prépare les libellés de priorité sans modifier les codes internes."""
    presented = rows.copy()
    if "priority" in presented.columns:
        presented["priority"] = presented["priority"].map(display_priority_label)
    return presented


def filter_cve_result_rows(
    rows: list,
    search_text: str = "",
    priorities: list = None,
) -> pd.DataFrame:
    """Filtre un tableau de résultats sans modifier les données sources."""
    dataframe = pd.DataFrame(rows)
    if dataframe.empty:
        return dataframe

    if search_text.strip():
        search = search_text.strip().upper()
        dataframe = dataframe[
            dataframe["cve_id"].astype(str).str.upper().str.contains(search)
        ]

    if priorities:
        dataframe = dataframe[dataframe["priority"].isin(priorities)]
    return dataframe


def build_cve_csv(rows: pd.DataFrame) -> bytes:
    """Produit un CSV UTF-8 avec les libellés visibles des résultats filtrés."""
    return present_cve_result_rows(rows).to_csv(index=False).encode("utf-8")


def _read_remediation_plan() -> Optional[str]:
    """Charge le plan local s'il est disponible pour l'export PDF."""
    if not REMEDIATION_PLAN_PATH.is_file():
        return None
    return REMEDIATION_PLAN_PATH.read_text(encoding="utf-8")


def _render_result_downloads(rows: pd.DataFrame) -> None:
    """Affiche les exports CSV et PDF construits depuis les mêmes résultats."""
    with st.container(border=True):
        st.subheader("Export", anchor=False)
        st.caption(
            "{} résultat(s) correspondant aux filtres actifs.".format(len(rows))
        )
        st.download_button(
            "Télécharger les résultats filtrés en CSV",
            data=build_cve_csv(rows),
            file_name="resultats_cve.csv",
            mime="text/csv",
            type="primary",
            icon=":material/download:",
        )
        st.download_button(
            "Exporter le rapport PDF",
            data=generate_pdf_report(
                rows.to_dict("records"),
                remediation_plan=_read_remediation_plan(),
            ),
            file_name="rapport_analyse_vulnerabilites.pdf",
            mime="application/pdf",
            icon=":material/picture_as_pdf:",
        )


def build_dashboard_summary(
    rows: list,
    analysis_errors: list = None,
    inventory: list = None,
) -> Dict[str, Any]:
    """Calcule les indicateurs uniquement à partir des résultats disponibles."""
    analysis_errors = analysis_errors or []
    inventory = inventory or []

    priority_counts = Counter(row.get("priority") for row in rows)
    source_counts = {}
    for source_name, field_name in SOURCE_STATUS_FIELDS:
        statuses = [row.get(field_name, "unknown") for row in rows]
        source_counts[source_name] = {
            "ok": statuses.count("ok"),
            "error": statuses.count("error"),
            "unknown": len(statuses) - statuses.count("ok") - statuses.count("error"),
            "total": len(statuses),
        }

    applicability_counts = Counter(
        row.get("statut_applicabilite", "A_VERIFIER")
        for row in inventory
    )
    asset_ids = {row.get("asset_id") for row in inventory if row.get("asset_id")}

    return {
        "analyzed_count": len(rows) + len(analysis_errors),
        "result_count": len(rows),
        "analysis_error_count": len(analysis_errors),
        "priority_counts": {
            priority: priority_counts.get(priority, 0)
            for priority in PRIORITIES
        },
        "source_counts": source_counts,
        "asset_count": len(asset_ids),
        "association_count": len(inventory),
        "applicability_counts": {
            status: applicability_counts.get(status, 0)
            for status in ("CONFIRME", "A_VERIFIER", "NON_APPLICABLE")
        },
    }


def build_priority_distribution(rows: list) -> pd.DataFrame:
    """Prépare une série ordonnée pour le graphique du dashboard."""
    counts = Counter(row.get("priority") for row in rows)
    return pd.DataFrame(
        [
            {"priority": priority, "count": counts.get(priority, 0)}
            for priority in PRIORITIES
        ]
    )


def _display_sources(sources: Dict[str, Any]) -> None:
    """Présente le statut, le lien et l'erreur éventuelle de chaque source."""
    with st.expander("État des sources", expanded=True):
        for source_name in SOURCE_NAMES:
            details = sources.get(source_name, {})
            if not isinstance(details, dict):
                details = {}

            status = details.get("status", "inconnu")
            if status == "ok":
                status_label = "Réussie (ok)"
            elif status == "error":
                status_label = "Erreur (error)"
            else:
                status_label = str(status)

            st.markdown("**{}** — {}".format(source_name, status_label))

            url = details.get("url")
            if url:
                st.write("URL :", url)

            collected_at = details.get("collected_at")
            if collected_at:
                st.write("Collectée le :", collected_at)

            error = details.get("error")
            if error:
                st.error(str(error))


def _display_result(
    normalized: Dict[str, Any], decision: Dict[str, str]
) -> None:
    """Affiche le résultat métier et les signaux utiles pour une CVE."""
    cve_id = normalized["cve_id"]
    sources = normalized["sources"]
    if isinstance(sources, dict):
        epss_details = sources.get("FIRST EPSS", {})
        epss_metadata = (
            epss_details.get("metadata", {})
            if isinstance(epss_details, dict)
            else {}
        )
    else:
        epss_metadata = {}
    percentile = (
        epss_metadata.get("epss_percentile")
        if isinstance(epss_metadata, dict)
        else None
    )
    if (
        isinstance(percentile, Real)
        and not isinstance(percentile, bool)
        and isfinite(percentile)
    ):
        percentile_label = _format_score(percentile * 100, decimals=1) + "%"
    else:
        percentile_label = "Non disponible"

    in_kev = normalized["in_kev"]
    if in_kev is True:
        kev_label = "Présente dans le catalogue"
    elif in_kev is False:
        kev_label = "Absente du catalogue valide"
    else:
        kev_label = "Inconnue"
    collected_at = normalized["collected_at"]
    priority = decision["priority"]
    priority_badge_colors = {
        "P1": "red",
        "P2": "orange",
        "P3": "blue",
        "P4": "green",
        "Données insuffisantes": "gray",
    }

    with st.container(border=True):
        header_columns = st.columns([1.5, 1])
        with header_columns[0]:
            st.subheader(cve_id, anchor=False)
            st.caption(
                "Dernière collecte : {}".format(
                    collected_at or "date non disponible"
                )
            )
        with header_columns[1]:
            st.markdown(
                ":{}-badge[**{}**]".format(
                    priority_badge_colors[priority],
                    display_priority_label(priority),
                )
            )
        st.markdown("**Justification**")
        st.write(decision["justification"])

        score_columns = st.columns(4)
        if normalized["cvss_version"] == "4.0":
            cvss_label = _format_score(normalized["cvss_score"], decimals=1)
            cvss_help = "Score fourni avec la version CVSS 4.0."
        else:
            cvss_label = "Non disponible"
            cvss_help = (
                "La version CVSS reçue est {}. Elle n'est pas convertie en 4.0."
                .format(normalized["cvss_version"] or "inconnue")
            )
        score_columns[0].metric(
            "CVSS 4.0",
            cvss_label,
            help=cvss_help,
        )
        score_columns[1].metric(
            "EPSS",
            _format_score(normalized["epss_score"]),
            help="Estimation probabiliste d'activité d'exploitation à 30 jours.",
        )
        score_columns[2].metric("Percentile EPSS", percentile_label)
        score_columns[3].metric("CISA KEV", kev_label)

    if isinstance(sources, dict):
        if any(
            isinstance(sources.get(name), dict)
            and sources[name].get("status") == "error"
            for name in SOURCE_NAMES
        ):
            st.warning(
                "Collecte partielle : la priorité utilise les signaux disponibles; "
                "consultez l'état des sources."
            )
        _display_sources(sources)
    else:
        st.info("Aucune métadonnée de source n'est disponible pour cette CVE.")


def _priority_chart_option(rows: list) -> Dict[str, Any]:
    """Construit une répartition ECharts depuis les priorités réellement reçues."""
    distribution = build_priority_distribution(rows)
    distribution["priority"] = distribution["priority"].map(
        display_priority_label
    )
    return {
        "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
        "dataset": {"source": distribution},
        "grid": {"left": "8%", "right": "12%", "top": "5%", "bottom": "5%"},
        "xAxis": {
            "type": "value",
            "minInterval": 1,
            "axisLabel": {"color": "#94a3b8"},
            "splitLine": {"lineStyle": {"color": "#1e293b"}},
        },
        "yAxis": {
            "type": "category",
            "inverse": True,
            "axisLabel": {"color": "#e2e8f0"},
            "axisLine": {"show": False},
            "axisTick": {"show": False},
        },
        "series": [
            {
                "type": "bar",
                "encode": {"x": "count", "y": "priority"},
                "colorBy": "data",
                "barMaxWidth": 24,
                "label": {
                    "show": True,
                    "position": "right",
                    "color": "#e2e8f0",
                },
            }
        ],
    }


def _render_source_summary(source_counts: Dict[str, Dict[str, int]]) -> None:
    """Présente les états agrégés sans transformer une absence en succès."""
    st.subheader("État des sources", anchor=False)
    columns = st.columns(3)
    for column, source_name in zip(columns, SOURCE_NAMES):
        counts = source_counts[source_name]
        with column.container(border=True):
            st.markdown("**{}**".format(source_name))
            if counts["total"] == 0:
                st.caption("Aucune collecte dans cette session.")
            else:
                st.markdown(
                    ":green[{} réussie(s)] · :red[{} erreur(s)] · "
                    ":gray[{} inconnue(s)]".format(
                        counts["ok"],
                        counts["error"],
                        counts["unknown"],
                    )
                )
                st.caption(
                    "État observé sur {} CVE analysée(s).".format(counts["total"])
                )


def _render_dashboard(
    rows: list,
    analysis_errors: list,
    inventory: list,
    inventory_error: str = None,
) -> None:
    """Affiche les indicateurs de session et l'aperçu du parc simulé."""
    summary = build_dashboard_summary(rows, analysis_errors, inventory)
    st.title("Centre de supervision des vulnérabilités", icon=":material/security:")
    st.caption(
        "Synthèse de la dernière analyse effectuée dans cette session. "
        "Aucune donnée d'analyse n'est créée au chargement."
    )

    if not rows and not analysis_errors:
        st.info(
            "Aucune analyse CVE pour le moment. Ouvrez « Analyse CVE » pour "
            "collecter des données depuis les sources officielles."
        )

    first_row = st.columns(4)
    kpis = (
        ("CVE analysées", summary["analyzed_count"], ":material/bug_report:"),
        (
            display_priority_label("P1"),
            summary["priority_counts"]["P1"],
            ":material/gpp_bad:",
        ),
        (
            display_priority_label("P2"),
            summary["priority_counts"]["P2"],
            ":material/warning:",
        ),
        (
            display_priority_label("P3"),
            summary["priority_counts"]["P3"],
            ":material/monitoring:",
        ),
    )
    for column, (label, value, icon) in zip(first_row, kpis):
        column.metric(label, value, icon=icon, border=True)

    second_row = st.columns(3)
    more_kpis = (
        (
            display_priority_label("P4"),
            summary["priority_counts"]["P4"],
            ":material/event_available:",
        ),
        (
            display_priority_label("Données insuffisantes"),
            summary["priority_counts"]["Données insuffisantes"],
            ":material/help_outline:",
        ),
        ("Échecs d'analyse", summary["analysis_error_count"], ":material/error_outline:"),
    )
    for column, (label, value, icon) in zip(second_row, more_kpis):
        column.metric(label, value, icon=icon, border=True)

    _render_source_summary(summary["source_counts"])

    if rows:
        chart_column, table_column = st.columns([0.9, 1.4])
        with chart_column.container(border=True):
            st.subheader("Répartition des priorités", anchor=False)
            st.echarts_chart(
                _priority_chart_option(rows),
                height=300,
                alt="Nombre de CVE par niveau de priorité dans la dernière analyse",
            )
        with table_column.container(border=True):
            st.subheader("Résultats récents", anchor=False)
            recent = present_cve_result_rows(pd.DataFrame(rows).head(8))
            recent["in_kev"] = recent["in_kev"].map(
                {True: "Présente", False: "Absente", None: "Inconnue"}
            )
            st.dataframe(
                recent,
                column_order=[
                    "cve_id",
                    "priority",
                    "cvss_score",
                    "epss_score",
                    "in_kev",
                    "collected_at",
                ],
                column_config={
                    "cve_id": st.column_config.TextColumn("CVE"),
                    "priority": st.column_config.TextColumn("Priorité"),
                    "cvss_score": st.column_config.NumberColumn(
                        "CVSS 4.0", format="%.1f"
                    ),
                    "epss_score": st.column_config.NumberColumn(
                        "EPSS", format="%.3f"
                    ),
                    "in_kev": st.column_config.TextColumn("CISA KEV"),
                    "collected_at": st.column_config.TextColumn(
                        "Collectée le"
                    ),
                },
                hide_index=True,
                alt="Résultats récents des CVE analysées",
            )
    else:
        st.info(
            "Le graphique et le tableau apparaîtront après une analyse "
            "qui retourne au moins un résultat."
        )

    st.divider()
    st.subheader("Aperçu du parc informatique", anchor=False)
    st.caption(
        "Inventaire fictif local. Les statuts d'applicabilité ne sont pas "
        "des résultats de collecte et ne confirment pas un risque réel."
    )
    if inventory_error:
        st.error("Impossible de charger l'inventaire simulé : {}".format(inventory_error))
    elif inventory:
        counts = summary["applicability_counts"]
        inventory_columns = st.columns(4)
        inventory_kpis = (
            ("Actifs simulés", summary["asset_count"]),
            ("Associations CVE", summary["association_count"]),
            ("À vérifier", counts["A_VERIFIER"]),
            ("Confirmées", counts["CONFIRME"]),
        )
        for column, (label, value) in zip(inventory_columns, inventory_kpis):
            column.metric(label, value, border=True)
        st.dataframe(
            pd.DataFrame(inventory),
            column_order=[
                "asset_id",
                "nom",
                "type_actif",
                "systeme",
                "version",
                "cve_id",
                "statut_applicabilite",
            ],
            hide_index=True,
            alt="Aperçu des actifs fictifs et de leurs associations CVE",
        )
    else:
        st.info("Aucun actif simulé n'est disponible.")


def _render_cve_analysis() -> None:
    """Gère la saisie, l'analyse, le détail, les filtres et l'export CSV."""
    st.title("Analyse CVE", icon=":material/search:")
    st.caption(
        "Les données sont collectées à la demande. Les priorités restent "
        "celles de la politique pédagogique locale."
    )

    with st.form("cve_analysis_form"):
        cve_text = st.text_area(
            "Identifiants CVE",
            placeholder="Exemple : CVE-2024-3094, CVE-2023-12345",
            help="Séparez les identifiants par des virgules, des espaces ou des retours à la ligne.",
            height=120,
        )
        submitted = st.form_submit_button(
            "Analyser les vulnérabilités",
            type="primary",
            icon=":material/troubleshoot:",
        )

    if submitted:
        parser_input = re.sub(r"\s+", "\n", cve_text)
        valid_cves, invalid_entries = parse_cve_input(parser_input)

        if not cve_text.strip():
            st.warning("Saisissez au moins un identifiant CVE.")
        else:
            if invalid_entries:
                st.warning(
                    "Entrées ignorées car leur format CVE est invalide : "
                    + ", ".join(invalid_entries)
                )

            if not valid_cves:
                st.error("Aucun identifiant CVE valide à analyser.")
            else:
                results = []
                processing_errors = []

                with st.spinner("Collecte et analyse des CVE en cours..."):
                    for cve_id in valid_cves:
                        try:
                            raw_data = collect_and_merge_vulnerability(cve_id)
                            normalized = normalize_vulnerability(raw_data)
                            decision = prioritize_vulnerability(normalized)
                            results.append((normalized, decision))
                        except Exception as exc:
                            LOGGER.exception(
                                "Erreur inattendue pendant l'analyse de %s",
                                cve_id,
                            )
                            processing_errors.append(
                                (cve_id, type(exc).__name__)
                            )

                st.session_state["cve_result_details"] = results
                st.session_state["cve_result_rows"] = [
                    build_cve_result_rows(normalized, decision)
                    for normalized, decision in results
                ]
                st.session_state["cve_analysis_errors"] = processing_errors

    analysis_errors = st.session_state.get("cve_analysis_errors", [])
    for cve_id, error_type in analysis_errors:
        st.error(
            "L'analyse de {} a échoué ({}). Les autres CVE ont été traitées "
            "si possible; consultez les journaux locaux pour les détails."
            .format(cve_id, error_type)
        )

    for normalized, decision in st.session_state.get("cve_result_details", []):
        _display_result(normalized, decision)

    all_rows = st.session_state.get("cve_result_rows", [])
    if not all_rows:
        if not analysis_errors:
            st.info(
                "Aucun résultat à afficher. Lancez une analyse pour alimenter "
                "les filtres et l'export."
            )
        return

    st.divider()
    st.subheader("Recherche, filtres et export", anchor=False)
    search_column, priority_column = st.columns([1.2, 1])
    with search_column:
        search_text = st.text_input(
            "Rechercher une CVE",
            placeholder="Exemple : CVE-2024",
        )
    with priority_column:
        available_priorities = [
            priority
            for priority in PRIORITIES
            if any(row["priority"] == priority for row in all_rows)
        ]
        selected_priorities = st.multiselect(
            "Filtrer par priorité",
            available_priorities,
            default=[],
            format_func=display_priority_label,
        )

    filtered_results = filter_cve_result_rows(
        all_rows,
        search_text,
        selected_priorities,
    )
    if filtered_results.empty:
        st.info("Aucun résultat ne correspond aux filtres sélectionnés.")
        _render_result_downloads(filtered_results)
    else:
        with st.container(border=True):
            st.dataframe(
                present_cve_result_rows(filtered_results),
                column_config={
                    "cve_id": st.column_config.TextColumn("CVE"),
                    "priority": st.column_config.TextColumn("Priorité"),
                    "justification": st.column_config.TextColumn(
                        "Justification", width="large"
                    ),
                    "cvss_version": st.column_config.TextColumn("Version CVSS"),
                    "cvss_score": st.column_config.NumberColumn(
                        "CVSS 4.0", format="%.1f"
                    ),
                    "epss_score": st.column_config.NumberColumn(
                        "EPSS", format="%.3f"
                    ),
                    "epss_percentile": st.column_config.NumberColumn(
                        "Percentile EPSS", format="percent"
                    ),
                    "in_kev": st.column_config.CheckboxColumn("Dans CISA KEV"),
                    "collected_at": st.column_config.TextColumn("Collectée le"),
                    "source_nvd_status": st.column_config.TextColumn("NVD"),
                    "source_epss_status": st.column_config.TextColumn("FIRST EPSS"),
                    "source_kev_status": st.column_config.TextColumn("CISA KEV"),
                },
                hide_index=True,
                alt="Résultats filtrables de l'analyse des CVE",
            )

        chart_column, export_column = st.columns([1.2, 1])
        with chart_column.container(border=True):
            st.subheader("Priorités filtrées", anchor=False)
            st.echarts_chart(
                _priority_chart_option(filtered_results.to_dict("records")),
                height=280,
                alt="Répartition des priorités pour les CVE correspondant aux filtres",
            )
        with export_column:
            _render_result_downloads(filtered_results)


def _render_inventory(inventory: list, inventory_error: str = None) -> None:
    """Affiche l'inventaire simulé sans confondre priorité CVE et risque actif."""
    st.title("Parc informatique", icon=":material/devices:")
    st.caption(
        "Les actifs sont fictifs. Une priorité de CVE n'est présentée comme "
        "risque associé qu'après confirmation documentée de l'applicabilité."
    )
    if inventory_error:
        st.error("Impossible de charger l'inventaire simulé : {}".format(inventory_error))
        return
    if not inventory:
        st.info("Aucun actif simulé n'est disponible.")
        return

    assets = list_assets(inventory)
    applicability_counts = Counter(
        row.get("statut_applicabilite", "A_VERIFIER")
        for row in inventory
    )
    summary_columns = st.columns(4)
    summary_items = (
        ("Actifs simulés", len(assets)),
        ("Associations CVE", len(inventory)),
        ("À vérifier", applicability_counts.get("A_VERIFIER", 0)),
        ("Confirmées", applicability_counts.get("CONFIRME", 0)),
    )
    for column, (label, value) in zip(summary_columns, summary_items):
        column.metric(label, value, border=True)

    st.subheader("Actifs", anchor=False)
    st.dataframe(
        pd.DataFrame(assets),
        hide_index=True,
        alt="Actifs fictifs de l'inventaire local",
    )
    st.subheader("Associations CVE et applicabilité", anchor=False)
    st.dataframe(
        pd.DataFrame(inventory),
        column_order=[
            "asset_id",
            "nom",
            "systeme",
            "version",
            "importance",
            "exposition_internet",
            "impact_metier",
            "cve_id",
            "statut_applicabilite",
            "source_applicabilite",
            "plage_versions_affectees",
        ],
        hide_index=True,
        alt="Associations CVE fictives et état de leur applicabilité",
    )

    if st.button(
        "Analyser les associations confirmées",
        type="primary",
        icon=":material/troubleshoot:",
    ):
        confirmed_cves = sorted({
            row["cve_id"]
            for row in inventory
            if row.get("statut_applicabilite") == "CONFIRME"
        })
        results_by_cve = {}

        if not confirmed_cves:
            st.info(
                "Aucune association CONFIRME : aucune collecte réseau n'est "
                "lancée pour cet inventaire."
            )

        with st.spinner("Collecte des associations confirmées..."):
            for cve_id in confirmed_cves:
                try:
                    raw_data = collect_and_merge_vulnerability(cve_id)
                    normalized = normalize_vulnerability(raw_data)
                    decision = prioritize_vulnerability(normalized)
                    results_by_cve[cve_id] = {
                        "priority": decision["priority"],
                        "justification": decision["justification"],
                        "cvss_version": normalized["cvss_version"],
                        "cvss_score": normalized["cvss_score"],
                        "epss_score": normalized["epss_score"],
                        "in_kev": normalized["in_kev"],
                    }
                except Exception as exc:
                    LOGGER.exception(
                        "Erreur pendant l'analyse de la CVE %s du parc simulé",
                        cve_id,
                    )
                    results_by_cve[cve_id] = {
                        "priority": "Erreur d'analyse",
                        "justification": (
                            "{} — détails dans les journaux locaux."
                        ).format(type(exc).__name__),
                        "cvss_version": None,
                        "cvss_score": None,
                        "epss_score": None,
                        "in_kev": None,
                    }

        inventory_results = []
        for row in inventory:
            status = row.get("statut_applicabilite", "A_VERIFIER")
            if status == "A_VERIFIER":
                priority = "À vérifier"
                justification = (
                    "L'applicabilité de cette CVE à l'actif simulé n'a pas "
                    "été confirmée."
                )
                cvss_version = None
                cvss_score = None
                epss_score = None
                kev_status = "Inconnu"
            elif status == "NON_APPLICABLE":
                priority = "Non applicable"
                justification = (
                    "Une preuve documentée indique que cette CVE ne concerne "
                    "pas cet actif."
                )
                cvss_version = None
                cvss_score = None
                epss_score = None
                kev_status = "Inconnu"
            else:
                result = results_by_cve[row["cve_id"]]
                priority = result["priority"]
                if priority in PRIORITIES:
                    priority = display_priority_label(priority)
                justification = result["justification"]
                cvss_version = result["cvss_version"]
                cvss_score = result["cvss_score"]
                epss_score = result["epss_score"]
                kev_status = (
                    "Présent"
                    if result["in_kev"] is True
                    else "Absent"
                    if result["in_kev"] is False
                    else "Inconnu"
                )

            inventory_results.append({
                **row,
                "priorite": priority,
                "justification": justification,
                "cvss_version": cvss_version,
                "cvss_score": cvss_score,
                "epss_score": epss_score,
                "kev": kev_status,
            })

        st.warning(
            "Démonstration sur inventaire fictif : seules les associations "
            "CONFIRME reçoivent une priorité de CVE; A_VERIFIER et "
            "NON_APPLICABLE ne sont pas présentées comme des risques confirmés."
        )
        st.dataframe(
            pd.DataFrame(inventory_results),
            hide_index=True,
            alt="Priorités de CVE uniquement pour les associations confirmées",
        )


def _render_document(path: Path, missing_message: str) -> None:
    """Affiche un document Markdown existant sans en modifier le contenu."""
    if path.is_file():
        st.markdown(path.read_text(encoding="utf-8"))
    else:
        st.warning(missing_message)


st.set_page_config(
    page_title="Projet 42 · Vulnerability Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

inventory = []
inventory_error = None
try:
    inventory = _load_simulated_inventory()
except (FileNotFoundError, ValueError) as exc:
    inventory_error = str(exc)

navigation = {
    "Tableau de bord": ":material/dashboard:",
    "Analyse CVE": ":material/search:",
    "Parc informatique": ":material/devices:",
    "Matrice de priorisation": ":material/rule:",
    "Plan de remédiation": ":material/assignment_turned_in:",
}

with st.sidebar:
    st.title("Projet 42", icon=":material/security:")
    st.caption("Vulnerability Management")
    st.divider()
    selected_page = st.radio(
        "Navigation",
        options=list(navigation),
        format_func=lambda label: "{} {}".format(navigation[label], label),
        label_visibility="collapsed",
        key="project_navigation",
    )
    st.divider()
    st.caption("Collecte réelle à la demande")
    st.caption("Inventaire local : données fictives")

rows = st.session_state.get("cve_result_rows", [])
analysis_errors = st.session_state.get("cve_analysis_errors", [])

if selected_page == "Tableau de bord":
    _render_dashboard(rows, analysis_errors, inventory, inventory_error)
elif selected_page == "Analyse CVE":
    _render_cve_analysis()
elif selected_page == "Parc informatique":
    _render_inventory(inventory, inventory_error)
elif selected_page == "Matrice de priorisation":
    st.title("Matrice de priorisation", icon=":material/rule:")
    st.caption("Politique pédagogique locale; elle ne remplace pas l'évaluation du risque métier.")
    _render_document(
        PRIORITY_MATRIX_PATH,
        "La matrice de priorisation n'est pas disponible.",
    )
else:
    st.title("Plan de remédiation", icon=":material/assignment_turned_in:")
    st.caption("Recommandations pédagogiques à adapter à la politique de l'organisation.")
    _render_document(
        REMEDIATION_PLAN_PATH,
        "Le plan de remédiation n'est pas disponible.",
    )
