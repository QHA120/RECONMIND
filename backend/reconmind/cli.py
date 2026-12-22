from __future__ import annotations

import argparse
import json
import logging
import sys
from dataclasses import asdict
from pathlib import Path

from reconmind.evidence_report import (
    build_evidence_report,
    format_evidence_report_json,
    format_evidence_report_markdown,
)
from reconmind.nmap_import import NmapImportError, parse_nmap_xml, write_import_json
from reconmind.passive_validation import (
    format_validation_json,
    format_validation_markdown,
    validate_imported_artifact,
)
from reconmind.review import record_finding_review
from reconmind.storage import (
    format_stored_scans,
    get_scan,
    list_scans,
    store_scan,
)
from reconmind.summarize import (
    SummaryError,
    build_summary,
    format_summary,
    write_summary_output,
)
from reconmind.surface_analysis import analyze_surface, format_surface_analysis
from reconmind.surface_graph import format_surface_graph, graph_from_scan

LOGGER = logging.getLogger("reconmind")


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(asctime)s level=%(levelname)s logger=%(name)s event=%(message)s",
    )


def _positive_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reconmind", description="RECONMIND CLI")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    import_parser = subparsers.add_parser(
        "import-nmap", help="Import Nmap XML and write structured JSON"
    )
    import_parser.add_argument("--input", required=True, help="Path to Nmap XML input")
    import_parser.add_argument("--output", required=True, help="Path to JSON output")

    summarize_parser = subparsers.add_parser(
        "summarize", help="Summarize imported Nmap JSON service observations"
    )
    summarize_parser.add_argument("--input", required=True, help="Path to imported JSON input")
    summarize_parser.add_argument(
        "--format",
        choices=["text", "markdown", "json"],
        default="text",
        help="Report format (default: text)",
    )
    summarize_parser.add_argument(
        "--output",
        help="Optional report output path; defaults to stdout",
    )
    summarize_parser.add_argument(
        "--host",
        action="append",
        dest="hosts",
        metavar="HOST",
        help="Include only hosts matching this address or hostname; may be repeated",
    )
    summarize_parser.add_argument(
        "--port",
        action="append",
        type=_positive_port,
        dest="ports",
        metavar="PORT",
        help="Include only hosts with this open port; may be repeated",
    )
    summarize_parser.add_argument(
        "--service",
        action="append",
        dest="services",
        metavar="NAME",
        help="Include only hosts with this service name; may be repeated",
    )

    analyze_parser = subparsers.add_parser(
        "analyze", help="Analyze imported Nmap observations without network activity"
    )
    analyze_parser.add_argument("--input", required=True, help="Path to imported scan JSON")
    analyze_parser.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="markdown",
        help="Report format (default: markdown)",
    )
    analyze_parser.add_argument(
        "--output",
        help="Optional report output path; defaults to stdout",
    )

    graph_parser = subparsers.add_parser(
        "graph", help="Build a read-only graph from imported Nmap observations"
    )
    graph_parser.add_argument("--input", required=True, help="Path to imported scan JSON")
    graph_parser.add_argument(
        "--output",
        help="Optional graph JSON output path; defaults to stdout",
    )

    validate_parser = subparsers.add_parser(
        "validate", help="Validate imported artifact data without contacting hosts"
    )
    validate_parser.add_argument("--input", required=True, help="Path to imported scan JSON")
    validate_parser.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="markdown",
        help="Report format (default: markdown)",
    )
    validate_parser.add_argument(
        "--output",
        help="Optional validation report output path; defaults to stdout",
    )

    review_parser = subparsers.add_parser(
        "review", help="Record a human decision about a finding; no action is authorized"
    )
    review_parser.add_argument("--analysis", required=True, help="Path to analyze JSON report")
    review_parser.add_argument("--ledger", required=True, help="Path to review ledger JSON")
    review_parser.add_argument("--finding", required=True, help="Finding ID from analysis report")
    review_parser.add_argument(
        "--decision",
        required=True,
        choices=["acknowledged", "dismissed", "needs_review"],
        help="Human review outcome",
    )
    review_parser.add_argument("--reviewer", required=True, help="Reviewer name or identifier")
    review_parser.add_argument("--rationale", required=True, help="Reason for the review decision")

    report_parser = subparsers.add_parser(
        "report", help="Create an evidence-rich report from a local imported artifact"
    )
    report_parser.add_argument("--input", required=True, help="Path to imported scan JSON")
    report_parser.add_argument(
        "--reviews",
        help="Optional review ledger; only records for this exact analysis are included",
    )
    report_parser.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="markdown",
        help="Report format (default: markdown)",
    )
    report_parser.add_argument("--output", help="Optional report output path; defaults to stdout")

    store_parser = subparsers.add_parser(
        "store", help="Store and retrieve imported scan artifacts in a local SQLite database"
    )
    store_commands = store_parser.add_subparsers(dest="store_command", required=True)
    store_add_parser = store_commands.add_parser("add", help="Add an imported scan")
    store_add_parser.add_argument("--input", required=True, help="Path to imported scan JSON")
    store_add_parser.add_argument(
        "--database", default="data/reconmind.sqlite3", help="SQLite database path"
    )
    store_list_parser = store_commands.add_parser("list", help="List stored scans")
    store_list_parser.add_argument(
        "--database", default="data/reconmind.sqlite3", help="SQLite database path"
    )
    store_show_parser = store_commands.add_parser("show", help="Show a stored scan and its data")
    store_show_parser.add_argument("--id", type=int, required=True, help="Stored scan ID")
    store_show_parser.add_argument(
        "--database", default="data/reconmind.sqlite3", help="SQLite database path"
    )

    serve_parser = subparsers.add_parser(
        "serve", help="Start the local RECONMIND dashboard and read/history API server"
    )
    serve_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (default: 127.0.0.1)",
    )
    serve_parser.add_argument(
        "--port",
        type=_positive_port,
        default=8765,
        help="Bind port (default: 8765)",
    )
    serve_parser.add_argument(
        "--database",
        default="data/reconmind.sqlite3",
        help="SQLite database path (default: data/reconmind.sqlite3)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    _configure_logging(args.log_level)

    if args.command == "import-nmap":
        input_path = Path(args.input)
        output_path = Path(args.output)

        LOGGER.info("import_nmap_started input=%s output=%s", input_path, output_path)
        try:
            result = parse_nmap_xml(input_path)
            write_import_json(result.payload, output_path)
        except NmapImportError as exc:
            LOGGER.error("import_nmap_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        LOGGER.info("import_nmap_completed output=%s", output_path)
        return 0

    if args.command == "summarize":
        input_path = Path(args.input)
        LOGGER.info("summarize_started input=%s", input_path)
        try:
            result = build_summary(
                input_path,
                host_filters=args.hosts,
                port_filters=args.ports,
                service_filters=args.services,
            )
            report = format_summary(result, args.format)
            if args.output:
                write_summary_output(report, Path(args.output))
            else:
                print(report)
        except SummaryError as exc:
            LOGGER.error("summarize_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        LOGGER.info("summarize_completed input=%s", input_path)
        return 0

    if args.command == "analyze":
        input_path = Path(args.input)
        LOGGER.info("surface_analysis_started input=%s", input_path)
        try:
            result = analyze_surface(input_path)
            report = format_surface_analysis(result, args.format)
            if args.output:
                write_summary_output(report, Path(args.output))
            else:
                print(report)
        except SummaryError as exc:
            LOGGER.error("surface_analysis_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        LOGGER.info("surface_analysis_completed input=%s", input_path)
        return 0

    if args.command == "graph":
        input_path = Path(args.input)
        LOGGER.info("surface_graph_started input=%s", input_path)
        try:
            graph = graph_from_scan(input_path)
            report = format_surface_graph(graph)
            if args.output:
                write_summary_output(report, Path(args.output))
            else:
                print(report)
        except SummaryError as exc:
            LOGGER.error("surface_graph_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        LOGGER.info("surface_graph_completed input=%s", input_path)
        return 0

    if args.command == "validate":
        input_path = Path(args.input)
        LOGGER.info("passive_validation_started input=%s", input_path)
        try:
            result = validate_imported_artifact(input_path)
            report = (
                format_validation_json(result)
                if args.format == "json"
                else format_validation_markdown(result)
            )
            if args.output:
                write_summary_output(report, Path(args.output))
            else:
                print(report)
        except SummaryError as exc:
            LOGGER.error("passive_validation_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        LOGGER.info("passive_validation_completed input=%s status=%s", input_path, result.status)
        return 1 if result.status == "error" else 0

    if args.command == "review":
        analysis_path = Path(args.analysis)
        ledger_path = Path(args.ledger)
        LOGGER.info("finding_review_started finding=%s", args.finding)
        try:
            review = record_finding_review(
                analysis_path,
                ledger_path,
                args.finding,
                args.decision,
                args.reviewer,
                args.rationale,
            )
        except SummaryError as exc:
            LOGGER.error("finding_review_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Recorded {review['decision']} review for {review['finding_id']}.")
        LOGGER.info("finding_review_completed finding=%s", args.finding)
        return 0

    if args.command == "report":
        input_path = Path(args.input)
        LOGGER.info("evidence_report_started input=%s", input_path)
        try:
            result = build_evidence_report(
                input_path,
                Path(args.reviews) if args.reviews else None,
            )
            report = (
                format_evidence_report_json(result)
                if args.format == "json"
                else format_evidence_report_markdown(result)
            )
            if args.output:
                write_summary_output(report, Path(args.output))
            else:
                print(report)
        except SummaryError as exc:
            LOGGER.error("evidence_report_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        LOGGER.info("evidence_report_completed input=%s", input_path)
        return 0

    if args.command == "store":
        database_path = Path(args.database)
        try:
            if args.store_command == "add":
                result = store_scan(Path(args.input), database_path)
                print(json.dumps(asdict(result), indent=2, sort_keys=True))
            elif args.store_command == "list":
                print(format_stored_scans(list_scans(database_path)))
            else:
                print(json.dumps(get_scan(args.id, database_path), indent=2, sort_keys=True))
        except SummaryError as exc:
            LOGGER.error("scan_store_failed error=%s", exc)
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "serve":
        import uvicorn
        from dotenv import load_dotenv

        from reconmind.api import create_app

        load_dotenv(Path(".env"))
        database_path = Path(args.database)
        LOGGER.info(
            "serve_started host=%s port=%s database=%s",
            args.host,
            args.port,
            database_path,
        )
        uvicorn.run(
            create_app(database_path=database_path),
            host=args.host,
            port=args.port,
            log_level=args.log_level.lower(),
        )
        return 0

    parser.print_help()
    return 1
