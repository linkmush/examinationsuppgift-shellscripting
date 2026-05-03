#!/usr/bin/env python3
"""Analyze lab security logs and produce a text report.

The script is intentionally read-only for system resources. It reads a log file,
detects common security patterns and writes a report to testresult/.
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


MAX_INPUT_BYTES = 5 * 1024 * 1024
RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3}
SOURCE_IP_PATTERN = re.compile(r"\b(?:ip|src|source_ip)=([0-9a-fA-F:.]+)\b")
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class AuditError(Exception):
    """Raised when the audit cannot continue safely."""


@dataclass(frozen=True)
class PatternRule:
    """A single security pattern used by the analyzer."""

    category: str
    risk: str
    expression: re.Pattern[str]
    recommendation: str


@dataclass(frozen=True)
class Finding:
    """A detected security finding."""

    line_number: int
    risk: str
    category: str
    message: str
    recommendation: str


PATTERN_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        category="Failed login",
        risk="Medium",
        expression=re.compile(r"\b(failed login|authentication failure|invalid password)\b", re.IGNORECASE),
        recommendation="Verifiera konto, källa och eventuell kontolåsningspolicy.",
    ),
    PatternRule(
        category="Privilege escalation",
        risk="High",
        expression=re.compile(r"\b(privilege escalation|sudo|runas|elevated privileges|special privileges)\b", re.IGNORECASE),
        recommendation="Granska vem som eskalerade rättigheter och jämför med godkänd behörighetsmodell.",
    ),
    PatternRule(
        category="Suspicious IP",
        risk="Medium",
        expression=re.compile(r"\b(suspicious ip|external ip|203\.0\.113\.45|198\.51\.100\.66)\b", re.IGNORECASE),
        recommendation="Kontrollera om IP-adressen är förväntad, blockerad eller kopplad till labbindikator.",
    ),
    PatternRule(
        category="Access denied",
        risk="Low",
        expression=re.compile(r"\b(access denied|permission denied|unauthorized)\b", re.IGNORECASE),
        recommendation="Bekräfta att nekad åtkomst är förväntad och inte beror på felaktig behörighet.",
    ),
    PatternRule(
        category="Malware keyword",
        risk="High",
        expression=re.compile(r"\b(malware|trojan|ransomware|virus|payload)\b", re.IGNORECASE),
        recommendation="Isolera berörd resurs i labb, samla bevis och eskalera enligt incidentrutin.",
    ),
    PatternRule(
        category="Configuration change",
        risk="Medium",
        expression=re.compile(r"\b(configuration change|config changed|firewall disabled|audit policy changed)\b", re.IGNORECASE),
        recommendation="Jämför ändringen med godkänd change ticket och säkerställ återställningsplan.",
    ),
    PatternRule(
        category="Suspicious process",
        risk="High",
        expression=re.compile(r"\b(encodedcommand|base64 command|credential dump|mimikatz)\b", re.IGNORECASE),
        recommendation="Granska processkedja, kommandoargument och användarkontext.",
    ),
    PatternRule(
        category="System event",
        risk="Low",
        expression=re.compile(r"\b(service stopped|system reboot|process started)\b", re.IGNORECASE),
        recommendation="Verifiera att systemhändelsen är planerad eller normal för miljön.",
    ),
)


def get_project_root() -> Path:
    """Return the project root based on this script location."""

    return Path(__file__).resolve().parents[2]


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """Parse command-line arguments."""

    project_root = get_project_root()
    parser = argparse.ArgumentParser(
        description="Analyze security log test data and write a text report."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=project_root / "testdata" / "sample_security_log.txt",
        help="Path to the security log file to analyze.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=project_root / "testresult" / "python_resultat.log",
        help="Path to the report/log output file.",
    )
    parser.add_argument(
        "--bruteforce-threshold",
        type=int,
        default=3,
        help="Failed-login count from one IP that triggers a High brute-force finding.",
    )
    return parser.parse_args(argv)


def configure_logger(output_path: Path) -> logging.Logger:
    """Configure operational logging to console and file."""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("security_log_analyzer")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    file_handler = logging.FileHandler(output_path, mode="w", encoding="utf-8")
    file_handler.setFormatter(formatter)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


def validate_input_file(input_path: Path) -> Path:
    """Validate that the input path is safe to read for this lab task."""

    resolved = input_path.expanduser().resolve()

    if not resolved.exists():
        raise AuditError(f"Loggfil saknas: {resolved}")

    if not resolved.is_file():
        raise AuditError(f"Indata är inte en vanlig fil: {resolved}")

    if resolved.stat().st_size > MAX_INPUT_BYTES:
        raise AuditError(
            f"Loggfilen är större än tillåten labbgräns ({MAX_INPUT_BYTES} bytes): {resolved}"
        )

    return resolved


def sanitize_line(line: str) -> str:
    """Remove control characters that can make terminal output misleading."""

    return CONTROL_CHARS.sub("", line).strip()


def read_log_lines(input_path: Path) -> list[str]:
    """Read and sanitize log lines."""

    try:
        with input_path.open("r", encoding="utf-8") as handle:
            return [sanitize_line(line) for line in handle if sanitize_line(line)]
    except UnicodeDecodeError as exc:
        raise AuditError("Loggfilen måste vara UTF-8-kodad.") from exc
    except OSError as exc:
        raise AuditError(f"Kunde inte läsa loggfilen: {exc}") from exc


def extract_source_ip(line: str) -> str | None:
    """Extract a source IP from a normalized log line."""

    match = SOURCE_IP_PATTERN.search(line)
    if not match:
        return None
    return match.group(1)


def find_pattern_matches(lines: Iterable[str]) -> list[Finding]:
    """Find direct matches from configured pattern rules."""

    findings: list[Finding] = []

    for line_number, line in enumerate(lines, start=1):
        for rule in PATTERN_RULES:
            if rule.expression.search(line):
                findings.append(
                    Finding(
                        line_number=line_number,
                        risk=rule.risk,
                        category=rule.category,
                        message=line,
                        recommendation=rule.recommendation,
                    )
                )

    return findings


def find_bruteforce_patterns(lines: Sequence[str], threshold: int) -> list[Finding]:
    """Detect brute-force-like behavior from repeated failed logins per IP."""

    if threshold < 2:
        raise AuditError("Brute force-tröskeln måste vara minst 2.")

    failed_login_pattern = re.compile(
        r"\b(failed login|authentication failure|invalid password)\b", re.IGNORECASE
    )
    failed_by_ip: Counter[str] = Counter()

    for line in lines:
        if not failed_login_pattern.search(line):
            continue
        source_ip = extract_source_ip(line)
        if source_ip:
            failed_by_ip[source_ip] += 1

    findings: list[Finding] = []
    for source_ip, count in sorted(failed_by_ip.items()):
        if count >= threshold:
            findings.append(
                Finding(
                    line_number=0,
                    risk="High",
                    category="Brute force pattern",
                    message=f"{count} misslyckade inloggningar från ip={source_ip}",
                    recommendation="Blockera eller begränsa källan i labb, verifiera kontolåsning och granska tidsmönster.",
                )
            )

    return findings


def risk_summary(findings: Sequence[Finding]) -> Counter[str]:
    """Count findings by risk level."""

    return Counter(finding.risk for finding in findings)


def sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Sort findings by risk level, category and line number."""

    return sorted(
        findings,
        key=lambda finding: (
            -RISK_ORDER.get(finding.risk, 0),
            finding.category,
            finding.line_number,
        ),
    )


def generate_report(input_path: Path, findings: Sequence[Finding], total_lines: int) -> str:
    """Generate a plain text report from findings."""

    sorted_items = sort_findings(findings)
    summary = risk_summary(sorted_items)
    lines: list[str] = [
        "Security Log Analyzer - textbaserad rapport",
        "=" * 52,
        f"Analyserad fil: {input_path}",
        f"Antal loggrader: {total_lines}",
        f"Totalt antal fynd: {len(sorted_items)}",
        "",
        "Risköversikt",
        "-" * 52,
        f"High:   {summary.get('High', 0)}",
        f"Medium: {summary.get('Medium', 0)}",
        f"Low:    {summary.get('Low', 0)}",
        "",
        "Detaljerade fynd",
        "-" * 52,
    ]

    if not sorted_items:
        lines.append("Inga riskmönster hittades i testdatan.")
    else:
        for index, finding in enumerate(sorted_items, start=1):
            location = "aggregerad analys" if finding.line_number == 0 else f"rad {finding.line_number}"
            lines.extend(
                [
                    f"{index}. Risk: {finding.risk}",
                    f"   Kategori: {finding.category}",
                    f"   Plats: {location}",
                    f"   Observation: {finding.message}",
                    f"   Rekommendation: {finding.recommendation}",
                    "",
                ]
            )

    lines.extend(
        [
            "Auditkommentar",
            "-" * 52,
            "Skriptet gör inga ändringar i systemet. Det läser endast testdata,",
            "klassificerar riskmönster och skriver denna rapport till testresult/.",
        ]
    )

    return "\n".join(lines)


def append_report(output_path: Path, report: str) -> None:
    """Append the generated report to the configured output file."""

    with output_path.open("a", encoding="utf-8") as handle:
        handle.write("\n")
        handle.write(report)
        handle.write("\n")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the security log analyzer."""

    args = parse_args(argv or sys.argv[1:])
    output_path = args.output.expanduser().resolve()
    logger = configure_logger(output_path)

    logger.info("Startar Security Log Analyzer i audit/check mode.")
    logger.info("Output skrivs till %s", output_path)

    try:
        input_path = validate_input_file(args.input)
        lines = read_log_lines(input_path)
        logger.info("Läste %s loggrader från %s", len(lines), input_path)

        findings = find_pattern_matches(lines)
        findings.extend(find_bruteforce_patterns(lines, args.bruteforce_threshold))

        high_count = risk_summary(findings).get("High", 0)
        report = generate_report(input_path, findings, len(lines))

        if high_count > 0:
            logger.warning("Analys klar med högriskfynd. Exitkod 2.")
            exit_code = 2
        else:
            logger.info("Analys klar utan högriskfynd. Exitkod 0.")
            exit_code = 0

        for handler in logger.handlers:
            handler.flush()

        append_report(output_path, report)
        print(report)
        return exit_code

    except AuditError as exc:
        logger.error("Analysen avbröts: %s", exc)
        return 1
    except Exception:
        logger.exception("Oväntat fel uppstod.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
