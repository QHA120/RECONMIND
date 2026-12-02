# RECONMIND

AI-Assisted Attack Surface Intelligence & Authorized Pentest Copilot.

RECONMIND is a defensive security research project designed to analyze structured reconnaissance data from explicitly authorized systems in an isolated VirtualBox lab. It is not an autonomous exploitation platform.

## Current status

Phase 0 environment audit and initial Phase 1 lab validation are complete.
Phase 2 provides CLI Nmap XML ingestion; Phase 3 adds deterministic analysis, an observation graph, passive artifact checks, and human review records.

Validated:

- Intel Mac host running macOS 14.8.9
- VirtualBox 7.2.16
- Kali Linux scanner with Nmap 7.99
- Isolated VirtualBox network `192.168.56.0/24`
- Kali at `192.168.56.101`
- Metasploitable 2 at `192.168.56.102`
- Nmap XML output generated for the authorized Metasploitable target

Not yet implemented:

- Database
- AI provider integration
- Active validation (the tool does not run scans or network probes)

## CLI and read-only analysis

### Safety and authorization warning

Use this tool only on systems where you have explicit authorization. The MVP imports observed scan artifacts and does **not** run autonomous scanning. Service observations are not equivalent to confirmed vulnerabilities.

### Setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Run tests and lint:

```bash
python -m pytest -q
python -m ruff check .
```

### Import command

```bash
python -m reconmind import-nmap --input data/raw/metasploitable.xml --output data/processed/metasploitable.json
```

For the sanitized test fixture:

```bash
python -m reconmind import-nmap --input tests/fixtures/sanitized_nmap.xml --output data/processed/sanitized_nmap.json
```

### Summarize imported JSON

Text output remains the default:

```bash
python -m reconmind summarize --input data/processed/metasploitable.json
```

Filter by host address, open port, or service name. Filters can be combined; different filter types are combined with AND logic. Repeat a filter to match any of its values:

```bash
python -m reconmind summarize \
  --input data/processed/metasploitable.json \
  --host 192.168.56.102 \
  --port 80 \
  --service http
```

Generate a structured Markdown report:

```bash
python -m reconmind summarize \
  --input data/processed/metasploitable.json \
  --format markdown \
  --output reports/metasploitable.md
```

Generate machine-readable JSON:

```bash
python -m reconmind summarize \
  --input data/processed/metasploitable.json \
  --format json \
  --output reports/metasploitable.json
```

Without `--output`, the selected report is written to standard output. Output files create missing parent directories automatically. Logs are kept separate from report content, so JSON and Markdown reports can be redirected or saved safely.

This summary is deterministic observed Nmap service data and is not a confirmed vulnerability assessment.

### Deterministic surface analysis

Review rule-based observations from imported JSON without contacting any target:

```bash
python -m reconmind analyze \
  --input data/processed/metasploitable.json \
  --format markdown \
  --output reports/surface-analysis.md
```

Use `--format json` for machine-readable findings. Rules currently call out observed FTP/Telnet, remote administration, and HTTP service labels. Every finding includes the host, port, protocol, and service evidence that triggered the rule. These are review prompts based only on imported service labels—not vulnerability findings or claims that a service is reachable or misconfigured. No network activity is performed.

Build a machine-readable relationship graph from the same imported artifact:

```bash
python -m reconmind graph \
  --input data/processed/metasploitable.json \
  --output reports/surface-graph.json
```

The graph links host nodes to observed address and service-endpoint nodes. Its stable identifiers and edges describe evidence in the artifact; they do not represent attack paths or verified reachability.

### Passive artifact validation

Check imported data structure and completeness without contacting the scanned hosts:

```bash
python -m reconmind validate \
  --input data/processed/metasploitable.json \
  --format markdown
```

Validation reports distinguish errors, warnings, and passing checks. The command exits nonzero when an invalid open-port record is found. Reports describe the local artifact only; they do not confirm that an observed service is reachable or safe.

### Human review records

Generate a JSON analysis report, then record a human decision for one of its finding IDs:

```bash
python -m reconmind analyze \
  --input data/processed/metasploitable.json \
  --format json \
  --output reports/surface-analysis.json

python -m reconmind review \
  --analysis reports/surface-analysis.json \
  --ledger reports/reviews.json \
  --finding FINDING_ID \
  --decision acknowledged \
  --reviewer analyst \
  --rationale "Reviewed within the authorized lab scope."
```

Review records are append-only and linked to the exact analysis file by SHA-256. Decisions are documentation only: they do not trigger, authorize, or configure network actions.

### Imported JSON content

The imported scan JSON preserves observed data and includes:

- Scan metadata (`scanner`, `args`, timing, runstats)
- Hosts and addresses
- Ports and protocols
- Service names/products/versions when present
- Source/evidence metadata showing where the artifact came from

Analysis JSON adds deterministic findings and their supporting service observations. Review-ledger JSON stores decisions separately from the imported evidence.

## Safety boundary

Use RECONMIND only against localhost, the private VirtualBox lab, or systems for which explicit authorization exists. Do not scan the public Internet or networks that you do not own or have permission to test.

## Roadmap

1. Environment and lab validation
2. CLI MVP and safe Nmap XML ingestion
3. Deterministic attack-surface analysis (read-only rules available)
4. Attack-surface graph (observed relationships available)
5. Web dashboard
6. AI analysis abstraction
7. Human review records (decision ledger available)
8. Passive artifact validation (available; no active probes)
9. Evidence and reporting
10. Security hardening and portfolio demonstration
