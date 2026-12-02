import json
from pathlib import Path

from reconmind.cli import main
from reconmind.surface_graph import format_surface_graph, graph_from_scan


def _write_artifact(tmp_path: Path) -> Path:
    input_path = tmp_path / "scan.json"
    input_path.write_text(
        json.dumps(
            {
                "hosts": [
                    {
                        "addresses": [
                            {"address": "192.0.2.10", "type": "ipv4"},
                            {
                                "address": "08:00:27:AA:BB:CC",
                                "type": "mac",
                                "vendor": "VirtualBox",
                            },
                        ],
                        "hostnames": [{"name": "lab.example", "type": "PTR"}],
                        "ports": [
                            {
                                "port": 22,
                                "protocol": "tcp",
                                "state": "open",
                                "service": {
                                    "name": "ssh",
                                    "product": "OpenSSH",
                                    "version": "9.2",
                                },
                            },
                            {
                                "port": 443,
                                "protocol": "tcp",
                                "state": "closed",
                                "service": {"name": "https"},
                            },
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return input_path


def test_surface_graph_has_stable_nodes_and_evidence_edges(tmp_path: Path) -> None:
    input_path = _write_artifact(tmp_path)

    graph = graph_from_scan(input_path)

    assert format_surface_graph(graph) == format_surface_graph(graph_from_scan(input_path))
    nodes_by_type = {}
    for node in graph.nodes:
        nodes_by_type.setdefault(node.type, []).append(node)
    assert len(nodes_by_type["host"]) == 1
    assert len(nodes_by_type["address"]) == 2
    assert len(nodes_by_type["service"]) == 1
    assert nodes_by_type["host"][0].properties["hostnames"] == ["lab.example"]
    assert any(node.properties.get("vendor") == "VirtualBox" for node in nodes_by_type["address"])
    assert {edge.relationship for edge in graph.edges} == {
        "has_address",
        "observed_service",
    }
    node_ids = {node.id for node in graph.nodes}
    assert all(edge.source in node_ids and edge.target in node_ids for edge in graph.edges)


def test_graph_cli_writes_json_output(tmp_path: Path, capsys) -> None:
    input_path = _write_artifact(tmp_path)
    output_path = tmp_path / "reports" / "graph.json"

    exit_code = main(
        [
            "--log-level",
            "ERROR",
            "graph",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ]
    )

    captured = capsys.readouterr()
    report = json.loads(output_path.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert captured.out == ""
    assert captured.err == ""
    assert len(report["nodes"]) == 4
    assert len(report["edges"]) == 3
