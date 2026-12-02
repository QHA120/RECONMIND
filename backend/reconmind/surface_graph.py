from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from reconmind.surface_analysis import SurfaceAnalysis, analyze_surface


@dataclass(frozen=True)
class GraphNode:
    id: str
    type: str
    label: str
    properties: dict


@dataclass(frozen=True)
class GraphEdge:
    id: str
    source: str
    target: str
    relationship: str
    properties: dict


@dataclass(frozen=True)
class SurfaceGraph:
    nodes: list[GraphNode]
    edges: list[GraphEdge]


def _stable_id(kind: str, identity: str) -> str:
    digest = hashlib.sha256(f"{kind}:{identity}".encode()).hexdigest()[:16]
    return f"{kind}-{digest}"


def build_surface_graph(analysis: SurfaceAnalysis) -> SurfaceGraph:
    """Create a stable graph of host identities and imported service observations."""
    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}
    host_ids: dict[str, str] = {}

    for host in analysis.hosts:
        identity = host.identity.casefold()
        host_id = _stable_id("host", identity)
        host_ids[identity] = host_id
        existing_host = nodes.get(host_id)
        hostnames = set(host.hostnames)
        if existing_host:
            hostnames.update(existing_host.properties["hostnames"])
        nodes[host_id] = GraphNode(
            id=host_id,
            type="host",
            label=identity,
            properties={
                "hostnames": sorted(hostnames, key=lambda value: (value.casefold(), value))
            },
        )
        for address in host.addresses:
            address_key = f"{address.address_type.casefold()}:{address.address.casefold()}"
            address_id = _stable_id("address", address_key)
            existing_address = nodes.get(address_id)
            vendors = {address.vendor} if address.vendor else set()
            if existing_address and existing_address.properties.get("vendor"):
                vendors.add(existing_address.properties["vendor"])
            vendor = sorted(vendors, key=lambda value: (value.casefold(), value))
            nodes[address_id] = GraphNode(
                id=address_id,
                type="address",
                label=address.address.casefold(),
                properties={
                    "address_type": address.address_type,
                    **({"vendor": vendor[0]} if vendor else {}),
                },
            )
            edge_key = f"{host_id}:has_address:{address_id}"
            edge_id = _stable_id("edge", edge_key)
            edges[edge_id] = GraphEdge(
                id=edge_id,
                source=host_id,
                target=address_id,
                relationship="has_address",
                properties={},
            )

    for service in analysis.services:
        host_id = host_ids[service.host.casefold()]
        service_key = json.dumps(
            [
                service.host.casefold(),
                service.port,
                service.protocol.casefold(),
                service.service.casefold(),
                service.product,
                service.version,
            ],
            separators=(",", ":"),
        )
        service_id = _stable_id("service", service_key)
        label = f"{service.port if service.port is not None else 'unknown'}/{service.protocol} "
        label += service.service
        nodes[service_id] = GraphNode(
            id=service_id,
            type="service",
            label=label,
            properties={
                "port": service.port,
                "protocol": service.protocol,
                "service": service.service,
                **({"product": service.product} if service.product else {}),
                **({"version": service.version} if service.version else {}),
            },
        )
        edge_key = f"{host_id}:observed_service:{service_id}"
        edge_id = _stable_id("edge", edge_key)
        edges[edge_id] = GraphEdge(
            id=edge_id,
            source=host_id,
            target=service_id,
            relationship="observed_service",
            properties={"evidence": "imported_nmap_json"},
        )

    return SurfaceGraph(
        nodes=sorted(nodes.values(), key=lambda node: (node.type, node.label, node.id)),
        edges=sorted(
            edges.values(),
            key=lambda edge: (edge.relationship, edge.source, edge.target),
        ),
    )


def graph_from_scan(input_path: Path) -> SurfaceGraph:
    """Build a graph from a local imported scan; this function makes no network requests."""
    return build_surface_graph(analyze_surface(input_path))


def format_surface_graph(graph: SurfaceGraph) -> str:
    return json.dumps(asdict(graph), indent=2, sort_keys=True)
