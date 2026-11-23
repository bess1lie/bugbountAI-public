from __future__ import annotations

import json
import logging
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from framework.paths import get_logs_dir, secure_directory

logger = logging.getLogger(__name__)


class TimelineEvent:
    def __init__(self, event_type: str, source: str, description: str):
        self.event_type = event_type
        self.source = source
        self.description = description
        self.timestamp: str = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "source": self.source,
            "description": self.description,
            "timestamp": self.timestamp,
        }


class ExecutionTimeline:
    def __init__(self):
        self._events: list[TimelineEvent] = []

    def record_event(self, event_type: str, source: str, description: str) -> TimelineEvent:
        event = TimelineEvent(event_type, source, description)
        self._events.append(event)
        return event

    def get_events(self, event_type: str | None = None) -> list[TimelineEvent]:
        if event_type is None:
            return list(self._events)
        return [e for e in self._events if e.event_type == event_type]

    def get_timeline_summary(self) -> dict[str, Any]:
        types: dict[str, int] = {}
        for e in self._events:
            types[e.event_type] = types.get(e.event_type, 0) + 1
        return {"total_events": len(self._events), "event_types": types}

    def clear(self) -> None:
        self._events.clear()

    def serialize(self) -> list[dict[str, Any]]:
        return [e.to_dict() for e in self._events]

    def save(self, file_path: str | Path) -> None:
        fpath = Path(file_path)
        secure_directory(fpath.parent)
        fpath.write_text(json.dumps(self.serialize(), indent=2, ensure_ascii=False))
        try:
            fpath.chmod(0o600)
        except OSError:
            pass

    def load(self, file_path: str | Path) -> None:
        fpath = Path(file_path)
        if fpath.exists():
            data = json.loads(fpath.read_text())
            for entry in data:
                event = TimelineEvent(entry["event_type"], entry.get("source", ""), entry.get("description", ""))
                event.timestamp = entry.get("timestamp", event.timestamp)
                self._events.append(event)


class TraceSpan:
    def __init__(self, trace_id: str, operation: str):
        self.trace_id = trace_id
        self.operation = operation
        self.start_time: str = datetime.now(timezone.utc).isoformat()
        self.end_time: str = ""
        self.status: str = "started"

    def finish(self, status: str = "ok") -> None:
        self.end_time = datetime.now(timezone.utc).isoformat()
        self.status = status

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "operation": self.operation,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "status": self.status,
        }


class TraceCollector:
    def __init__(self):
        self._spans: list[TraceSpan] = []

    def start_span(self, trace_id: str, operation: str) -> TraceSpan:
        span = TraceSpan(trace_id, operation)
        self._spans.append(span)
        return span

    def end_span(self, span: TraceSpan, status: str = "ok") -> None:
        span.finish(status)

    def get_trace(self, trace_id: str) -> list[TraceSpan]:
        return [s for s in self._spans if s.trace_id == trace_id]

    def get_all_traces(self) -> dict[str, list[TraceSpan]]:
        result: dict[str, list[TraceSpan]] = {}
        for s in self._spans:
            result.setdefault(s.trace_id, []).append(s)
        return result

    def get_trace_summary(self) -> dict[str, Any]:
        traces = self.get_all_traces()
        return {"total_traces": len(traces), "total_spans": len(self._spans)}

    def serialize(self) -> list[dict[str, Any]]:
        return [s.to_dict() for s in self._spans]

    def save(self, file_path: str | Path) -> None:
        fpath = Path(file_path)
        secure_directory(fpath.parent)
        fpath.write_text(json.dumps(self.serialize(), indent=2, ensure_ascii=False))
        try:
            fpath.chmod(0o600)
        except OSError:
            pass

    def load(self, file_path: str | Path) -> None:
        fpath = Path(file_path)
        if fpath.exists():
            data = json.loads(fpath.read_text())
            for entry in data:
                span = TraceSpan(entry["trace_id"], entry["operation"])
                span.start_time = entry.get("start_time", span.start_time)
                span.end_time = entry.get("end_time", "")
                span.status = entry.get("status", "started")
                self._spans.append(span)


class CorrelationTree:
    def __init__(self):
        self._nodes: dict[str, dict[str, Any]] = {}
        self._edges: list[tuple[str, str]] = []

    def add_node(self, node_id: str, label: str, **props: Any) -> None:
        self._nodes[node_id] = {"id": node_id, "label": label, "props": props}

    def add_edge(self, source_id: str, target_id: str) -> None:
        self._edges.append((source_id, target_id))

    def get_children(self, node_id: str) -> list[str]:
        return [t for s, t in self._edges if s == node_id]

    def get_parents(self, node_id: str) -> list[str]:
        return [s for s, t in self._edges if t == node_id]

    def get_tree(self, node_id: str) -> dict[str, Any]:
        result: dict[str, Any] = {"node_id": node_id, "children": []}
        for child in self.get_children(node_id):
            result["children"].append(self.get_tree(child))
        return result

    def get_summary(self) -> dict[str, Any]:
        return {"total_nodes": len(self._nodes), "total_edges": len(self._edges)}

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": {nid: ndata for nid, ndata in self._nodes.items()},
            "edges": [{"source": s, "target": t} for s, t in self._edges],
        }

    def find_path(self, from_id: str, to_id: str) -> list[str]:
        if from_id not in self._nodes or to_id not in self._nodes:
            return []
        visited: set[str] = set()
        queue: deque[tuple[str, list[str]]] = deque()
        queue.append((from_id, [from_id]))
        visited.add(from_id)
        while queue:
            current, path = queue.popleft()
            if current == to_id:
                return path
            for child in self.get_children(current):
                if child not in visited:
                    visited.add(child)
                    queue.append((child, path + [child]))
            for parent in self.get_parents(current):
                if parent not in visited:
                    visited.add(parent)
                    queue.append((parent, path + [parent]))
        return []


class RuntimeDashboard:
    def __init__(self):
        self.timeline = ExecutionTimeline()
        self.traces = TraceCollector()
        self.correlation_tree = CorrelationTree()

    def get_dashboard(self) -> dict[str, Any]:
        return {
            "timeline": self.timeline.get_timeline_summary(),
            "traces": self.traces.get_trace_summary(),
            "correlation_tree": self.correlation_tree.get_summary(),
        }

    def clear(self) -> None:
        self.timeline.clear()
        self.traces = TraceCollector()
        self.correlation_tree = CorrelationTree()


def timeline_to_mermaid(timeline: ExecutionTimeline) -> str:
    lines = ["timeline", "    title Execution Timeline"]
    for event in timeline.get_events():
        lines.append(f"    {event.timestamp[:19].replace('T', ' ')} : {event.event_type} : {event.description}")
    return "\n".join(lines)


def graph_to_mermaid_flowchart(nodes: dict[str, dict[str, Any]],
                                edges: list[dict[str, Any]]) -> str:
    lines = ["flowchart TD"]
    for nid, ndata in nodes.items():
        safe_id = nid.replace(":", "_").replace("@", "_").replace("/", "_").replace(".", "_")
        label = ndata.get("label", nid)
        lines.append(f"    {safe_id}[\"{label}\"]")
    for edge in edges:
        src = edge["source_id"].replace(":", "_").replace("@", "_").replace("/", "_").replace(".", "_")
        tgt = edge["target_id"].replace(":", "_").replace("@", "_").replace("/", "_").replace(".", "_")
        etype = edge.get("edge_type", "link")
        lines.append(f"    {src} -->|{etype}| {tgt}")
    return "\n".join(lines)


def graph_to_mermaid_timeline(nodes: dict[str, dict[str, Any]],
                               edges: list[dict[str, Any]]) -> str:
    return graph_to_mermaid_flowchart(nodes, edges)


class CheckpointReplay:
    def __init__(self, checkpoint_dir: str | Path | None = None):
        self.checkpoint_dir = Path(checkpoint_dir if checkpoint_dir is not None else get_logs_dir() / "checkpoints")
        self.checkpoints: list[dict[str, Any]] = []

    def load_all(self) -> list[dict[str, Any]]:
        self.checkpoints.clear()
        if not self.checkpoint_dir.exists():
            return self.checkpoints
        for f in sorted(self.checkpoint_dir.glob("checkpoint_*.json")):
            try:
                data = json.loads(f.read_text())
                data["_file"] = f.name
                self.checkpoints.append(data)
            except (json.JSONDecodeError, OSError) as e:
                logger.warning("Failed to load checkpoint %s: %s", f.name, e)
        return self.checkpoints

    def replay_sequence(self, step: int | None = None) -> list[dict[str, Any]]:
        if not self.checkpoints:
            self.load_all()
        if step is not None:
            return [self.checkpoints[step]] if step < len(self.checkpoints) else []
        return self.checkpoints


class TraceReplay:
    def __init__(self, trace_dir: str | Path | None = None):
        self.trace_dir = Path(trace_dir if trace_dir is not None else get_logs_dir() / "traces")
        self.traces: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def load_all(self) -> dict[str, list[dict[str, Any]]]:
        self.traces.clear()
        if not self.trace_dir.exists():
            return self.traces
        for f in sorted(self.trace_dir.glob("trace_*.json")):
            try:
                data = json.loads(f.read_text())
                if isinstance(data, list):
                    self.traces[f.stem] = data
                else:
                    self.traces[f.stem] = [data]
            except (json.JSONDecodeError, OSError) as e:
                logger.warning("Failed to load trace %s: %s", f.name, e)
        return dict(self.traces)

    def replay(self, trace_id: str) -> list[dict[str, Any]]:
        if not self.traces:
            self.load_all()
        return self.traces.get(trace_id, [])
