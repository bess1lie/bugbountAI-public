from __future__ import annotations


from framework.observability import (
    CorrelationTree,
    ExecutionTimeline,
    RuntimeDashboard,
    TraceCollector,
)


class TestExecutionTimeline:
    def test_record_event(self) -> None:
        timeline = ExecutionTimeline()
        event = timeline.record_event("pipeline_start", "pipeline", "Pipeline started")
        assert event.event_type == "pipeline_start"
        assert event.source == "pipeline"

    def test_get_events(self) -> None:
        timeline = ExecutionTimeline()
        timeline.record_event("start", "pipeline", "Started")
        timeline.record_event("end", "pipeline", "Ended")
        events = timeline.get_events()
        assert len(events) == 2

    def test_get_events_by_type(self) -> None:
        timeline = ExecutionTimeline()
        timeline.record_event("start", "pipeline", "Started")
        timeline.record_event("error", "pipeline", "Error occurred")
        events = timeline.get_events(event_type="start")
        assert len(events) == 1

    def test_get_timeline_summary(self) -> None:
        timeline = ExecutionTimeline()
        timeline.record_event("start", "pipeline", "Started")
        timeline.record_event("end", "pipeline", "Ended")
        summary = timeline.get_timeline_summary()
        assert summary["total_events"] == 2

    def test_clear(self) -> None:
        timeline = ExecutionTimeline()
        timeline.record_event("start", "pipeline", "Started")
        timeline.clear()
        assert len(timeline.get_events()) == 0


class TestTraceCollector:
    def test_start_span(self) -> None:
        collector = TraceCollector()
        span = collector.start_span("trace1", "pipeline.run")
        assert span.trace_id == "trace1"
        assert span.operation == "pipeline.run"

    def test_end_span(self) -> None:
        collector = TraceCollector()
        span = collector.start_span("trace1", "pipeline.run")
        collector.end_span(span)
        assert span.end_time != ""
        assert span.status == "ok"

    def test_get_trace(self) -> None:
        collector = TraceCollector()
        collector.start_span("trace1", "op1")
        collector.start_span("trace1", "op2")
        collector.start_span("trace2", "op3")
        trace = collector.get_trace("trace1")
        assert len(trace) == 2

    def test_get_all_traces(self) -> None:
        collector = TraceCollector()
        collector.start_span("trace1", "op1")
        collector.start_span("trace2", "op2")
        traces = collector.get_all_traces()
        assert len(traces) == 2

    def test_get_trace_summary(self) -> None:
        collector = TraceCollector()
        collector.start_span("trace1", "op1")
        collector.start_span("trace1", "op2")
        summary = collector.get_trace_summary()
        assert summary["total_traces"] == 1
        assert summary["total_spans"] == 2


class TestCorrelationTree:
    def test_add_node(self) -> None:
        tree = CorrelationTree()
        tree.add_node("n1", "pipeline")
        summary = tree.get_summary()
        assert summary["total_nodes"] == 1

    def test_add_edge(self) -> None:
        tree = CorrelationTree()
        tree.add_node("n1", "pipeline")
        tree.add_node("n2", "planner")
        tree.add_edge("n1", "n2")
        summary = tree.get_summary()
        assert summary["total_edges"] == 1

    def test_get_children(self) -> None:
        tree = CorrelationTree()
        tree.add_node("n1", "pipeline")
        tree.add_node("n2", "planner")
        tree.add_node("n3", "executor")
        tree.add_edge("n1", "n2")
        tree.add_edge("n1", "n3")
        children = tree.get_children("n1")
        assert len(children) == 2

    def test_get_parents(self) -> None:
        tree = CorrelationTree()
        tree.add_node("n1", "pipeline")
        tree.add_node("n2", "planner")
        tree.add_edge("n1", "n2")
        parents = tree.get_parents("n2")
        assert len(parents) == 1
        assert parents[0] == "n1"

    def test_get_tree(self) -> None:
        tree = CorrelationTree()
        tree.add_node("n1", "pipeline")
        tree.add_node("n2", "planner")
        tree.add_edge("n1", "n2")
        result = tree.get_tree("n1")
        assert result["node_id"] == "n1"
        assert len(result["children"]) == 1


class TestRuntimeDashboard:
    def test_get_dashboard(self) -> None:
        dashboard = RuntimeDashboard()
        dashboard.timeline.record_event("start", "pipeline", "Started")
        dashboard.traces.start_span("trace1", "op1")
        result = dashboard.get_dashboard()
        assert "timeline" in result
        assert "traces" in result
        assert "correlation_tree" in result

    def test_clear(self) -> None:
        dashboard = RuntimeDashboard()
        dashboard.timeline.record_event("start", "pipeline", "Started")
        dashboard.traces.start_span("trace1", "op1")
        dashboard.clear()
        result = dashboard.get_dashboard()
        assert result["timeline"]["total_events"] == 0
        assert result["traces"]["total_spans"] == 0
