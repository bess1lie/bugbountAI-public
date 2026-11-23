from __future__ import annotations

from typing import Any


from framework.callback.server import CallbackServer, CallbackInteraction


class TestCallbackServer:
    def test_create_interaction(self):
        i = CallbackInteraction(
            interaction_type="http_get",
            source="127.0.0.1",
            timestamp="2025-01-01T00:00:00",
            data={"path": "/test"},
            interaction_id="cb_12345",
        )
        assert i.interaction_type == "http_get"
        assert i.source == "127.0.0.1"
        assert i.data["path"] == "/test"

    def test_start_stop(self, tmp_path: Any):
        server = CallbackServer(host="127.0.0.1", port=0, data_dir=str(tmp_path))
        assert not server.is_running
        server.start()
        assert server.is_running
        server.stop()
        assert not server.is_running

    def test_callback_url(self):
        server = CallbackServer(host="127.0.0.1", port=8888, data_dir="/tmp")
        assert "127.0.0.1:8888" in server.callback_url

    def test_record_interaction(self, tmp_path: Any):
        server = CallbackServer(host="127.0.0.1", port=0, data_dir=str(tmp_path))
        interaction = CallbackInteraction(
            interaction_type="http_get",
            source="127.0.0.1",
            timestamp="2025-01-01T00:00:00",
            data={"path": "/oob-test"},
            interaction_id="cb_test_001",
        )
        server._record_interaction(interaction)
        assert server.interaction_count() == 1

    def test_get_interactions(self, tmp_path: Any):
        server = CallbackServer(host="127.0.0.1", port=0, data_dir=str(tmp_path))
        i1 = CallbackInteraction("http_get", "127.0.0.1", "2025-01-01T00:00:00", {"path": "/a"}, "cb_1")
        i2 = CallbackInteraction("http_post", "127.0.0.1", "2025-01-01T00:00:01", {"path": "/b"}, "cb_2")
        server._record_interaction(i1)
        server._record_interaction(i2)
        assert len(server.get_interactions()) == 2
        gets = server.get_interactions_by_type("http_get")
        assert len(gets) == 1
        assert gets[0].interaction_id == "cb_1"

    def test_clear_interactions(self, tmp_path: Any):
        server = CallbackServer(host="127.0.0.1", port=0, data_dir=str(tmp_path))
        i = CallbackInteraction("http_get", "127.0.0.1", "2025-01-01T00:00:00", {}, "cb_1")
        server._record_interaction(i)
        assert server.interaction_count() == 1
        server.clear_interactions()
        assert server.interaction_count() == 0

    def test_has_interactions_since(self, tmp_path: Any):
        server = CallbackServer(host="127.0.0.1", port=0, data_dir=str(tmp_path))
        i = CallbackInteraction("http_get", "127.0.0.1", "2025-01-01T00:05:00", {}, "cb_1")
        server._record_interaction(i)
        assert server.has_interactions_since("2025-01-01T00:00:00")
        assert not server.has_interactions_since("2025-01-01T00:10:00")

    def test_stats(self, tmp_path: Any):
        server = CallbackServer(host="127.0.0.1", port=0, data_dir=str(tmp_path))
        i1 = CallbackInteraction("http_get", "127.0.0.1", "2025-01-01T00:00:00", {}, "cb_1")
        i2 = CallbackInteraction("http_post", "127.0.0.1", "2025-01-01T00:00:00", {}, "cb_2")
        server._record_interaction(i1)
        server._record_interaction(i2)
        stats = server.stats()
        assert stats["total_interactions"] == 2
        assert stats["by_type"]["http_get"] == 1
        assert stats["by_type"]["http_post"] == 1
        assert stats["running"] is False
