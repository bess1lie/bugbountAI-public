from unittest.mock import MagicMock, patch
from framework.cli.main import main
from framework.target_manager.manager import TargetManager
from framework.state_manager.manager import StateManager
from framework.events.bus import EventBus

def test_target_add_cli():
    # Setup mocks with a real state dict for read/write
    state_store: dict[str, dict] = {"targets.json": {"targets": {}}}

    with patch("framework.cli.main.StateManager") as mock_sm_class, \
         patch("framework.events.bus.EventBus.get_instance") as mock_bus_get, \
          patch("framework.notifications.service.NotificationManager"):

        mock_sm_instance = MagicMock(spec=StateManager)
        mock_sm_class.return_value = mock_sm_instance

        def mock_read(path: str) -> dict:
            return state_store.get(path, {})
        def mock_write(path: str, data: dict, role=None, reason="") -> None:
            state_store[path] = data

        mock_sm_instance.read.side_effect = mock_read
        mock_sm_instance.write.side_effect = mock_write

        mock_bus = MagicMock(spec=EventBus)
        mock_bus_get.return_value = mock_bus

        # We need to mock the components loaded in main.py
        with patch("framework.cli.main._load_components") as mock_load:
            tm = TargetManager(mock_sm_instance, event_bus=mock_bus)
            mock_load.return_value = {
                "sm": mock_sm_instance,
                "tm": tm,
                "ee": MagicMock(),
                "planner": MagicMock(),
                "de": MagicMock(),
                "gov": MagicMock(),
                "rec": MagicMock(),
                "llm": MagicMock(),
                "hg": MagicMock(),
            }

            # Execute CLI command
            args = ["target", "add", "--domain", "test.com", "--source", "hackerone"]
            exit_code = main(args)

            assert exit_code == 0

            # Verify target was added to TargetManager
            targets = tm.get_all_targets()
            assert len(targets) == 1
            target = list(targets.values())[0]
            assert target.domain == "test.com"
            assert target.metadata.discovery_source == "hackerone"
