import json
import os
import threading
from typing import Any, Dict


class StateManager:
    """
    Manages the persistent state of the autonomous agent.
    Handles loading, saving, and atomic updates to a JSON state file.
    """

    def __init__(self, state_file: str = "orchestrator/state.json"):
        self.state_file = state_file
        self._lock = threading.Lock()
        self._state: Dict[str, Any] = {}
        self._load()

    def _load(self) -> None:
        """Loads the state from the file."""
        with self._lock:
            if os.path.exists(self.state_file):
                try:
                    with open(self.state_file, "r") as f:
                        self._state = json.load(f)
                except (json.JSONDecodeError, IOError) as e:
                    print(f"[ERROR] Failed to load state file: {e}")
                    self._state = {}
            else:
                self._state = {}

    def _save(self) -> None:
        """Saves the current state to the file atomically."""
        temp_file = f"{self.state_file}.tmp"
        try:
            with open(temp_file, "w") as f:
                json.dump(self._state, f, indent=2)
            os.replace(temp_file, self.state_file)
        except IOError as e:
            print(f"[ERROR] Failed to save state file: {e}")

    def get(self, key: str, default: Any = None) -> Any:
        """Retrieves a value from the state."""
        with self._lock:
            return self._state.get(key, default)

    def set(self, key: str, value: Any) -> None:
        """Sets a value in the state and persists it."""
        with self._lock:
            self._state[key] = value
            self._save()

    def update(self, updates: Dict[str, Any]) -> None:
        """Updates multiple keys in the state and persists it."""
        with self._lock:
            self._state.update(updates)
            self._save()

    def delete(self, key: str) -> None:
        """Deletes a key from the state."""
        with self._lock:
            if key in self._state:
                del self._state[key]
                self._save()

    @property
    def all(self) -> Dict[str, Any]:
        """Returns a copy of the entire state."""
        with self._lock:
            return self._state.copy()

    def reset(self) -> None:
        """Resets the state to an empty dictionary."""
        with self._lock:
            self._state = {}
            self._save()
