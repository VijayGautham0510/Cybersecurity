from __future__ import annotations

import json
import pickle
from pathlib import Path

from .config import Settings
from .learning import BehaviorEngine


class EngineStateStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)

    def load(self, engine: BehaviorEngine) -> dict[str, bool]:
        state_loaded = False
        model_loaded = False

        if self.settings.state_json_path.exists():
            with self.settings.state_json_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
            engine.import_state(payload)
            state_loaded = True

        if self.settings.model_pickle_path.exists():
            with self.settings.model_pickle_path.open("rb") as handle:
                payload = pickle.load(handle)
            engine.import_model_state(payload)
            model_loaded = True

        return {
            "state_loaded": state_loaded,
            "model_loaded": model_loaded,
        }

    def save(self, engine: BehaviorEngine) -> None:
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        self._save_json(self.settings.state_json_path, engine.export_state())
        self._save_pickle(self.settings.model_pickle_path, engine.export_model_state())

    @staticmethod
    def _save_json(path: Path, payload: dict) -> None:
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with tmp_path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        tmp_path.replace(path)

    @staticmethod
    def _save_pickle(path: Path, payload: dict) -> None:
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with tmp_path.open("wb") as handle:
            pickle.dump(payload, handle)
        tmp_path.replace(path)
