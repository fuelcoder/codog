"""Background QThread workers for non-blocking streaming encryption and decryption."""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import QThread, Signal

from ..core import (
    DecryptOptions,
    EncryptOptions,
    decrypt_file,
    encrypt_file,
)


class EncryptWorker(QThread):
    """Runs encrypt_file off the Qt UI thread with progress and cancellation."""

    progress = Signal(int, int)
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        input_path: Path,
        output_path: Path,
        options: EncryptOptions,
    ) -> None:
        super().__init__()
        self._input_path = input_path
        self._output_path = output_path
        self._options = options
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        try:
            result = encrypt_file(
                self._input_path,
                self._output_path,
                self._options,
                progress_cb=lambda done, total: self.progress.emit(done, total),
                cancel_event=self._cancel_event,
            )
            self.succeeded.emit(result)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class DecryptWorker(QThread):
    """Runs decrypt_file off the Qt UI thread with progress and cancellation."""

    progress = Signal(int, int)
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        input_path: Path,
        output_path: Path,
        options: DecryptOptions,
    ) -> None:
        super().__init__()
        self._input_path = input_path
        self._output_path = output_path
        self._options = options
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        try:
            result = decrypt_file(
                self._input_path,
                self._output_path,
                self._options,
                progress_cb=lambda done, total: self.progress.emit(done, total),
                cancel_event=self._cancel_event,
            )
            self.succeeded.emit(result)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))
