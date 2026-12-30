"""The one line Elucetic Home shows for this app, given with its health check.

Home asks every two seconds and takes a slow answer to mean that the app is down, so
the health check never waits for the database: it gives the last line, and a new one is
worked out beside it now and then.
"""

import threading
import time
from collections.abc import Callable

FRESH = 10.0  # seconds


class Saying:
    def __init__(self, work_out: Callable[[], str]):
        self._work_out = work_out
        self._line = ""
        self._at = 0.0
        self._busy = threading.Lock()

    def line(self) -> str:
        if time.monotonic() - self._at > FRESH and self._busy.acquire(blocking=False):
            threading.Thread(target=self._refresh, daemon=True).start()
        return self._line

    def _refresh(self) -> None:
        try:
            self._line = self._work_out()
        except Exception:  # noqa: BLE001 - the database may be starting or gone; Home then shows no line
            self._line = ""
        finally:
            self._at = time.monotonic()
            self._busy.release()
