from __future__ import annotations

import os
import signal
import sys
import threading

from app.server import ExposureHTTPServer
from app.store import ExposureStore


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    base_dir = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.environ.get("DATA_DIR", os.path.join(base_dir, "data"))

    store = ExposureStore(data_dir)
    server = ExposureHTTPServer(("0.0.0.0", port), store)

    def _shutdown(signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
        store.close()


if __name__ == "__main__":
    main()
