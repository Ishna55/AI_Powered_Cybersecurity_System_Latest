"""Production WSGI entry point."""

import os

from app import app


def run_waitress():
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_PORT", "5000"))
    threads = int(os.getenv("FLASK_THREADS", "8"))
    from waitress import serve

    serve(app, host=host, port=port, threads=threads)


if __name__ == "__main__":
    run_waitress()
