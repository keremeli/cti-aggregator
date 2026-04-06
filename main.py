"""CTI Feed Aggregator — application entry point.

Wires together the database, writer thread, Flask app, and APScheduler.
"""

from __future__ import annotations

import logging
import queue
import threading

from dotenv import load_dotenv

# Load .env before anything reads os.environ (local dev only;
# in Docker, env vars come from docker-compose env_file).
load_dotenv()

from apscheduler.schedulers.background import BackgroundScheduler  # noqa: E402
from flask import Flask  # noqa: E402

from app.api.routes import api_bp  # noqa: E402
from app.api.routes_settings import settings_bp  # noqa: E402
from app.api.routes_stats import stats_bp  # noqa: E402
from app.pipeline.writer import start_enricher_thread, start_writer_thread  # noqa: E402
from app.scheduler import register_jobs, run_all_once  # noqa: E402
from app.storage.db import get_connection, init_schema  # noqa: E402
from config import CONFIG  # noqa: E402


def create_app() -> Flask:
    """Create and configure the Flask application.

    Returns:
        A Flask app instance with the API blueprint registered.
    """
    app = Flask(__name__, static_folder="../dashboard", static_url_path="/dashboard")
    app.register_blueprint(api_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(stats_bp)

    @app.after_request
    def _set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline'"
        )
        return response

    return app


def main() -> None:
    """Initialise all components and start the application."""
    # ---- Logging -----------------------------------------------------------
    logging.basicConfig(
        level=CONFIG["LOG_LEVEL"],
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger(__name__)
    logger.info("Starting CTI Feed Aggregator")

    # ---- Database ----------------------------------------------------------
    conn = get_connection(CONFIG["DATABASE_PATH"])
    init_schema(conn)

    # ---- Writer + enricher threads ------------------------------------------
    write_queue: queue.Queue = queue.Queue()
    start_writer_thread(conn, write_queue)
    start_enricher_thread(CONFIG["DATABASE_PATH"])

    # ---- Initial collection (background, non-blocking) ---------------------
    initial_thread = threading.Thread(
        target=run_all_once,
        args=(write_queue,),
        name="initial-collect",
        daemon=True,
    )
    initial_thread.start()
    logger.info("Initial collection started in background.")

    # ---- Flask app ---------------------------------------------------------
    app = create_app()
    app.config["write_queue"] = write_queue
    app.config["db_path"] = CONFIG["DATABASE_PATH"]

    # ---- Scheduler ---------------------------------------------------------
    scheduler = BackgroundScheduler()
    register_jobs(scheduler, write_queue)
    scheduler.start()
    app.config["scheduler"] = scheduler
    logger.info("Scheduler started — interval: %d min.", CONFIG["COLLECT_INTERVAL_MINUTES"])

    # ---- Run ---------------------------------------------------------------
    try:
        app.run(
            host=CONFIG["FLASK_HOST"],
            port=CONFIG["FLASK_PORT"],
            debug=CONFIG["FLASK_DEBUG"],
            use_reloader=False,  # reloader would duplicate the scheduler thread
        )
    finally:
        scheduler.shutdown(wait=False)
        logger.info("Scheduler shut down.")


if __name__ == "__main__":
    main()
