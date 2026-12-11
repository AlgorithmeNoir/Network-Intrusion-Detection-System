import os
from pathlib import Path

from flask import Flask, jsonify, request

from database.repositories import SQLiteStorage

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def create_app():
    app = Flask(__name__)
    app.config["DATABASE_PATH"] = os.environ.get(
        "NIDS_DATABASE",
        str(PROJECT_ROOT / "nids.sqlite"),
    )

    def get_limit():
        try:
            limit = int(request.args.get("limit", "100"))
        except ValueError:
            return None
        return limit if 1 <= limit <= 1000 else None

    @app.get("/api/alerts")
    def alerts():
        limit = get_limit()
        if limit is None:
            return jsonify(error="limit must be an integer from 1 to 1000"), 400

        status = request.args.get("status")
        if status not in (None, "new", "reviewed", "resolved"):
            return jsonify(error="invalid status"), 400

        with SQLiteStorage(app.config["DATABASE_PATH"]) as storage:
            results = storage.get_recent_alerts(limit=limit, status=status)
        return jsonify(results)

    @app.get("/api/windows")
    def windows():
        limit = get_limit()
        if limit is None:
            return jsonify(error="limit must be an integer from 1 to 1000"), 400

        with SQLiteStorage(app.config["DATABASE_PATH"]) as storage:
            results = storage.get_traffic_windows(limit=limit)
        return jsonify(results)

    @app.get("/api/flows")
    def flows():
        limit = get_limit()
        if limit is None:
            return jsonify(error="limit must be an integer from 1 to 1000"), 400

        with SQLiteStorage(app.config["DATABASE_PATH"]) as storage:
            results = storage.get_traffic_flows(limit=limit)
        return jsonify(results)

    return app


if __name__ == "__main__":
    create_app().run(debug=True)