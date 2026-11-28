"""Punto de entrada para gunicorn (producción en Docker)."""
from app import app, init_db

init_db()

if __name__ == "__main__":  # pragma: no cover
    app.run()
