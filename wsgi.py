"""Waitress entrypoint: python -m waitress --listen=0.0.0.0:8080 wsgi:application"""

from app import app

application = app

if __name__ == "__main__":
    # Local development only; the container uses waitress.
    app.run(host="0.0.0.0", port=8080, threaded=True)
