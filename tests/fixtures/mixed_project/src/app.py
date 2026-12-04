"""Flask application."""

from flask import Flask

app = Flask(__name__)


@app.route("/")
def hello():
    return "Hello from Flask!"


@app.route("/api/<path:path>")
def api(path):
    return {"path": path}
