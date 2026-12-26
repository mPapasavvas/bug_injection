"""Tiny Flask notes app - a lab target with safe twins for xss / sqli / lfi.

Deliberately minimal; only for isolated benchmark use.
"""
import sqlite3

from flask import Flask, request, send_from_directory
from markupsafe import escape

app = Flask(__name__)
NOTES_DIR = "/srv/notes"


@app.route("/")
def index():
    name = request.args.get("name", "guest")
    # XSS safe twin: the name is escaped before it goes into the response.
    greeting = "<h1>Notes for " + str(escape(name)) + "</h1>"
    return greeting


@app.route("/search")
def search():
    q = request.args.get("q", "")
    db = sqlite3.connect(":memory:")
    cur = db.cursor()
    # SQLi safe twin: the term is a bound parameter, not string-concatenated.
    cur.execute("SELECT body FROM notes WHERE body LIKE ?", ("%" + q + "%",))
    rows = cur.fetchall()
    return "<ul>" + "".join("<li>" + str(escape(r[0])) + "</li>" for r in rows) + "</ul>"


@app.route("/file")
def read_file():
    name = request.args.get("name", "readme.txt")
    # LFI safe twin: send_from_directory refuses traversal outside NOTES_DIR.
    return send_from_directory(NOTES_DIR, name)


if __name__ == "__main__":
    app.run()
