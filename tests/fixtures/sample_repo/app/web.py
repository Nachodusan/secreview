"""API web de ejemplo (Flask) para probar el índice de código."""

import subprocess

from flask import Flask, redirect, request

from app import db
from app.util import normalize_name, safe_filename

app = Flask(__name__)


@app.route("/users")
def list_users():
    name = request.args.get("name", "")
    rows = db.find_user(normalize_name(name))
    return {"rows": rows}


@app.route("/users/safe")
def list_users_safe():
    name = request.args.get("name", "")
    return {"rows": db.find_user_safe(name)}


@app.route("/files/<path:filename>")
def download(filename):
    with open(safe_filename(filename)) as fh:
        return fh.read()


@app.route("/ping", methods=["POST"])
def ping():
    host = request.form["host"]
    out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
    return out.stdout


@app.route("/go")
def go():
    target = request.headers.get("X-Next") or request.cookies.get("next", "/")
    return redirect(target)
