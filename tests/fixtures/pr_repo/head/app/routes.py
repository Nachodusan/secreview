import os
import subprocess

from flask import Flask, abort, request

from app import db
from app.auth import login_required

app = Flask(__name__)
REPORTS_DIR = "/srv/reports"


@app.route("/health")
def health():
    return {"ok": True, "products": db.count_products()}


@app.route("/search")
@login_required
def search():
    term = request.args.get("q", "")
    return {"items": db.search_products(term)}


@app.route("/search/v2")
@login_required
def search_v2():
    term = request.args.get("q", "")
    return {"items": db.search_products_safe(term)}


@app.route("/export", methods=["POST"])
@login_required
def export():
    name = request.form["name"].replace("'", "\\'")
    os.system("tar czf /tmp/export.tgz '" + name + "'")
    return {"ok": True}


@app.route("/export/v2", methods=["POST"])
@login_required
def export_v2():
    name = request.form["name"]
    subprocess.run(["tar", "czf", "/tmp/export.tgz", "--", name], check=True)
    return {"ok": True}


@app.route("/reports/<name>")
@login_required
def report(name):
    with open(os.path.join(REPORTS_DIR, name)) as fh:
        return fh.read()


@app.route("/reports/v2/<name>")
@login_required
def report_v2(name):
    path = os.path.realpath(os.path.join(REPORTS_DIR, name))
    if not path.startswith(REPORTS_DIR + os.sep):
        abort(404)
    with open(path) as fh:
        return fh.read()
