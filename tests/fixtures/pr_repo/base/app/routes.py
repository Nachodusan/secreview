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
