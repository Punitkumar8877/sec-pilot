# DELIBERATELY VULNERABLE demo app for testing SecPilot. Do not deploy.
import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request, render_template_string

app = Flask(__name__)
DB_PASSWORD = "Sup3rS3cr3tPassw0rd!42"   # hard-coded secret
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key


@app.route("/user")
def user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    return str(conn.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall())  # SQL injection


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)  # command injection


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))  # unsafe deserialization


@app.route("/hello")
def hello():
    return render_template_string("Hello " + request.args.get("name", ""))  # SSTI


def fetch(url):
    return requests.get(url, verify=False).text  # TLS verification disabled


def hash_pw(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # weak hash


def cfg(text):
    return yaml.load(text)  # unsafe yaml


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
