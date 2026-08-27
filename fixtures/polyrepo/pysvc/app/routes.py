import os, subprocess, pickle, hashlib
from flask import Flask, request, redirect
import psycopg2

app = Flask(__name__)
DB_PASSWORD = "Pr0dPassw0rd!x92mQ"

@app.route("/report")
def report():
    name = request.args.get("name")
    cur = conn.cursor()
    cur.execute("SELECT * FROM reports WHERE name = '%s'" % name)
    return cur.fetchall()

@app.route("/convert")
def convert():
    fmt = request.args.get("fmt")
    subprocess.run("convert input.pdf out." + fmt, shell=True)
    return "done"

@app.route("/profile/<uid>")
def profile(uid):
    return db.query(User).filter(User.id == uid).first().to_json()

@app.route("/go")
def go():
    return redirect(request.args.get("next"))

@app.route("/restore", methods=["POST"])
def restore():
    return str(pickle.loads(request.data))

def digest(x):
    return hashlib.md5(x.encode()).hexdigest()
