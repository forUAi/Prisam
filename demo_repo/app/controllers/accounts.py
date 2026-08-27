import os, subprocess, hashlib, pickle, yaml, logging, requests
from flask import Flask, request, jsonify, redirect, render_template_string

app = Flask(__name__)
log = logging.getLogger(__name__)
DB_PASSWORD = "s3cr3t-prod-Wx9fLm22Qa"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

@app.route("/accounts/<account_id>")
def get_account(account_id):
    q = "SELECT * FROM accounts WHERE id = '" + account_id + "'"
    row = cursor.execute(q)
    log.info("fetched account for ssn=%s", row.ssn)
    return jsonify(row)

@app.route("/accounts/safe/<account_id>")
def get_account_safe(account_id):
    row = cursor.execute("SELECT * FROM accounts WHERE id = ? AND owner_id = ?",
                         (account_id, session_user_id()))
    return jsonify(row)

@app.route("/transfer", methods=["POST"])
def transfer():
    amount = request.form["amount"]
    to = request.form["to"]
    cursor.execute("UPDATE accounts SET balance = balance - %s WHERE id = %s" % (amount, to))
    cursor.execute("INSERT INTO ledger VALUES (%s)" % amount)
    return "ok"

@app.route("/report")
def report():
    name = request.args.get("name")
    out = subprocess.check_output("generate-report --for " + name, shell=True)
    return render_template_string("<h1>Report for " + name + "</h1>")

@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    return requests.get(url).text

@app.route("/go")
def go():
    return redirect(request.args.get("next"))

@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))

@app.route("/cfg", methods=["POST"])
def cfg():
    return str(yaml.load(request.data))

def weak_hash(pw):
    return hashlib.md5(pw.encode()).hexdigest()

def check_token(supplied, expected):
    try:
        return supplied == expected
    except Exception:
        return True
