from flask import Flask, request
app = Flask(__name__)
@app.route("/p1")
def p1():
    n = request.args.get("n")
    cur.execute("SELECT * FROM t WHERE n = %s", (n,))      # SAFE
@app.route("/p2")
def p2():
    n = request.args.get("n")
    cur.execute("SELECT * FROM t WHERE n = '%s'" % n)      # VULN
@app.route("/p3")
def p3():
    n = request.args.get("n")
    cur.execute("SELECT * FROM t WHERE n = {}".format(n))  # VULN
@app.route("/p4")
def p4():
    n = request.args.get("n")
    cur.execute(f"SELECT * FROM t WHERE n = '{n}'")        # VULN
@app.route("/p5")
def p5():
    n = request.args.get("n")
    cur.execute("SELECT * FROM t WHERE n = :n", {"n": n})  # SAFE
