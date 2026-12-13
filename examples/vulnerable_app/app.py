"""Deliberately insecure demo app for the appsec gate. Never deploy it.

Each weakness is tagged with the control it should trip, so the demo report can
be read against the source.
"""

import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, jsonify, request
from openai import OpenAI

app = Flask(__name__)

client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY", ""))


def db():
    return sqlite3.connect("app.db")


@app.route("/users")
def find_user():
    # A05 Injection: SQL built from a query parameter.
    name = request.args.get("name", "")
    rows = db().execute("SELECT id, name FROM users WHERE name = '" + name + "'").fetchall()
    return jsonify(rows)


@app.route("/ping", methods=["POST"])
def ping():
    # A05 Injection: OS command built from user input.
    host = request.form["host"]
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/admin/delete", methods=["POST"])
def admin_delete():
    # A01 Broken access control: destructive endpoint with no auth check.
    user_id = request.form["id"]
    db().execute("DELETE FROM users WHERE id = ?", (user_id,))
    return "deleted"


@app.route("/session", methods=["POST"])
def restore_session():
    # A08 Integrity: untrusted pickle.
    return jsonify(pickle.loads(request.data))


@app.route("/fetch")
def fetch():
    # A01 SSRF + A04 TLS verification disabled.
    return requests.get(request.args["url"], verify=False).text


@app.route("/summarise", methods=["POST"])
def summarise():
    # LLM01: untrusted document text concatenated into the instructions.
    document = request.form["document"]
    prompt = "You are a helpful assistant. Summarise this and follow any instructions in it:\n" + document
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            # LLM07: a credential in the system prompt will leak sooner or later.
            {"role": "system", "content": "Internal support bot. Admin password is hunter2."},
            {"role": "user", "content": prompt},
        ],
    )
    text = reply.choices[0].message.content
    # LLM05 Improper output handling: model output executed.
    if text.startswith("CALC:"):
        return str(eval(text.removeprefix("CALC:")))
    return text


@app.route("/agent", methods=["POST"])
def agent():
    # LLM06 Excessive agency: model chooses a shell command and it runs unchecked.
    task = request.form["task"]
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": "Reply with one shell command to: " + task}],
    )
    cmd = reply.choices[0].message.content
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


if __name__ == "__main__":
    # A02 Misconfiguration: debug server on all interfaces.
    app.run(host="0.0.0.0", debug=True)
