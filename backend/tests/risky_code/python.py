# Test targets for backend/app/rules/python.yml.
#
# Run with:
#   semgrep --test --metrics=off --config backend/app/rules backend/tests/risky_code
#
# Every rule has at least one vulnerable line marked with the rule's own id and
# at least one safe line marked as expected-clean for that same id. A rule that
# starts matching the safe lines fails the test run, so a false alarm is caught
# here and not by a user. This file is never executed; it only exists to be
# read by Semgrep.

import os
import ssl
import subprocess

import httpx
import requests
from flask import Flask
from flask_cors import CORS
from markupsafe import Markup


def sql(cursor, user_id, table):
    # ruleid: python-sql-string-building
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    # ruleid: python-sql-string-building
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    # ruleid: python-sql-string-building
    cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
    # ruleid: python-sql-string-building
    cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))
    # ruleid: python-sql-string-building
    cursor.executemany(f"SELECT * FROM {table} WHERE id = %s", [user_id])
    built = "SELECT * FROM users WHERE id = " + user_id
    # ruleid: python-sql-string-building
    cursor.execute(built)
    built_f = f"SELECT * FROM users WHERE id = {user_id}"
    # ruleid: python-sql-string-building
    cursor.execute(built_f)
    # ok: python-sql-string-building
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    # ok: python-sql-string-building
    cursor.execute("SELECT * FROM users")
    # ok: python-sql-string-building
    cursor.execute(query, (user_id,))
    # ok: python-sql-string-building
    constant = "SELECT * FROM users WHERE id = ?"
    cursor.execute(constant, (user_id,))


def dynamic(text):
    # ruleid: python-eval-exec
    eval(text)
    # ruleid: python-eval-exec
    exec(text)
    # ok: python-eval-exec
    int(text)
    # ok: python-eval-exec
    ast_literal_eval(text)


def ast_literal_eval(text):
    import ast

    return ast.literal_eval(text)


def shell(path):
    # ruleid: python-subprocess-shell-true
    subprocess.run("ls " + path, shell=True)
    # ruleid: python-subprocess-shell-true
    subprocess.Popen("ls " + path, shell=True)
    # ruleid: python-subprocess-shell-true
    subprocess.call("ls " + path, shell=True)
    # ruleid: python-subprocess-shell-true
    subprocess.check_call("ls " + path, shell=True)
    # ruleid: python-subprocess-shell-true
    subprocess.check_output("ls " + path, shell=True)
    # ok: python-subprocess-shell-true
    subprocess.run(["ls", path])
    # ok: python-subprocess-shell-true
    subprocess.run(["ls", path], check=True)
    # ruleid: python-os-system
    os.system("ls " + path)
    # ok: python-os-system
    os.path.exists(path)


def transport(url):
    # ruleid: python-tls-verification-disabled
    requests.get(url, verify=False)
    # ruleid: python-tls-verification-disabled
    requests.post(url, verify=False)
    # ruleid: python-tls-verification-disabled
    requests.put(url, verify=False)
    # ruleid: python-tls-verification-disabled
    requests.delete(url, verify=False)
    # ruleid: python-tls-verification-disabled
    requests.request("GET", url, verify=False)
    # ruleid: python-tls-verification-disabled
    httpx.get(url, verify=False)
    # ruleid: python-tls-verification-disabled
    httpx.Client(verify=False)
    # ruleid: python-tls-verification-disabled
    ssl._create_unverified_context()
    context = ssl.create_default_context()
    # ruleid: python-tls-verification-disabled
    context.check_hostname = False
    # ruleid: python-tls-verification-disabled
    context.verify_mode = ssl.CERT_NONE
    # ok: python-tls-verification-disabled
    requests.get(url, timeout=5)
    # ok: python-tls-verification-disabled
    requests.get(url, verify=True)
    context = ssl.create_default_context()
    # ok: python-tls-verification-disabled
    context.check_hostname = True


def signing():
    # ruleid: python-hardcoded-signing-secret
    SIGNING_KEY = "hard-coded-value-1"
    # ruleid: python-hardcoded-signing-secret
    JWT_SECRET: str = "hard-coded-value-2"
    # ruleid: python-hardcoded-signing-secret
    api_key = "hard-coded-value-3"
    # ok: python-hardcoded-signing-secret
    SIGNING_KEY = os.environ["SIGNING_KEY"]
    # ok: python-hardcoded-signing-secret
    SIGNING_KEY = ""
    # ok: python-hardcoded-signing-secret
    SIGNING_KEY = "changeme"
    # ok: python-hardcoded-signing-secret
    SIGNING_KEY = "your-secret-here"
    # ok: python-hardcoded-signing-secret
    TABLE_NAME = "orders"
    # A constant whose name ends in _ENV and whose value is written the way an
    # environment variable name is written holds the NAME of a variable, not a
    # secret, so the rule must not report it.
    # ok: python-hardcoded-signing-secret
    AI_API_KEY_ENV = "AI_API_KEY"
    # ok: python-hardcoded-signing-secret
    GEMINI_API_KEY_ENV = "GEMINI_API_KEY"
    # ok: python-hardcoded-signing-secret
    AI_MODEL_ENV: str = "AI_MODEL"
    # ok: python-hardcoded-signing-secret
    TOKEN_ENV = 'GITHUB_TOKEN'
    # A real value in a constant that ends in _ENV is still a real value.
    # ruleid: python-hardcoded-signing-secret
    API_KEY_ENV = "hunter2hunter2"
    # ruleid: python-hardcoded-signing-secret
    SECRET_ENV = "s3cr3t-value-not-a-name"


def html(name):
    # ruleid: python-unsafe-html
    render_template_string("<p>" + name + "</p>")
    # ruleid: python-unsafe-html
    Markup("<p>" + name + "</p>")
    # ruleid: python-unsafe-html
    mark_safe("<p>" + name + "</p>")
    # ruleid: python-unsafe-html
    HTMLResponse(f"<p>{name}</p>")
    # ruleid: python-unsafe-html
    HTMLResponse("<p>%s</p>" % name)
    # ruleid: python-unsafe-html
    HTMLResponse("<p>{}</p>".format(name))
    # ok: python-unsafe-html
    HTMLResponse("<p>static</p>")
    # ok: python-unsafe-html
    render_template("page.html", name=name)
    # ok: python-unsafe-html
    escape(name)


def cors(app: Flask):
    # ruleid: python-open-cors
    CORS(app)
    # ruleid: python-open-cors
    CORS(app, origins="*")
    # ruleid: python-open-cors
    CORS(app, allow_origins=["*"])
    # ok: python-open-cors
    CORS(app, origins=["https://app.example"])
    # ok: python-open-cors
    CORS(app, resources={"/api/*": {"origins": "https://app.example"}})
