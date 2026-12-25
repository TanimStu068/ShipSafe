// Test targets for backend/app/rules/javascript.yml.
//
// Run with:
//   semgrep --test --metrics=off --config backend/app/rules backend/tests/risky_code
//
// Every rule has at least one vulnerable line annotated with the rule's own id
// and at least one safe line annotated as expected-clean for that same id. A
// rule that starts matching the safe lines fails the test run, so a false alarm
// is caught here and not by a user. This file is never executed; it only
// exists to be read by Semgrep.

const { exec, execFile, execSync } = require("child_process");
const child_process = require("child_process");
const https = require("https");
const cors = require("cors");

function sql(db, pool, userId, table) {
  // ruleid: js-sql-string-building
  db.query(`SELECT * FROM users WHERE id = ${userId}`);
  // ruleid: js-sql-string-building
  db.query("SELECT * FROM users WHERE id = " + userId);
  // ruleid: js-sql-string-building
  pool.execute(`SELECT * FROM ${table} WHERE id = ?`, [userId]);
  // ruleid: js-sql-string-building
  pool.execute("SELECT * FROM users WHERE id = " + userId);
  // ruleid: js-sql-string-building
  db.raw(`SELECT * FROM users WHERE id = ${userId}`);
  // ruleid: js-sql-string-building
  db.raw("SELECT * FROM users WHERE id = " + userId);
  // ok: js-sql-string-building
  db.query("SELECT * FROM users WHERE id = ?", [userId]);
  // ok: js-sql-string-building
  db.query("SELECT * FROM users");
  // ok: js-sql-string-building
  pool.execute(statement, [userId]);
}

function dynamic(text) {
  // ruleid: js-eval-and-function-constructor
  eval(text);
  // ruleid: js-eval-and-function-constructor
  new Function(text);
  // ruleid: js-eval-and-function-constructor
  setTimeout("doWork()", 100);
  // ruleid: js-eval-and-function-constructor
  setInterval("doWork()", 100);
  // ok: js-eval-and-function-constructor
  JSON.parse(text);
  // ok: js-eval-and-function-constructor
  setTimeout(doWork, 100);
  // ok: js-eval-and-function-constructor
  setInterval(doWork, 100);
}

function shell(path) {
  // ruleid: js-shell-command
  exec("ls " + path);
  // ruleid: js-shell-command
  execSync("ls " + path);
  // ruleid: js-shell-command
  child_process.exec("ls " + path);
  // ruleid: js-shell-command
  child_process.execSync("ls " + path);
  // ok: js-shell-command
  execFile("ls", [path]);
  // ok: js-shell-command
  execFileSync("ls", [path]);
  // ok: js-shell-command
  run("ls", [path]);
}

// A regular expression and a SQL driver both have an `exec` method, and
// neither runs a shell. The rule must not report them.
function notShell(pattern, text, db) {
  // ok: js-shell-command
  return pattern.exec(text);
}

function notShellEither(db, statement) {
  // ok: js-shell-command
  db.exec(statement);
}

function transport(url, res) {
  // ruleid: js-tls-verification-disabled
  const agent = new https.Agent({ rejectUnauthorized: false });
  // ruleid: js-tls-verification-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  // ruleid: js-tls-verification-disabled
  const options = { rejectUnauthorized: false };
  // ok: js-tls-verification-disabled
  const safeAgent = new https.Agent({ rejectUnauthorized: true });
  // ok: js-tls-verification-disabled
  const safeOptions = { rejectUnauthorized: true };
}

function signing() {
  // ruleid: js-hardcoded-signing-secret
  const SIGNING_KEY = "hard-coded-value-1";
  // ruleid: js-hardcoded-signing-secret
  let jwtSecret = "hard-coded-value-2";
  // ruleid: js-hardcoded-signing-secret
  var apiKey = "hard-coded-value-3";
  // ok: js-hardcoded-signing-secret
  const SIGNING_KEY_ENV = process.env.SIGNING_KEY;
  // ok: js-hardcoded-signing-secret
  const emptySecret = "";
  // ok: js-hardcoded-signing-secret
  const placeholder = "changeme";
  // ok: js-hardcoded-signing-secret
  const tableName = "orders";
}

function html(element, name, node) {
  // ruleid: js-unsafe-html
  element.innerHTML = "<p>" + name + "</p>";
  // ruleid: js-unsafe-html
  element.outerHTML = "<p>" + name + "</p>";
  // ruleid: js-unsafe-html
  document.write("<p>" + name + "</p>");
  // ruleid: js-unsafe-html
  node.props.dangerouslySetInnerHTML = { __html: name };
  // ok: js-unsafe-html
  element.textContent = name;
  // ok: js-unsafe-html
  element.innerText = name;
}

function openCors(app, res) {
  // ruleid: js-open-cors
  app.use(cors());
  // ruleid: js-open-cors
  res.setHeader("Access-Control-Allow-Origin", "*");
  // ruleid: js-open-cors
  res.header("Access-Control-Allow-Origin", "*");
  // ok: js-open-cors
  app.use(cors({ origin: "https://app.example" }));
  // ok: js-open-cors
  res.setHeader("Access-Control-Allow-Origin", "https://app.example");
}
