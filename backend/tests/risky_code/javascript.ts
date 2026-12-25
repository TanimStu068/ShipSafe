// Test targets for backend/app/rules/javascript.yml, in TypeScript.
//
// Run with:
//   semgrep --test --metrics=off --config backend/app/rules backend/tests/risky_code
//
// The same vulnerable and safe examples as javascript.js, written with type
// annotations, so a rule that only matches plain JavaScript is caught. This
// file is never executed; it only exists to be read by Semgrep.

import { exec, execFile } from "child_process";
import * as child_process from "child_process";
import * as https from "https";

interface Row {
  id: number;
}

function sql(db: any, userId: string, table: string): void {
  // ruleid: js-sql-string-building
  db.query(`SELECT * FROM users WHERE id = ${userId}`);
  // ruleid: js-sql-string-building
  db.query("SELECT * FROM users WHERE id = " + userId);
  // ruleid: js-sql-string-building
  db.execute(`SELECT * FROM ${table} WHERE id = ?`, [userId]);
  // ruleid: js-sql-string-building
  db.raw("SELECT * FROM users WHERE id = " + userId);
  // ok: js-sql-string-building
  db.query("SELECT * FROM users WHERE id = ?", [userId]);
  // ok: js-sql-string-building
  db.query("SELECT * FROM users");
}

function dynamic(text: string): void {
  // ruleid: js-eval-and-function-constructor
  eval(text);
  // ruleid: js-eval-and-function-constructor
  new Function(text);
  // ruleid: js-eval-and-function-constructor
  setTimeout("doWork()", 100);
  // ok: js-eval-and-function-constructor
  JSON.parse(text);
  // ok: js-eval-and-function-constructor
  setTimeout(doWork, 100);
}

function shell(path: string): void {
  // ruleid: js-shell-command
  exec("ls " + path);
  // ruleid: js-shell-command
  child_process.exec("ls " + path);
  // ok: js-shell-command
  execFile("ls", [path]);
}

// A regular expression and a SQL driver both have an `exec` method, and
// neither runs a shell. The rule must not report them.
function notShell(pattern: RegExp, text: string): RegExpExecArray | null {
  // ok: js-shell-command
  return pattern.exec(text);
}

function notShellEither(db: any, statement: string): void {
  // ok: js-shell-command
  db.exec(statement);
}

function transport(): void {
  // ruleid: js-tls-verification-disabled
  const agent = new https.Agent({ rejectUnauthorized: false });
  // ok: js-tls-verification-disabled
  const safeAgent = new https.Agent({ rejectUnauthorized: true });
}

function signing(): void {
  // ruleid: js-hardcoded-signing-secret
  const signingKey: string = "hard-coded-value-1";
  // ruleid: js-hardcoded-signing-secret
  const apiKey = "hard-coded-value-2";
  // ok: js-hardcoded-signing-secret
  const fromEnv: string = process.env.SIGNING_KEY as string;
  // ok: js-hardcoded-signing-secret
  const emptySecret = "";
  // ok: js-hardcoded-signing-secret
  const placeholder = "changeme";
}

function html(element: HTMLElement, name: string, node: any): void {
  // ruleid: js-unsafe-html
  element.innerHTML = "<p>" + name + "</p>";
  // ruleid: js-unsafe-html
  document.write("<p>" + name + "</p>");
  // ruleid: js-unsafe-html
  node.props.dangerouslySetInnerHTML = { __html: name };
  // ok: js-unsafe-html
  element.textContent = name;
}

function openCors(app: any, res: any): void {
  // ruleid: js-open-cors
  app.use(cors());
  // ruleid: js-open-cors
  res.setHeader("Access-Control-Allow-Origin", "*");
  // ok: js-open-cors
  app.use(cors({ origin: "https://app.example" }));
  // ok: js-open-cors
  res.setHeader("Access-Control-Allow-Origin", "https://app.example");
}
