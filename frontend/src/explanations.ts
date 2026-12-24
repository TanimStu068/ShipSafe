/**
 * Plain-text wording for every rule ShipSafe can report.
 *
 * The Finding screen shows "why it matters" and "how to fix" from this table.
 * It is ShipSafe's own text, written once and kept here, so nothing from the
 * scanned project is ever treated as an instruction.
 *
 * A rule that is not in this table falls back to generic text that still says
 * what to do, so a new rule never shows an empty explanation.
 */

export type RuleHelp = {
  title: string;
  why: string;
  fix: string;
};

const SQL_FIX =
  "Use a parameterised query: pass the value as a separate argument and let the database driver put it in the statement.";

export const RULE_HELP: Record<string, RuleHelp> = {
  // --- Secrets -----------------------------------------------------------
  "private-key-block": {
    title: "A private key is in the source",
    why: "Anyone who can read the repository can use this key to act as the server or the person it belongs to.",
    fix: "Remove the key from the repository, rotate it, and read the new key from the environment or a secret store. Add the key file to .gitignore.",
  },
  "aws-access-key-id": {
    title: "An AWS access key id is in the source",
    why: "An access key id in source code can be used to reach the AWS account it belongs to.",
    fix: "Remove the key from the repository and rotate it in the AWS console. Give the app a role or read the key from the environment.",
  },
  "github-token": {
    title: "A GitHub token is in the source",
    why: "A token in source code gives whoever reads it the same access the token has.",
    fix: "Revoke the token in GitHub, then read a new one from the environment.",
  },
  "slack-token": {
    title: "A Slack token is in the source",
    why: "A Slack token lets anyone who reads it post messages and read data as the app it belongs to.",
    fix: "Revoke the token in the Slack app settings and read a new one from the environment.",
  },
  "google-api-key": {
    title: "A Google API key is in the source",
    why: "An API key in source code can be used by anyone who reads it, and the usage is billed to the project.",
    fix: "Rotate the key in the Google Cloud console, restrict it to the APIs and origins it needs, and read it from the environment.",
  },
  "stripe-secret-key": {
    title: "A Stripe secret key is in the source",
    why: "A Stripe secret key can move money and read customer data, so anyone who reads it can do the same.",
    fix: "Roll the key in the Stripe dashboard and read the new one from the environment.",
  },
  jwt: {
    title: "A JSON Web Token is in the source",
    why: "A token in source code can be replayed until it expires, and a long-lived one may never expire.",
    fix: "Remove the token from the repository, invalidate it, and issue tokens at run time from a secret the environment provides.",
  },
  "basic-auth-url": {
    title: "A password is inside a URL",
    why: "A password in a URL is copied into logs, shell history and proxy records.",
    fix: "Take the password out of the URL and pass it separately, from the environment.",
  },
  "hardcoded-secret": {
    title: "A secret is written in the source",
    why: "A secret in source code stays in the repository history even after it is edited out.",
    fix: "Read the value from the environment or a secret store. Rotate the old value, because it is already in the history.",
  },
  "committed-env-secret": {
    title: "A .env file with a secret is in the repository",
    why: "A committed .env file shares the values with everyone who can read the repository.",
    fix: "Add .env to .gitignore, keep only .env.example in the repository, and rotate every value that was committed.",
  },

  // --- Packages ----------------------------------------------------------
  "package-not-found": {
    title: "The package was not found on the public registry",
    why: "A name that is not on the public registry may be private, or it may be a misspelling of a package that is. A typo can point at a package somebody else registered.",
    fix: "Check the spelling. If the package is private, point the manifest at the private index. If the name is wrong, correct it.",
  },
  "package-version-not-found": {
    title: "The pinned version is not on the public registry",
    why: "The version in the manifest does not exist on the public registry, so an install would fail or resolve to something else.",
    fix: "Check the version against the registry. It may have been removed, or it may be private.",
  },
  "package-install-script": {
    title: "The package runs a script on install",
    why: "An install script runs code on the machine that installs the package, before anyone has read it.",
    fix: "Read the script in the package before installing. If it is not needed, install with scripts disabled.",
  },
  "package-very-new": {
    title: "The package was published recently",
    why: "A very new package has had little time to be reviewed by others. This is a warning, not proof of a problem.",
    fix: "Check who publishes it and whether it does what you expect before depending on it.",
  },
  "package-similar-name": {
    title: "The name is close to a popular package",
    why: "A name one or two letters away from a popular package is a common way to catch a typo. This is a warning, not proof of a problem.",
    fix: "Check that the name is the one you meant.",
  },
  "package-not-checked": {
    title: "The dependency could not be checked against a public registry",
    why: "This dependency comes from a URL, a git repository, a local path or a private index, so ShipSafe cannot look it up on the public registry.",
    fix: "Review the source yourself. If it should come from the public registry, change the manifest.",
  },

  // --- Known vulnerabilities --------------------------------------------
  "known-vulnerability": {
    title: "A published advisory applies to this version",
    why: "A public advisory describes a problem in this exact version of the package.",
    fix: "Read the advisory and move to a version that fixes it. If no fix exists, check whether the affected feature is used.",
  },

  // --- Risky code, Python ------------------------------------------------
  "python-sql-string-building": {
    title: "A SQL statement is built from a string",
    why: "When a value is joined into a statement, the value can change the statement itself.",
    fix: SQL_FIX,
  },
  "python-eval-exec": {
    title: "eval or exec runs text as code",
    why: "Text that reaches eval or exec runs with the full rights of the program.",
    fix: "Parse the value instead. For data, use json.loads or ast.literal_eval.",
  },
  "python-subprocess-shell-true": {
    title: "A command is run through a shell",
    why: "With shell=True a value in the command can start another command.",
    fix: "Pass the command as a list of arguments and leave shell off: subprocess.run([\"ls\", path]).",
  },
  "python-os-system": {
    title: "os.system runs its argument through a shell",
    why: "os.system always uses a shell, so a value in the command can start another command.",
    fix: "Use subprocess with a list of arguments: subprocess.run([\"ls\", path]).",
  },
  "python-tls-verification-disabled": {
    title: "TLS certificate verification is switched off",
    why: "With verification off, the connection accepts any certificate, so it can be read or changed in transit.",
    fix: "Leave verification on. If a certificate is the problem, add the certificate to the trust store.",
  },
  "python-hardcoded-signing-secret": {
    title: "A signing key is written in the source",
    why: "Anyone who can read the source can sign data as this application, for example a session token.",
    fix: "Read the key from the environment and rotate the old one, because it is already in the repository history.",
  },
  "python-unsafe-html": {
    title: "HTML is built from a value without escaping",
    why: "An unescaped value can add markup or script to the page.",
    fix: "Escape the value, or render it through a template that escapes by default.",
  },
  "python-open-cors": {
    title: "CORS is open to every origin",
    why: "Any website can then call this API from a visitor's browser.",
    fix: "Name the origins that need access instead of allowing all of them.",
  },

  // --- Risky code, JavaScript and TypeScript -----------------------------
  "js-sql-string-building": {
    title: "A SQL statement is built from a string",
    why: "When a value is joined into a statement, the value can change the statement itself.",
    fix: SQL_FIX,
  },
  "js-eval-and-function-constructor": {
    title: "eval or new Function runs text as code",
    why: "Text that reaches eval or new Function runs with the full rights of the page.",
    fix: "Parse the value instead. For data, use JSON.parse.",
  },
  "js-shell-command": {
    title: "A command is run through a shell",
    why: "exec runs the command through a shell, so a value in it can start another command.",
    fix: "Use execFile or spawn with an argument list: execFile(\"ls\", [path]).",
  },
  "js-tls-verification-disabled": {
    title: "TLS certificate verification is switched off",
    why: "With verification off, the connection accepts any certificate, so it can be read or changed in transit.",
    fix: "Leave rejectUnauthorized on and remove NODE_TLS_REJECT_UNAUTHORIZED=0.",
  },
  "js-hardcoded-signing-secret": {
    title: "A signing key is written in the source",
    why: "Anyone who can read the source can sign data as this application, for example a session token.",
    fix: "Read the key from the environment and rotate the old one, because it is already in the repository history.",
  },
  "js-unsafe-html": {
    title: "HTML is set from a value without escaping",
    why: "An unescaped value can add markup or script to the page.",
    fix: "Use textContent instead of innerHTML, or escape the value before setting it.",
  },
  "js-open-cors": {
    title: "CORS is open to every origin",
    why: "Any website can then call this API from a visitor's browser.",
    fix: "Name the origin that needs access instead of allowing all of them.",
  },
};

const FALLBACK: RuleHelp = {
  title: "A rule matched this line",
  why: "ShipSafe's rules flagged this line, but this rule has no written explanation yet.",
  fix: "Read the line and the rule name, then change the code so the rule no longer matches.",
};

export function ruleHelp(rule: string): RuleHelp {
  return RULE_HELP[rule] ?? FALLBACK;
}

/** The part of a stored snippet before the " — " the scanners append. */
export function snippetCode(maskedSnippet: string): string {
  const marker = " — ";
  const index = maskedSnippet.indexOf(marker);
  return index === -1 ? maskedSnippet : maskedSnippet.slice(0, index);
}

/** The part of a stored snippet after the " — " the scanners append. */
export function snippetDetail(maskedSnippet: string): string {
  const marker = " — ";
  const index = maskedSnippet.indexOf(marker);
  return index === -1 ? "" : maskedSnippet.slice(index + marker.length);
}
