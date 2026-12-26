"""ShipSafe's own explanation text for every rule it can report.

Blueprint section 5: the explainer works without any AI API, in simple English
or Bangla. This module holds that built-in text, so a finding always has an
explanation even when no model is configured or the model fails.

The text is ShipSafe's own. Nothing here is read from a scanned project, so a
comment in scanned code can never change what a reader is told.
"""

from __future__ import annotations

from dataclasses import dataclass

LANGUAGES = ("en", "bn")
DEFAULT_LANGUAGE = "en"

LANGUAGE_LABEL = {"en": "English", "bn": "বাংলা"}

MAX_FIELD_CHARS = 600


@dataclass(frozen=True)
class RuleHelp:
    title: str
    why: str
    fix: str


SQL_FIX_EN = (
    "Use a parameterised query: pass the value as a separate argument and let "
    "the database driver put it in the statement."
)
SQL_FIX_BN = (
    "প্যারামিটারযুক্ত কুয়েরি ব্যবহার করুন: মানটি আলাদা আর্গুমেন্ট হিসেবে দিন, "
    "ডাটাবেস ড্রাইভার নিজেই সেটি স্টেটমেন্টে বসিয়ে দেবে।"
)

RULE_HELP: dict[str, dict[str, RuleHelp]] = {
    # --- Secrets -----------------------------------------------------------
    "private-key-block": {
        "en": RuleHelp(
            "A private key is in the source",
            "Anyone who can read the repository can use this key to act as the server or the person it belongs to.",
            "Remove the key from the repository, rotate it, and read the new key from the environment or a secret store. Add the key file to .gitignore.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি প্রাইভেট কী আছে",
            "যে কেউ রিপোজিটরি পড়তে পারে সে এই কী দিয়ে সার্ভার বা কী-এর মালিকের পরিচয়ে কাজ করতে পারে।",
            "কী-টি রিপোজিটরি থেকে সরান, নতুন কী তৈরি করুন, এবং নতুন কী এনভায়রনমেন্ট বা সিক্রেট স্টোর থেকে পড়ুন। কী ফাইলটি .gitignore-এ যোগ করুন।",
        ),
    },
    "aws-access-key-id": {
        "en": RuleHelp(
            "An AWS access key id is in the source",
            "An access key id in source code can be used to reach the AWS account it belongs to.",
            "Remove the key from the repository and rotate it in the AWS console. Give the app a role or read the key from the environment.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি AWS অ্যাক্সেস কী আইডি আছে",
            "সোর্স কোডে থাকা অ্যাক্সেস কী আইডি দিয়ে সংশ্লিষ্ট AWS অ্যাকাউন্টে পৌঁছানো যেতে পারে।",
            "কী-টি রিপোজিটরি থেকে সরান এবং AWS কনসোলে নতুন কী নিন। অ্যাপকে একটি রোল দিন অথবা কী এনভায়রনমেন্ট থেকে পড়ুন।",
        ),
    },
    "github-token": {
        "en": RuleHelp(
            "A GitHub token is in the source",
            "A token in source code gives whoever reads it the same access the token has.",
            "Revoke the token in GitHub, then read a new one from the environment.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি GitHub টোকেন আছে",
            "সোর্স কোডে থাকা টোকেন যে পড়বে সে টোকেনের সমান অ্যাক্সেস পেয়ে যাবে।",
            "GitHub-এ টোকেনটি বাতিল করুন, তারপর নতুন টোকেন এনভায়রনমেন্ট থেকে পড়ুন।",
        ),
    },
    "slack-token": {
        "en": RuleHelp(
            "A Slack token is in the source",
            "A Slack token lets anyone who reads it post messages and read data as the app it belongs to.",
            "Revoke the token in the Slack app settings and read a new one from the environment.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি Slack টোকেন আছে",
            "যে কেউ এই টোকেন পড়তে পারে সে অ্যাপের পরিচয়ে বার্তা পাঠাতে ও তথ্য পড়তে পারে।",
            "Slack অ্যাপ সেটিংসে টোকেনটি বাতিল করুন এবং নতুন টোকেন এনভায়রনমেন্ট থেকে পড়ুন।",
        ),
    },
    "google-api-key": {
        "en": RuleHelp(
            "A Google API key is in the source",
            "An API key in source code can be used by anyone who reads it, and the usage is billed to the project.",
            "Rotate the key in the Google Cloud console, restrict it to the APIs and origins it needs, and read it from the environment.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি Google API কী আছে",
            "সোর্স কোডের API কী যে কেউ পড়তে পারে এবং ব্যবহারের খরচ প্রজেক্টের কাছে যায়।",
            "Google Cloud কনসোলে নতুন কী নিন, প্রয়োজনীয় API ও অরিজিনে সীমিত করুন, এবং এনভায়রনমেন্ট থেকে পড়ুন।",
        ),
    },
    "stripe-secret-key": {
        "en": RuleHelp(
            "A Stripe secret key is in the source",
            "A Stripe secret key can move money and read customer data, so anyone who reads it can do the same.",
            "Roll the key in the Stripe dashboard and read the new one from the environment.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি Stripe সিক্রেট কী আছে",
            "Stripe সিক্রেট কী দিয়ে টাকা লেনদেন ও গ্রাহকের তথ্য পড়া যায়, তাই যে পড়বে সেও তা করতে পারবে।",
            "Stripe ড্যাশবোর্ডে নতুন কী নিন এবং নতুন কী এনভায়রনমেন্ট থেকে পড়ুন।",
        ),
    },
    "jwt": {
        "en": RuleHelp(
            "A JSON Web Token is in the source",
            "A token in source code can be replayed until it expires, and a long-lived one may never expire.",
            "Remove the token from the repository, invalidate it, and issue tokens at run time from a secret the environment provides.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি JSON Web Token আছে",
            "সোর্স কোডের টোকেন মেয়াদ শেষ না হওয়া পর্যন্ত বারবার ব্যবহার করা যায়, আর দীর্ঘমেয়াদি টোকেন হয়তো কখনোই মেয়াদোত্তীর্ণ হয় না।",
            "টোকেনটি রিপোজিটরি থেকে সরান, বাতিল করুন, এবং এনভায়রনমেন্টের সিক্রেট দিয়ে রানটাইমে টোকেন তৈরি করুন।",
        ),
    },
    "basic-auth-url": {
        "en": RuleHelp(
            "A password is inside a URL",
            "A password in a URL is copied into logs, shell history and proxy records.",
            "Take the password out of the URL and pass it separately, from the environment.",
        ),
        "bn": RuleHelp(
            "একটি URL-এর ভেতরে পাসওয়ার্ড আছে",
            "URL-এ থাকা পাসওয়ার্ড লগ, শেল হিস্ট্রি ও প্রক্সি রেকর্ডে কপি হয়ে যায়।",
            "পাসওয়ার্ডটি URL থেকে সরান এবং এনভায়রনমেন্ট থেকে আলাদাভাবে দিন।",
        ),
    },
    "hardcoded-secret": {
        "en": RuleHelp(
            "A secret is written in the source",
            "A secret in source code stays in the repository history even after it is edited out.",
            "Read the value from the environment or a secret store. Rotate the old value, because it is already in the history.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি সিক্রেট লেখা আছে",
            "সোর্স কোডের সিক্রেট পরে মুছে ফেললেও রিপোজিটরির হিস্ট্রিতে থেকে যায়।",
            "মানটি এনভায়রনমেন্ট বা সিক্রেট স্টোর থেকে পড়ুন। পুরনো মান পরিবর্তন করুন, কারণ সেটি আগেই হিস্ট্রিতে ঢুকে গেছে।",
        ),
    },
    "committed-env-secret": {
        "en": RuleHelp(
            "A .env file with a secret is in the repository",
            "A committed .env file shares the values with everyone who can read the repository.",
            "Add .env to .gitignore, keep only .env.example in the repository, and rotate every value that was committed.",
        ),
        "bn": RuleHelp(
            "রিপোজিটরিতে সিক্রেটসহ একটি .env ফাইল আছে",
            "কমিট করা .env ফাইলের মান রিপোজিটরি পড়তে পারে এমন সবার কাছে চলে যায়।",
            ".gitignore-এ .env যোগ করুন, রিপোজিটরিতে শুধু .env.example রাখুন, এবং কমিট হওয়া প্রতিটি মান পরিবর্তন করুন।",
        ),
    },
    "example-placeholder": {
        "en": RuleHelp(
            "An example file holds a placeholder, not a password",
            "The value on this line only says to put your own password here, so nothing was leaked. A placeholder left in an example file is expected.",
            "Leave the placeholder as it is and put your real password in your own copy of the settings, outside Git.",
        ),
        "bn": RuleHelp(
            "উদাহরণ ফাইলে একটি প্লেসহোল্ডার আছে, পাসওয়ার্ড নয়",
            "এই লাইনের মানটি শুধু বলছে এখানে আপনার পাসওয়ার্ড বসান, তাই কিছু ফাঁস হয়নি। উদাহরণ ফাইলে প্লেসহোল্ডার থাকাই স্বাভাবিক।",
            "প্লেসহোল্ডারটি যেমন আছে তেমনই রাখুন, আর আপনার আসল পাসওয়ার্ড সেটিংসের নিজস্ব কপিতে Git-এর বাইরে রাখুন।",
        ),
    },
    "private-key-placeholder": {
        "en": RuleHelp(
            "Possible test placeholder where a private key would go",
            "This line starts a private key block, but what follows it is too short or too repetitive to be a real key, so it looks like sample data. It is shown rather than hidden because only you can tell whether a real key was cut off here.",
            "Read the line. If it is sample data, leave it or replace it with an obviously empty example. If any real key material was written here, remove it, rotate that key, and keep the new one outside the repository.",
        ),
        "bn": RuleHelp(
            "প্রাইভেট কী-এর জায়গায় সম্ভবত একটি টেস্ট প্লেসহোল্ডার",
            "এই লাইনে একটি প্রাইভেট কী ব্লক শুরু হয়েছে, কিন্তু এর পরের অংশটি এত ছোট বা এত একঘেয়ে যে তা আসল কী হতে পারে না, তাই এটি নমুনা ডেটা মনে হয়। এটি লুকানো হয়নি, কারণ এখানে আসল কী কেটে গেছে কি না তা শুধু আপনিই বলতে পারবেন।",
            "লাইনটি পড়ুন। এটি নমুনা ডেটা হলে যেমন আছে রেখে দিন বা স্পষ্টভাবে খালি একটি উদাহরণ দিন। এখানে আসল কী-এর কোনো অংশ লেখা থাকলে তা সরান, ওই কী পরিবর্তন করুন, এবং নতুন কী রিপোজিটরির বাইরে রাখুন।",
        ),
    },
    # --- Packages ----------------------------------------------------------
    "package-not-found": {
        "en": RuleHelp(
            "The package was not found on the public registry",
            "A name that is not on the public registry may be private, or it may be a misspelling of a package that is. A typo can point at a package somebody else registered.",
            "Check the spelling. If the package is private, point the manifest at the private index. If the name is wrong, correct it.",
        ),
        "bn": RuleHelp(
            "প্যাকেজটি পাবলিক রেজিস্ট্রিতে পাওয়া যায়নি",
            "পাবলিক রেজিস্ট্রিতে না থাকা নামটি ব্যক্তিগত হতে পারে, অথবা কোনো প্যাকেজের নামের ভুল বানান হতে পারে। ভুল বানান অন্য কারও নিবন্ধিত প্যাকেজে ইঙ্গিত করতে পারে।",
            "বানান যাচাই করুন। প্যাকেজটি ব্যক্তিগত হলে ম্যানিফেস্টকে প্রাইভেট ইনডেক্সে নির্দেশ করুন। নাম ভুল হলে সংশোধন করুন।",
        ),
    },
    "package-version-not-found": {
        "en": RuleHelp(
            "The pinned version is not on the public registry",
            "The version in the manifest does not exist on the public registry, so an install would fail or resolve to something else.",
            "Check the version against the registry. It may have been removed, or it may be private.",
        ),
        "bn": RuleHelp(
            "পিন করা ভার্সনটি পাবলিক রেজিস্ট্রিতে নেই",
            "ম্যানিফেস্টের ভার্সনটি পাবলিক রেজিস্ট্রিতে নেই, তাই ইনস্টল ব্যর্থ হবে বা অন্য কিছু ইনস্টল হবে।",
            "রেজিস্ট্রিতে ভার্সনটি যাচাই করুন। এটি সরানো হয়ে থাকতে পারে, অথবা ব্যক্তিগত হতে পারে।",
        ),
    },
    "package-install-script": {
        "en": RuleHelp(
            "The package runs a script on install",
            "An install script runs code on the machine that installs the package, before anyone has read it.",
            "Read the script in the package before installing. If it is not needed, install with scripts disabled.",
        ),
        "bn": RuleHelp(
            "প্যাকেজটি ইনস্টলের সময় একটি স্ক্রিপ্ট চালায়",
            "ইনস্টল স্ক্রিপ্ট প্যাকেজ ইনস্টল করা মেশিনে কোড চালায়, কেউ পড়ার আগেই।",
            "ইনস্টলের আগে প্যাকেজের স্ক্রিপ্টটি পড়ুন। প্রয়োজন না হলে স্ক্রিপ্ট নিষ্ক্রিয় করে ইনস্টল করুন।",
        ),
    },
    "package-very-new": {
        "en": RuleHelp(
            "The package was published recently",
            "A very new package has had little time to be reviewed by others. This is a warning, not proof of a problem.",
            "Check who publishes it and whether it does what you expect before depending on it.",
        ),
        "bn": RuleHelp(
            "প্যাকেজটি সম্প্রতি প্রকাশিত হয়েছে",
            "খুব নতুন প্যাকেজ অন্যদের যাচাই করার সময় পায়নি। এটি একটি সতর্কবার্তা, কোনো সমস্যার প্রমাণ নয়।",
            "নির্ভর করার আগে দেখুন কে এটি প্রকাশ করে এবং এটি আপনার প্রত্যাশা মতো কাজ করে কি না।",
        ),
    },
    "package-similar-name": {
        "en": RuleHelp(
            "The name is close to a popular package",
            "A name one or two letters away from a popular package is a common way to catch a typo. This is a warning, not proof of a problem.",
            "Check that the name is the one you meant.",
        ),
        "bn": RuleHelp(
            "নামটি একটি জনপ্রিয় প্যাকেজের কাছাকাছি",
            "জনপ্রিয় প্যাকেজের নামের এক বা দুই অক্ষর দূরের নাম প্রায়ই ভুল বানান ধরার ফাঁদ হয়। এটি একটি সতর্কবার্তা, কোনো সমস্যার প্রমাণ নয়।",
            "নামটি আপনার কাঙ্ক্ষিত নাম কি না যাচাই করুন।",
        ),
    },
    "package-not-checked": {
        "en": RuleHelp(
            "The dependency could not be checked against a public registry",
            "This dependency comes from a URL, a git repository, a local path or a private index, so ShipSafe cannot look it up on the public registry.",
            "Review the source yourself. If it should come from the public registry, change the manifest.",
        ),
        "bn": RuleHelp(
            "ডিপেন্ডেন্সিটি পাবলিক রেজিস্ট্রিতে যাচাই করা যায়নি",
            "এই ডিপেন্ডেন্সিটি একটি URL, গিট রিপোজিটরি, লোকাল পাথ বা প্রাইভেট ইনডেক্স থেকে এসেছে, তাই ShipSafe পাবলিক রেজিস্ট্রিতে খুঁজতে পারেনি।",
            "উৎসটি নিজে যাচাই করুন। এটি পাবলিক রেজিস্ট্রি থেকে আসা উচিত হলে ম্যানিফেস্ট পরিবর্তন করুন।",
        ),
    },
    # --- Known vulnerabilities --------------------------------------------
    "known-vulnerability": {
        "en": RuleHelp(
            "A published advisory applies to this version",
            "A public advisory describes a problem in this exact version of the package.",
            "Read the advisory and move to a version that fixes it. If no fix exists, check whether the affected feature is used.",
        ),
        "bn": RuleHelp(
            "এই ভার্সনের জন্য একটি প্রকাশিত অ্যাডভাইজরি প্রযোজ্য",
            "একটি পাবলিক অ্যাডভাইজরি প্যাকেজের এই নির্দিষ্ট ভার্সনের একটি সমস্যা বর্ণনা করে।",
            "অ্যাডভাইজরিটি পড়ুন এবং যে ভার্সনে সমাধান আছে সেটিতে যান। সমাধান না থাকলে দেখুন আক্রান্ত ফিচারটি ব্যবহৃত হয় কি না।",
        ),
    },
    # --- Risky code, Python ------------------------------------------------
    "python-sql-string-building": {
        "en": RuleHelp(
            "A SQL statement is built from a string",
            "When a value is joined into a statement, the value can change the statement itself.",
            SQL_FIX_EN,
        ),
        "bn": RuleHelp(
            "একটি SQL স্টেটমেন্ট স্ট্রিং থেকে তৈরি করা হয়েছে",
            "স্টেটমেন্টের ভেতরে মান জোড়া দিলে মানটি নিজেই স্টেটমেন্ট বদলে দিতে পারে।",
            SQL_FIX_BN,
        ),
    },
    "python-eval-exec": {
        "en": RuleHelp(
            "eval or exec runs text as code",
            "Text that reaches eval or exec runs with the full rights of the program.",
            "Parse the value instead. For data, use json.loads or ast.literal_eval.",
        ),
        "bn": RuleHelp(
            "eval বা exec টেক্সটকে কোড হিসেবে চালায়",
            "eval বা exec-এ পৌঁছানো টেক্সট প্রোগ্রামের সম্পূর্ণ অধিকার নিয়ে চলে।",
            "মানটি পার্স করুন। ডেটার জন্য json.loads বা ast.literal_eval ব্যবহার করুন।",
        ),
    },
    "python-subprocess-shell-true": {
        "en": RuleHelp(
            "A command is run through a shell",
            "With shell=True a value in the command can start another command.",
            'Pass the command as a list of arguments and leave shell off: subprocess.run(["ls", path]).',
        ),
        "bn": RuleHelp(
            "একটি কমান্ড শেলের মাধ্যমে চালানো হচ্ছে",
            "shell=True থাকলে কমান্ডের ভেতরের মান আরেকটি কমান্ড শুরু করতে পারে।",
            'কমান্ডটি আর্গুমেন্টের তালিকা হিসেবে দিন এবং শেল বন্ধ রাখুন: subprocess.run(["ls", path])।',
        ),
    },
    "python-os-system": {
        "en": RuleHelp(
            "os.system runs its argument through a shell",
            "os.system always uses a shell, so a value in the command can start another command.",
            'Use subprocess with a list of arguments: subprocess.run(["ls", path]).',
        ),
        "bn": RuleHelp(
            "os.system তার আর্গুমেন্ট শেলের মাধ্যমে চালায়",
            "os.system সবসময় শেল ব্যবহার করে, তাই কমান্ডের ভেতরের মান আরেকটি কমান্ড শুরু করতে পারে।",
            'আর্গুমেন্টের তালিকাসহ subprocess ব্যবহার করুন: subprocess.run(["ls", path])।',
        ),
    },
    "python-tls-verification-disabled": {
        "en": RuleHelp(
            "TLS certificate verification is switched off",
            "With verification off, the connection accepts any certificate, so it can be read or changed in transit.",
            "Leave verification on. If a certificate is the problem, add the certificate to the trust store.",
        ),
        "bn": RuleHelp(
            "TLS সার্টিফিকেট যাচাই বন্ধ করা আছে",
            "যাচাই বন্ধ থাকলে সংযোগ যেকোনো সার্টিফিকেট গ্রহণ করে, তাই পথে সেটি পড়া বা বদলানো যেতে পারে।",
            "যাচাই চালু রাখুন। সার্টিফিকেট নিয়ে সমস্যা হলে সেটি ট্রাস্ট স্টোরে যোগ করুন।",
        ),
    },
    "python-hardcoded-signing-secret": {
        "en": RuleHelp(
            "A signing key is written in the source",
            "Anyone who can read the source can sign data as this application, for example a session token.",
            "Read the key from the environment and rotate the old one, because it is already in the repository history.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি সাইনিং কী লেখা আছে",
            "যে কেউ সোর্স পড়তে পারে সে এই অ্যাপ্লিকেশনের পরিচয়ে ডেটা স্বাক্ষর করতে পারে, যেমন একটি সেশন টোকেন।",
            "কী-টি এনভায়রনমেন্ট থেকে পড়ুন এবং পুরনো কী পরিবর্তন করুন, কারণ সেটি আগেই রিপোজিটরির হিস্ট্রিতে আছে।",
        ),
    },
    "python-unsafe-html": {
        "en": RuleHelp(
            "HTML is built from a value without escaping",
            "An unescaped value can add markup or script to the page.",
            "Escape the value, or render it through a template that escapes by default.",
        ),
        "bn": RuleHelp(
            "এস্কেপ ছাড়াই মান থেকে HTML তৈরি করা হয়েছে",
            "এস্কেপ না করা মান পেজে মার্কআপ বা স্ক্রিপ্ট যোগ করতে পারে।",
            "মানটি এস্কেপ করুন, অথবা এমন টেমপ্লেট দিয়ে রেন্ডার করুন যা নিজে থেকেই এস্কেপ করে।",
        ),
    },
    "python-open-cors": {
        "en": RuleHelp(
            "CORS is open to every origin",
            "Any website can then call this API from a visitor's browser.",
            "Name the origins that need access instead of allowing all of them.",
        ),
        "bn": RuleHelp(
            "CORS সব অরিজিনের জন্য খোলা",
            "তখন যেকোনো ওয়েবসাইট দর্শকের ব্রাউজার থেকে এই API কল করতে পারে।",
            "সব অরিজিন অনুমোদন না করে যেগুলোর অ্যাক্সেস প্রয়োজন সেগুলোর নাম দিন।",
        ),
    },
    # --- Risky code, JavaScript and TypeScript -----------------------------
    "js-sql-string-building": {
        "en": RuleHelp(
            "A SQL statement is built from a string",
            "When a value is joined into a statement, the value can change the statement itself.",
            SQL_FIX_EN,
        ),
        "bn": RuleHelp(
            "একটি SQL স্টেটমেন্ট স্ট্রিং থেকে তৈরি করা হয়েছে",
            "স্টেটমেন্টের ভেতরে মান জোড়া দিলে মানটি নিজেই স্টেটমেন্ট বদলে দিতে পারে।",
            SQL_FIX_BN,
        ),
    },
    "js-eval-and-function-constructor": {
        "en": RuleHelp(
            "eval or new Function runs text as code",
            "Text that reaches eval or new Function runs with the full rights of the page.",
            "Parse the value instead. For data, use JSON.parse.",
        ),
        "bn": RuleHelp(
            "eval বা new Function টেক্সটকে কোড হিসেবে চালায়",
            "eval বা new Function-এ পৌঁছানো টেক্সট পেজের সম্পূর্ণ অধিকার নিয়ে চলে।",
            "মানটি পার্স করুন। ডেটার জন্য JSON.parse ব্যবহার করুন।",
        ),
    },
    "js-shell-command": {
        "en": RuleHelp(
            "A command is run through a shell",
            "exec runs the command through a shell, so a value in it can start another command.",
            'Use execFile or spawn with an argument list: execFile("ls", [path]).',
        ),
        "bn": RuleHelp(
            "একটি কমান্ড শেলের মাধ্যমে চালানো হচ্ছে",
            "exec কমান্ডটি শেলের মাধ্যমে চালায়, তাই ভেতরের মান আরেকটি কমান্ড শুরু করতে পারে।",
            'আর্গুমেন্ট তালিকাসহ execFile বা spawn ব্যবহার করুন: execFile("ls", [path])।',
        ),
    },
    "js-tls-verification-disabled": {
        "en": RuleHelp(
            "TLS certificate verification is switched off",
            "With verification off, the connection accepts any certificate, so it can be read or changed in transit.",
            "Leave rejectUnauthorized on and remove NODE_TLS_REJECT_UNAUTHORIZED=0.",
        ),
        "bn": RuleHelp(
            "TLS সার্টিফিকেট যাচাই বন্ধ করা আছে",
            "যাচাই বন্ধ থাকলে সংযোগ যেকোনো সার্টিফিকেট গ্রহণ করে, তাই পথে সেটি পড়া বা বদলানো যেতে পারে।",
            "rejectUnauthorized চালু রাখুন এবং NODE_TLS_REJECT_UNAUTHORIZED=0 সরান।",
        ),
    },
    "js-hardcoded-signing-secret": {
        "en": RuleHelp(
            "A signing key is written in the source",
            "Anyone who can read the source can sign data as this application, for example a session token.",
            "Read the key from the environment and rotate the old one, because it is already in the repository history.",
        ),
        "bn": RuleHelp(
            "সোর্স কোডে একটি সাইনিং কী লেখা আছে",
            "যে কেউ সোর্স পড়তে পারে সে এই অ্যাপ্লিকেশনের পরিচয়ে ডেটা স্বাক্ষর করতে পারে, যেমন একটি সেশন টোকেন।",
            "কী-টি এনভায়রনমেন্ট থেকে পড়ুন এবং পুরনো কী পরিবর্তন করুন, কারণ সেটি আগেই রিপোজিটরির হিস্ট্রিতে আছে।",
        ),
    },
    "js-unsafe-html": {
        "en": RuleHelp(
            "HTML is set from a value without escaping",
            "An unescaped value can add markup or script to the page.",
            "Use textContent instead of innerHTML, or escape the value before setting it.",
        ),
        "bn": RuleHelp(
            "এস্কেপ ছাড়াই মান থেকে HTML বসানো হয়েছে",
            "এস্কেপ না করা মান পেজে মার্কআপ বা স্ক্রিপ্ট যোগ করতে পারে।",
            "innerHTML-এর বদলে textContent ব্যবহার করুন, অথবা বসানোর আগে মানটি এস্কেপ করুন।",
        ),
    },
    "js-open-cors": {
        "en": RuleHelp(
            "CORS is open to every origin",
            "Any website can then call this API from a visitor's browser.",
            "Name the origin that needs access instead of allowing all of them.",
        ),
        "bn": RuleHelp(
            "CORS সব অরিজিনের জন্য খোলা",
            "তখন যেকোনো ওয়েবসাইট দর্শকের ব্রাউজার থেকে এই API কল করতে পারে।",
            "সব অরিজিন অনুমোদন না করে যে অরিজিনের অ্যাক্সেস প্রয়োজন তার নাম দিন।",
        ),
    },
}

FALLBACK: dict[str, RuleHelp] = {
    "en": RuleHelp(
        "A rule matched this line",
        "ShipSafe's rules flagged this line, but this rule has no written explanation yet.",
        "Read the line and the rule name, then change the code so the rule no longer matches.",
    ),
    "bn": RuleHelp(
        "একটি রুল এই লাইনে মিলেছে",
        "ShipSafe-এর রুল এই লাইনটি চিহ্নিত করেছে, কিন্তু এই রুলের জন্য এখনো লিখিত ব্যাখ্যা নেই।",
        "লাইনটি ও রুলের নাম পড়ুন, তারপর কোড এমনভাবে বদলান যেন রুলটি আর না মেলে।",
    ),
}


def normalise_language(language: str | None) -> str:
    """Return a supported language code, defaulting to English."""
    if language in LANGUAGES:
        return language
    return DEFAULT_LANGUAGE


def rule_help(rule: str, language: str = DEFAULT_LANGUAGE) -> RuleHelp:
    """ShipSafe's own explanation for a rule, in the requested language."""
    entry = RULE_HELP.get(rule)
    if entry is None:
        return FALLBACK[normalise_language(language)]
    return entry[normalise_language(language)]


def known_rules() -> tuple[str, ...]:
    return tuple(sorted(RULE_HELP))
