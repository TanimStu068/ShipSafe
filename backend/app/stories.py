"""A short plain story for every rule ShipSafe can report.

Blueprint section 5. Each story answers three questions in three short parts,
in English and in Bangla:

- ``wrong``   — what is wrong, in everyday words
- ``attack``  — what an attacker could do with it
- ``fix``     — how to put it right

The text is fixed. It is ShipSafe's own wording, written by hand, so it works
with no AI model configured and no network. Nothing here is read from a
scanned project, so a comment in scanned code can never change what a reader is
told.

House rules for this text:

- Beginner level: everyday words, one idea per sentence, no jargon that is not
  explained.
- No working exploit code. A story names the risk and the repair; it never
  shows a payload a reader could copy and run.
- Never a claim that code is safe or secure, and never the word "malware".
  ShipSafe says what it checked and what it found, nothing more.
"""

from __future__ import annotations

from dataclasses import dataclass

LANGUAGES = ("en", "bn")
DEFAULT_LANGUAGE = "en"

# Long enough for two plain sentences, short enough to read in one go.
MAX_STORY_FIELD_CHARS = 400


@dataclass(frozen=True)
class RuleStory:
    """One rule's story: what is wrong, what an attacker could do, how to fix."""

    wrong: str
    attack: str
    fix: str

    def as_dict(self) -> dict[str, str]:
        return {"wrong": self.wrong, "attack": self.attack, "fix": self.fix}


RULE_STORY: dict[str, dict[str, RuleStory]] = {
    # --- Secrets -----------------------------------------------------------
    "private-key-block": {
        "en": RuleStory(
            "A private key was copied into the code. A key comes in two halves: "
            "one half is meant to be shared, and this half is meant to stay secret.",
            "Anyone who can read the project could use this key to act as the "
            "server or the person it belongs to, and to read or change whatever "
            "the key protects.",
            "Delete the key from the project and make a new one where it came "
            "from. Keep the new key outside the code, in an environment setting "
            "or a secret store, and tell git to ignore the key file.",
        ),
        "bn": RuleStory(
            "একটি প্রাইভেট কী কোডের ভেতরে কপি করা হয়েছে। কী-এর দুটি অংশ থাকে: "
            "একটি অংশ সবার সাথে ভাগ করার জন্য, আর এই অংশটি গোপন রাখার জন্য।",
            "প্রজেক্ট যে পড়তে পারে সে এই কী দিয়ে সার্ভার বা কী-এর মালিকের পরিচয়ে "
            "কাজ করতে পারে, এবং কী যা রক্ষা করে তা পড়তে বা বদলাতে পারে।",
            "কী-টি প্রজেক্ট থেকে মুছে ফেলুন এবং যেখান থেকে এসেছে সেখানে নতুন কী "
            "তৈরি করুন। নতুন কী কোডের বাইরে রাখুন, এনভায়রনমেন্ট সেটিং বা সিক্রেট "
            "স্টোরে, এবং কী ফাইলটি git-কে উপেক্ষা করতে বলুন।",
        ),
    },
    "aws-access-key-id": {
        "en": RuleStory(
            "An AWS access key id is written in the code. It is one half of the "
            "pair that lets a program use an Amazon Web Services account.",
            "Someone who reads the code could use the key to reach that account: "
            "to read stored files, start machines, or spend the account owner's "
            "money.",
            "Remove the key from the project and switch it off in the AWS "
            "console, then make a new one. Give the program a role instead of a "
            "key where that is possible, or read the new key from the environment.",
        ),
        "bn": RuleStory(
            "কোডে একটি AWS অ্যাক্সেস কী আইডি লেখা আছে। এটি সেই জোড়ার একটি অংশ, "
            "যা দিয়ে একটি প্রোগ্রাম Amazon Web Services অ্যাকাউন্ট ব্যবহার করে।",
            "কোড যে পড়ে সে এই কী দিয়ে ওই অ্যাকাউন্টে পৌঁছাতে পারে: রাখা ফাইল পড়তে, "
            "মেশিন চালু করতে, বা অ্যাকাউন্টের মালিকের খরচ করতে।",
            "কী-টি প্রজেক্ট থেকে সরান এবং AWS কনসোলে বন্ধ করুন, তারপর নতুন কী নিন। "
            "সম্ভব হলে কী-এর বদলে প্রোগ্রামটিকে একটি রোল দিন, নইলে নতুন কী "
            "এনভায়রনমেন্ট থেকে পড়ুন।",
        ),
    },
    "github-token": {
        "en": RuleStory(
            "A GitHub token is written in the code. A token is a password that "
            "a program uses instead of a person.",
            "Someone who reads the code could use the token with the same rights "
            "it has: reading private code, or changing it and pushing the change.",
            "Cancel the token in GitHub, then make a new one and keep it outside "
            "the code, in an environment setting. Give the new token only the "
            "rights the program really needs.",
        ),
        "bn": RuleStory(
            "কোডে একটি GitHub টোকেন লেখা আছে। টোকেন হলো এমন একটি পাসওয়ার্ড, যা "
            "মানুষের বদলে একটি প্রোগ্রাম ব্যবহার করে।",
            "কোড যে পড়ে সে টোকেনের সমান অধিকার নিয়ে কাজ করতে পারে: ব্যক্তিগত কোড "
            "পড়া, বা কোড বদলে পুশ করা।",
            "GitHub-এ টোকেনটি বাতিল করুন, তারপর নতুন টোকেন নিন এবং কোডের বাইরে "
            "এনভায়রনমেন্ট সেটিংয়ে রাখুন। নতুন টোকেনকে শুধু প্রয়োজনীয় অধিকার দিন।",
        ),
    },
    "slack-token": {
        "en": RuleStory(
            "A Slack token is written in the code. It lets a program talk to a "
            "Slack workspace as if it were the app it belongs to.",
            "Someone who reads the code could post messages as that app, read "
            "channel history, and see the people and conversations it can reach.",
            "Cancel the token in the Slack app settings and make a new one. Read "
            "the new token from the environment, and ask only for the scopes the "
            "app really uses.",
        ),
        "bn": RuleStory(
            "কোডে একটি Slack টোকেন লেখা আছে। এটি দিয়ে একটি প্রোগ্রাম নিজের অ্যাপের "
            "পরিচয়ে একটি Slack ওয়ার্কস্পেসে কথা বলতে পারে।",
            "কোড যে পড়ে সে ওই অ্যাপের পরিচয়ে বার্তা পাঠাতে পারে, চ্যানেলের পুরনো "
            "বার্তা পড়তে পারে, এবং অ্যাপ যাদের কাছে পৌঁছায় তাদের দেখতে পারে।",
            "Slack অ্যাপ সেটিংসে টোকেনটি বাতিল করুন এবং নতুন টোকেন নিন। নতুন টোকেন "
            "এনভায়রনমেন্ট থেকে পড়ুন, এবং শুধু অ্যাপের প্রয়োজনীয় স্কোপ চান।",
        ),
    },
    "google-api-key": {
        "en": RuleStory(
            "A Google API key is written in the code. The key identifies the "
            "project that pays for each request.",
            "Someone who reads the code could use the key to call the same "
            "services, and every call is billed to the project owner. The key may "
            "also open data the project can reach.",
            "Make a new key in the Google Cloud console and switch the old one "
            "off. Limit the new key to the services and the addresses it needs, "
            "and read it from the environment.",
        ),
        "bn": RuleStory(
            "কোডে একটি Google API কী লেখা আছে। এই কী দিয়ে ঠিক হয় কোন প্রজেক্ট "
            "প্রতিটি অনুরোধের খরচ দেবে।",
            "কোড যে পড়ে সে এই কী দিয়ে একই সার্ভিস ব্যবহার করতে পারে, আর প্রতিটি "
            "কলের খরচ প্রজেক্টের মালিককে দিতে হয়। কী দিয়ে প্রজেক্টের তথ্যও খোলা "
            "থাকতে পারে।",
            "Google Cloud কনসোলে নতুন কী নিন এবং পুরনো কী বন্ধ করুন। নতুন কী "
            "প্রয়োজনীয় সার্ভিস ও ঠিকানায় সীমিত করুন, এবং এনভায়রনমেন্ট থেকে পড়ুন।",
        ),
    },
    "stripe-secret-key": {
        "en": RuleStory(
            "A Stripe secret key is written in the code. This key can move money "
            "and read customer payment records.",
            "Someone who reads the code could take payments, issue refunds, and "
            "read card and customer details, all as the account owner.",
            "Roll the key in the Stripe dashboard so the old one stops working, "
            "then read the new key from the environment. Never put the secret key "
            "in code that runs in a visitor's browser.",
        ),
        "bn": RuleStory(
            "কোডে একটি Stripe সিক্রেট কী লেখা আছে। এই কী দিয়ে টাকা লেনদেন এবং "
            "গ্রাহকের পেমেন্ট তথ্য পড়া যায়।",
            "কোড যে পড়ে সে অ্যাকাউন্টের মালিকের পরিচয়ে পেমেন্ট নিতে, রিফান্ড দিতে "
            "এবং কার্ড ও গ্রাহকের তথ্য পড়তে পারে।",
            "Stripe ড্যাশবোর্ডে কী-টি বদলে দিন যাতে পুরনো কী আর কাজ না করে, তারপর "
            "নতুন কী এনভায়রনমেন্ট থেকে পড়ুন। দর্শকের ব্রাউজারে চলা কোডে সিক্রেট কী "
            "কখনো রাখবেন না।",
        ),
    },
    "jwt": {
        "en": RuleStory(
            "A JSON Web Token is written in the code. A token like this proves "
            "who someone is until the day it expires.",
            "Someone who reads the code could replay the token and be treated as "
            "that user until it expires. A token with no expiry never stops "
            "working.",
            "Remove the token from the project and make the old one stop working. "
            "Create tokens while the program runs, from a secret the environment "
            "provides, and give them a short life.",
        ),
        "bn": RuleStory(
            "কোডে একটি JSON Web Token লেখা আছে। এমন টোকেন মেয়াদ শেষ না হওয়া পর্যন্ত "
            "প্রমাণ করে যে কেউ কে।",
            "কোড যে পড়ে সে টোকেনটি বারবার ব্যবহার করে মেয়াদ শেষ না হওয়া পর্যন্ত ওই "
            "ব্যবহারকারীর পরিচয়ে কাজ করতে পারে। মেয়াদ ছাড়া টোকেন কখনোই বন্ধ হয় না।",
            "টোকেনটি প্রজেক্ট থেকে সরান এবং পুরনো টোকেন বাতিল করুন। প্রোগ্রাম চলার "
            "সময় এনভায়রনমেন্টের সিক্রেট দিয়ে টোকেন তৈরি করুন, এবং মেয়াদ ছোট রাখুন।",
        ),
    },
    "basic-auth-url": {
        "en": RuleStory(
            "A password sits inside a web address. Many tools keep addresses in "
            "logs, history files and proxy records.",
            "Someone who reads any of those records gets the password, and with "
            "it access to the service the address points at.",
            "Take the password out of the address and pass it separately, read "
            "from the environment. If the password has been in a log, change it "
            "there too.",
        ),
        "bn": RuleStory(
            "একটি ওয়েব ঠিকানার ভেতরে পাসওয়ার্ড রাখা আছে। অনেক টুল ঠিকানা লগ, "
            "হিস্ট্রি ফাইল ও প্রক্সি রেকর্ডে রেখে দেয়।",
            "এসব রেকর্ড যে পড়ে সে পাসওয়ার্ড পেয়ে যায়, এবং সেটি দিয়ে ঠিকানার সেই "
            "সার্ভিসে ঢুকতে পারে।",
            "পাসওয়ার্ডটি ঠিকানা থেকে সরান এবং এনভায়রনমেন্ট থেকে পড়ে আলাদাভাবে দিন। "
            "পাসওয়ার্ডটি কোনো লগে গিয়ে থাকলে সেখানেও বদলে দিন।",
        ),
    },
    "hardcoded-secret": {
        "en": RuleStory(
            "A secret value is written directly in the code, next to the name of "
            "the thing it belongs to.",
            "Anyone who can read the project gets the secret. Even after the line "
            "is edited out, the old value stays in the project's history and can "
            "be found there.",
            "Read the value from the environment or a secret store instead of "
            "writing it in code. Change the old value where it is used, because "
            "it is already out.",
        ),
        "bn": RuleStory(
            "একটি সিক্রেট মান সরাসরি কোডে লেখা আছে, যে জিনিসের সেটি তার নামের পাশে।",
            "প্রজেক্ট যে পড়তে পারে সে সিক্রেটটি পেয়ে যায়। লাইনটি মুছে ফেললেও পুরনো "
            "মান প্রজেক্টের হিস্ট্রিতে থেকে যায় এবং সেখান থেকে পাওয়া যায়।",
            "কোডে না লিখে মানটি এনভায়রনমেন্ট বা সিক্রেট স্টোর থেকে পড়ুন। পুরনো মান "
            "যেখানে ব্যবহৃত হয় সেখানে বদলে দিন, কারণ সেটি আগেই বাইরে চলে গেছে।",
        ),
    },
    "committed-env-secret": {
        "en": RuleStory(
            "A settings file that holds a secret was added to the project. Such a "
            "file is meant to stay on one machine.",
            "Everyone who can read the project gets the secret, and so does every "
            "copy and backup of it.",
            "Tell git to ignore the file, keep only an empty example file in the "
            "project, and change every value that was shared this way.",
        ),
        "bn": RuleStory(
            "সিক্রেট রাখা একটি সেটিংস ফাইল প্রজেক্টে যোগ করা হয়েছে। এমন ফাইল একটি "
            "মেশিনেই থাকার কথা।",
            "প্রজেক্ট যে পড়তে পারে সে সিক্রেটটি পায়, এবং প্রজেক্টের প্রতিটি কপি ও "
            "ব্যাকআপও তা পায়।",
            "git-কে ফাইলটি উপেক্ষা করতে বলুন, প্রজেক্টে শুধু খালি উদাহরণ ফাইল রাখুন, "
            "এবং এভাবে ছড়িয়ে পড়া প্রতিটি মান বদলে দিন।",
        ),
    },
    "example-placeholder": {
        "en": RuleStory(
            "An example file was written with a placeholder where a password "
            "goes. Such a file is meant to be copied, so a placeholder is the "
            "right thing to have in it.",
            "Nothing. The value is a placeholder, so nobody who reads the "
            "project gets a password from it.",
            "Leave the placeholder in the example file. Put the real password "
            "in your own copy of the settings and keep that copy out of the "
            "project.",
        ),
        "bn": RuleStory(
            "একটি উদাহরণ ফাইলে পাসওয়ার্ডের জায়গায় প্লেসহোল্ডার লেখা আছে। এমন ফাইল "
            "কপি করে ব্যবহারের জন্য তৈরি, তাই এতে প্লেসহোল্ডার থাকাই ঠিক।",
            "কিছু না। মানটি একটি প্লেসহোল্ডার, তাই প্রজেক্ট পড়ে কেউ কোনো পাসওয়ার্ড "
            "পায় না।",
            "উদাহরণ ফাইলে প্লেসহোল্ডারটি রেখে দিন। আসল পাসওয়ার্ড সেটিংসের নিজস্ব কপিতে "
            "রাখুন এবং সেই কপি প্রজেক্টের বাইরে রাখুন।",
        ),
    },
    "private-key-placeholder": {
        "en": RuleStory(
            "A line starts a private key block, but what follows it is too short "
            "or too repetitive to be a real key. It looks like sample data "
            "written to stand in for a key.",
            "Probably nothing, because no key is there to use. If a real key was "
            "cut off at this point, whoever reads the project has the start of it, "
            "and a shortened key can sometimes still be worked on.",
            "Read the line and decide. Sample data can stay. If any part of a real "
            "key is here, delete it, make a new key where the old one came from, "
            "and keep the new key outside the project.",
        ),
        "bn": RuleStory(
            "একটি লাইনে প্রাইভেট কী ব্লক শুরু হয়েছে, কিন্তু এর পরের অংশটি এত ছোট বা "
            "এত একঘেয়ে যে তা আসল কী হতে পারে না। এটি কী-এর বদলে লেখা নমুনা ডেটা মনে হয়।",
            "সম্ভবত কিছু না, কারণ ব্যবহারের মতো কোনো কী সেখানে নেই। এখানে আসল কী কেটে "
            "গিয়ে থাকলে প্রজেক্ট যে পড়ে সে তার শুরুর অংশ পায়, আর ছোট করা কী নিয়ে কখনো "
            "কখনো কাজ করা যায়।",
            "লাইনটি পড়ুন এবং সিদ্ধান্ত নিন। নমুনা ডেটা থাকতে পারে। আসল কী-এর কোনো অংশ "
            "এখানে থাকলে তা মুছে ফেলুন, যেখান থেকে এসেছে সেখানে নতুন কী তৈরি করুন, এবং "
            "নতুন কী প্রজেক্টের বাইরে রাখুন।",
        ),
    },
    # --- Packages ----------------------------------------------------------
    "package-not-found": {
        "en": RuleStory(
            "A package name in the project is not on the public registry. It may "
            "be a private package, or a misspelling of one that is public.",
            "If the name is a typo, whoever registered that exact name decides "
            "what gets installed instead. Install runs on your machine, so that "
            "code could do anything you can.",
            "Check the spelling against the registry. If the package is private, "
            "point the project at the private index. If the name is wrong, "
            "correct it.",
        ),
        "bn": RuleStory(
            "প্রজেক্টের একটি প্যাকেজের নাম পাবলিক রেজিস্ট্রিতে নেই। এটি ব্যক্তিগত "
            "প্যাকেজ হতে পারে, অথবা কোনো পাবলিক প্যাকেজের নামের ভুল বানান।",
            "নামটি ভুল বানান হলে, ওই নাম যে নিবন্ধন করেছে সে ঠিক করে কী ইনস্টল হবে। "
            "ইনস্টল আপনার মেশিনে চলে, তাই সেই কোড আপনার সব কাজ করতে পারে।",
            "রেজিস্ট্রিতে বানান যাচাই করুন। প্যাকেজটি ব্যক্তিগত হলে প্রজেক্টকে প্রাইভেট "
            "ইনডেক্সে নির্দেশ করুন। নাম ভুল হলে সংশোধন করুন।",
        ),
    },
    "package-version-not-found": {
        "en": RuleStory(
            "The project asks for a version of a package that the public registry "
            "does not have.",
            "An install would either fail or quietly pick a different version. If "
            "the version was taken down for a reason, whatever replaces it may "
            "not be what the project expects.",
            "Look the package up on the registry and pin a version that exists. "
            "If the version is private, point the project at the private index.",
        ),
        "bn": RuleStory(
            "প্রজেক্ট এমন একটি প্যাকেজের ভার্সন চায়, যা পাবলিক রেজিস্ট্রিতে নেই।",
            "ইনস্টল হয় ব্যর্থ হবে, নয়তো চুপচাপ অন্য ভার্সন নেবে। ভার্সনটি কোনো কারণে "
            "সরানো হয়ে থাকলে তার বদলে যা আসবে তা প্রজেক্টের প্রত্যাশার মতো নাও হতে পারে।",
            "রেজিস্ট্রিতে প্যাকেজটি দেখুন এবং যে ভার্সন আছে সেটি পিন করুন। ভার্সনটি "
            "ব্যক্তিগত হলে প্রজেক্টকে প্রাইভেট ইনডেক্সে নির্দেশ করুন।",
        ),
    },
    "package-install-script": {
        "en": RuleStory(
            "This package runs a script of its own at the moment it is installed.",
            "That script runs on your machine with your rights, before anyone has "
            "read it. A package that looks ordinary can still carry a script that "
            "reads files or sends them somewhere.",
            "Read the script before installing. If it is not needed, install with "
            "scripts switched off, or pick a package that does not need one.",
        ),
        "bn": RuleStory(
            "এই প্যাকেজটি ইনস্টলের সময় নিজের একটি স্ক্রিপ্ট চালায়।",
            "কেউ পড়ার আগেই সেই স্ক্রিপ্ট আপনার মেশিনে আপনার অধিকার নিয়ে চলে। সাধারণ "
            "দেখতে প্যাকেজের ভেতরেও এমন স্ক্রিপ্ট থাকতে পারে যা ফাইল পড়ে বা কোথাও "
            "পাঠিয়ে দেয়।",
            "ইনস্টলের আগে স্ক্রিপ্টটি পড়ুন। প্রয়োজন না হলে স্ক্রিপ্ট বন্ধ রেখে ইনস্টল "
            "করুন, অথবা এমন প্যাকেজ নিন যার স্ক্রিপ্ট লাগে না।",
        ),
    },
    "package-very-new": {
        "en": RuleStory(
            "This package was first published only recently. ShipSafe is warning "
            "about its age, not saying there is a problem with it.",
            "A very new package has had little time for other people to read it "
            "and report trouble. If something is wrong with it, that is less "
            "likely to be known yet.",
            "Look at who publishes it and what it does before depending on it. If "
            "you cannot tell, wait, or use a package you already trust for the "
            "same job.",
        ),
        "bn": RuleStory(
            "এই প্যাকেজটি সবে প্রকাশিত হয়েছে। ShipSafe এর বয়স নিয়ে সতর্ক করছে, "
            "এতে সমস্যা আছে বলে বলছে না।",
            "খুব নতুন প্যাকেজ অন্যদের পড়ে সমস্যা জানানোর সময় পায়নি। এতে কিছু ভুল "
            "থাকলে তা এখনো জানা নাও থাকতে পারে।",
            "নির্ভর করার আগে দেখুন কে এটি প্রকাশ করে এবং এটি কী করে। বুঝতে না পারলে "
            "অপেক্ষা করুন, অথবা একই কাজের জন্য আগে থেকে চেনা প্যাকেজ ব্যবহার করুন।",
        ),
    },
    "package-similar-name": {
        "en": RuleStory(
            "This package's name is one or two letters away from a very popular "
            "package. ShipSafe is warning about the name, not saying there is a "
            "problem with the package.",
            "A name like that is a common way to catch a typing mistake. Whoever "
            "registered the near-miss name decides what gets installed, and that "
            "code runs on your machine.",
            "Check that the name is exactly the one you meant. If it is not, "
            "correct it before installing.",
        ),
        "bn": RuleStory(
            "এই প্যাকেজের নামটি একটি খুব জনপ্রিয় প্যাকেজের নাম থেকে এক বা দুই অক্ষর "
            "দূরে। ShipSafe নামটি নিয়ে সতর্ক করছে, প্যাকেজটি নিয়ে নয়।",
            "এমন নাম প্রায়ই ভুল বানান ধরার ফাঁদ হয়। কাছাকাছি নামটি যে নিবন্ধন করেছে "
            "সে ঠিক করে কী ইনস্টল হবে, আর সেই কোড আপনার মেশিনে চলে।",
            "নামটি ঠিক আপনার কাঙ্ক্ষিত নাম কি না যাচাই করুন। না হলে ইনস্টলের আগে "
            "সংশোধন করুন।",
        ),
    },
    "package-not-checked": {
        "en": RuleStory(
            "This dependency does not come from the public registry. It points at "
            "an address, a git repository, a folder, or a private index, so "
            "ShipSafe could not look it up.",
            "ShipSafe cannot say anything about it, so nothing is known about who "
            "published it or what it does. Whatever it points at is fetched and "
            "run on the machine that installs it.",
            "Look at the source yourself and make sure you trust it. If it should "
            "come from the public registry, change the project to say so.",
        ),
        "bn": RuleStory(
            "এই ডিপেন্ডেন্সিটি পাবলিক রেজিস্ট্রি থেকে আসে না। এটি একটি ঠিকানা, গিট "
            "রিপোজিটরি, ফোল্ডার বা প্রাইভেট ইনডেক্সে নির্দেশ করে, তাই ShipSafe এটি "
            "খুঁজতে পারেনি।",
            "ShipSafe এটি সম্পর্কে কিছু বলতে পারে না, তাই কে এটি প্রকাশ করেছে বা এটি কী "
            "করে তা জানা নেই। এটি যা নির্দেশ করে তা ইনস্টল করা মেশিনে নামানো ও চালানো "
            "হয়।",
            "উৎসটি নিজে দেখুন এবং নিশ্চিত হন যে আপনি তাকে বিশ্বাস করেন। এটি পাবলিক "
            "রেজিস্ট্রি থেকে আসা উচিত হলে প্রজেক্টে তা উল্লেখ করুন।",
        ),
    },
    # --- Known vulnerabilities --------------------------------------------
    "known-vulnerability": {
        "en": RuleStory(
            "A public advisory says this exact version of the package has a known "
            "problem.",
            "The advisory describes what someone can do with it. If the project "
            "uses the affected part, an attacker may be able to read data, change "
            "it, or make the program stop.",
            "Read the advisory and move to a version where the problem is fixed. "
            "If there is no fixed version yet, check whether the project uses the "
            "affected part, and plan the upgrade.",
        ),
        "bn": RuleStory(
            "একটি পাবলিক অ্যাডভাইজরি বলছে প্যাকেজের এই নির্দিষ্ট ভার্সনে একটি পরিচিত "
            "সমস্যা আছে।",
            "অ্যাডভাইজরিতে বলা আছে কেউ এটি দিয়ে কী করতে পারে। প্রজেক্ট আক্রান্ত অংশটি "
            "ব্যবহার করলে আক্রমণকারী তথ্য পড়তে, বদলাতে বা প্রোগ্রাম বন্ধ করতে পারে।",
            "অ্যাডভাইজরিটি পড়ুন এবং যে ভার্সনে সমস্যাটির সমাধান আছে সেটিতে যান। এখনো "
            "সমাধান না থাকলে দেখুন প্রজেক্ট আক্রান্ত অংশটি ব্যবহার করে কি না, এবং "
            "আপগ্রেডের পরিকল্পনা করুন।",
        ),
    },
    # --- Risky code, Python ------------------------------------------------
    "python-sql-string-building": {
        "en": RuleStory(
            "A database statement is made by joining pieces of text together, and "
            "one piece comes from outside the program.",
            "The value that is joined in can end the statement and start a new "
            "one. Someone could then read rows they should not see, change them, "
            "or delete them.",
            "Use a parameterised query: write the statement with a placeholder and "
            "hand the value to the database driver as a separate argument, so the "
            "value is only ever data.",
        ),
        "bn": RuleStory(
            "একটি ডাটাবেস স্টেটমেন্ট কয়েকটি টেক্সট জোড়া দিয়ে তৈরি করা হচ্ছে, আর "
            "একটি অংশ প্রোগ্রামের বাইরে থেকে আসে।",
            "যে মানটি জোড়া দেওয়া হয় সেটি স্টেটমেন্ট শেষ করে নতুন আরেকটি শুরু করতে "
            "পারে। তখন কেউ এমন সারি পড়তে, বদলাতে বা মুছতে পারে যা দেখার কথা নয়।",
            "প্যারামিটারযুক্ত কুয়েরি ব্যবহার করুন: স্টেটমেন্টে একটি স্থানধারক রাখুন "
            "এবং মানটি ডাটাবেস ড্রাইভারকে আলাদা আর্গুমেন্ট হিসেবে দিন, যাতে মানটি "
            "শুধুই ডেটা থাকে।",
        ),
    },
    "python-eval-exec": {
        "en": RuleStory(
            "The program takes a piece of text and runs it as Python code.",
            "Whoever controls that text controls the program. It could read files, "
            "send them out, or change anything the program is allowed to change.",
            "Do not run the text. Read it as data instead: for a number, convert "
            "it; for a list or a dictionary, use the JSON reader or the "
            "literal reader.",
        ),
        "bn": RuleStory(
            "প্রোগ্রামটি একটি টেক্সট নিয়ে সেটিকে Python কোড হিসেবে চালায়।",
            "ওই টেক্সট যে নিয়ন্ত্রণ করে সে প্রোগ্রামটিই নিয়ন্ত্রণ করে। সে ফাইল পড়তে, "
            "বাইরে পাঠাতে, বা প্রোগ্রাম যা বদলাতে পারে সব বদলাতে পারে।",
            "টেক্সটটি চালাবেন না। সেটিকে ডেটা হিসেবে পড়ুন: সংখ্যা হলে রূপান্তর করুন; "
            "তালিকা বা ডিকশনারি হলে JSON রিডার বা নিরাপদ লিটারাল রিডার ব্যবহার করুন।",
        ),
    },
    "python-subprocess-shell-true": {
        "en": RuleStory(
            "The program starts another program, but asks the shell to read the "
            "command line first, and part of that line comes from outside.",
            "The shell treats some characters as instructions. Someone who "
            "controls the value could add their own command, and the shell would "
            "run it with the rights of your program.",
            "Pass the command as a list of words and leave the shell switched "
            "off, so each word is used exactly as written and nothing is "
            "interpreted.",
        ),
        "bn": RuleStory(
            "প্রোগ্রামটি আরেকটি প্রোগ্রাম চালু করে, কিন্তু কমান্ড লাইনটি আগে শেলকে পড়তে "
            "বলে, আর সেই লাইনের একটি অংশ বাইরে থেকে আসে।",
            "শেল কিছু অক্ষরকে নির্দেশ হিসেবে ধরে। মানটি যে নিয়ন্ত্রণ করে সে নিজের "
            "কমান্ড যোগ করতে পারে, আর শেল সেটি আপনার প্রোগ্রামের অধিকারে চালাবে।",
            "কমান্ডটি শব্দের তালিকা হিসেবে দিন এবং শেল বন্ধ রাখুন, যাতে প্রতিটি শব্দ "
            "যেমন লেখা তেমনই ব্যবহৃত হয় এবং কিছুই ব্যাখ্যা করা না হয়।",
        ),
    },
    "python-os-system": {
        "en": RuleStory(
            "The program hands a line of text to the system shell to run, and part "
            "of that text comes from outside.",
            "Because it always goes through the shell, a value in the line can add "
            "a second command. That command runs with the rights of your program.",
            "Use the process module with a list of words and no shell, so the "
            "value is passed through untouched.",
        ),
        "bn": RuleStory(
            "প্রোগ্রামটি এক লাইন টেক্সট সিস্টেম শেলকে চালাতে দেয়, আর সেই টেক্সটের একটি "
            "অংশ বাইরে থেকে আসে।",
            "এটি সবসময় শেলের মধ্য দিয়ে যায়, তাই লাইনের একটি মান দ্বিতীয় কমান্ড যোগ "
            "করতে পারে। সেই কমান্ড আপনার প্রোগ্রামের অধিকারে চলে।",
            "শেল ছাড়া, শব্দের তালিকাসহ প্রসেস মডিউল ব্যবহার করুন, যাতে মানটি অপরিবর্তিত "
            "থেকে যায়।",
        ),
    },
    "python-tls-verification-disabled": {
        "en": RuleStory(
            "The program makes a network connection but stops checking that the "
            "server is really the one it asked for.",
            "Anyone on the same network, or on the path between you and the "
            "server, can then pretend to be the server. They can read what is "
            "sent and change it, and the program will not notice.",
            "Leave the certificate check on. If a certificate is the problem, add "
            "that certificate to the machine's trusted store instead of turning "
            "the check off.",
        ),
        "bn": RuleStory(
            "প্রোগ্রামটি নেটওয়ার্ক সংযোগ করে, কিন্তু সার্ভারটি সত্যিই সেই সার্ভার কি না "
            "তা যাচাই করা বন্ধ করে দেয়।",
            "একই নেটওয়ার্কে বা আপনার ও সার্ভারের মাঝের পথে থাকা যে কেউ সার্ভারের ছদ্মবেশ "
            "ধরতে পারে। তারা যা পাঠানো হয় তা পড়তে ও বদলাতে পারে, আর প্রোগ্রাম টের "
            "পাবে না।",
            "সার্টিফিকেট যাচাই চালু রাখুন। সার্টিফিকেট নিয়ে সমস্যা হলে যাচাই বন্ধ না "
            "করে সেটি মেশিনের বিশ্বস্ত স্টোরে যোগ করুন।",
        ),
    },
    "python-hardcoded-signing-secret": {
        "en": RuleStory(
            "A key used to sign or encrypt data is written in the code. The "
            "program uses it to prove that a message really came from this app.",
            "Anyone who can read the code has the same key. They could make "
            "tokens or messages that look genuine, and the program would accept "
            "them.",
            "Read the key from the environment and make a new one, then stop "
            "using the old key. It is already in the project's history, so it "
            "must be treated as known to others.",
        ),
        "bn": RuleStory(
            "ডেটা স্বাক্ষর বা এনক্রিপ্ট করার একটি কী কোডে লেখা আছে। কোনো বার্তা সত্যিই "
            "এই অ্যাপ থেকে এসেছে কি না তা প্রমাণ করতে প্রোগ্রামটি এটি ব্যবহার করে।",
            "কোড যে পড়তে পারে তার কাছেও একই কী থাকে। সে এমন টোকেন বা বার্তা বানাতে "
            "পারে যা আসল দেখায়, আর প্রোগ্রাম তা মেনে নেবে।",
            "কী-টি এনভায়রনমেন্ট থেকে পড়ুন এবং নতুন কী নিন, তারপর পুরনো কী ব্যবহার "
            "বন্ধ করুন। এটি আগেই প্রজেক্টের হিস্ট্রিতে আছে, তাই ধরে নিতে হবে যে অন্যরা "
            "এটি জানে।",
        ),
    },
    "python-unsafe-html": {
        "en": RuleStory(
            "The program builds a web page by putting a value straight into the "
            "page text, without turning it into harmless text first.",
            "Someone who controls the value could add their own markup or script "
            "to the page. A visitor's browser would then run it as if it came from "
            "the site.",
            "Turn the value into plain text before it reaches the page, or render "
            "it through a template that does that for you by default.",
        ),
        "bn": RuleStory(
            "প্রোগ্রামটি একটি মান সরাসরি পেজের টেক্সটে বসিয়ে ওয়েব পেজ তৈরি করে, আগে "
            "সেটিকে নিরীহ টেক্সটে রূপান্তর না করে।",
            "মানটি যে নিয়ন্ত্রণ করে সে পেজে নিজের মার্কআপ বা স্ক্রিপ্ট যোগ করতে পারে। "
            "তখন দর্শকের ব্রাউজার সেটি সাইট থেকেই এসেছে ভেবে চালাবে।",
            "পেজে যাওয়ার আগে মানটিকে সাধারণ টেক্সটে রূপান্তর করুন, অথবা এমন টেমপ্লেট "
            "ব্যবহার করুন যা নিজে থেকেই তা করে।",
        ),
    },
    "python-open-cors": {
        "en": RuleStory(
            "The web service allows requests from every website, not just the one "
            "it belongs to.",
            "Any page a visitor opens could then ask this service for data from "
            "inside their browser, using the visitor's own login, and read the "
            "answer.",
            "List the exact sites that need access instead of allowing all of "
            "them. If the service is only meant for one site, name that site.",
        ),
        "bn": RuleStory(
            "ওয়েব সার্ভিসটি সব ওয়েবসাইট থেকে অনুরোধ গ্রহণ করে, শুধু নিজের সাইট থেকে "
            "নয়।",
            "দর্শক যে পেজই খুলুক না কেন, সেটি দর্শকের ব্রাউজার থেকে দর্শকের নিজের "
            "লগইন ব্যবহার করে এই সার্ভিসে তথ্য চাইতে পারে এবং উত্তর পড়তে পারে।",
            "সব সাইট অনুমোদন না করে যে সাইটগুলোর অ্যাক্সেস প্রয়োজন সেগুলোর নাম লিখুন। "
            "সার্ভিসটি শুধু একটি সাইটের জন্য হলে সেই সাইটের নাম দিন।",
        ),
    },
    # --- Risky code, JavaScript and TypeScript -----------------------------
    "js-sql-string-building": {
        "en": RuleStory(
            "A database statement is made by joining pieces of text together, and "
            "one piece comes from outside the program.",
            "The value that is joined in can end the statement and start a new "
            "one. Someone could then read rows they should not see, change them, "
            "or delete them.",
            "Use a parameterised query: write the statement with a placeholder and "
            "hand the value to the database driver as a separate argument, so the "
            "value is only ever data.",
        ),
        "bn": RuleStory(
            "একটি ডাটাবেস স্টেটমেন্ট কয়েকটি টেক্সট জোড়া দিয়ে তৈরি করা হচ্ছে, আর "
            "একটি অংশ প্রোগ্রামের বাইরে থেকে আসে।",
            "যে মানটি জোড়া দেওয়া হয় সেটি স্টেটমেন্ট শেষ করে নতুন আরেকটি শুরু করতে "
            "পারে। তখন কেউ এমন সারি পড়তে, বদলাতে বা মুছতে পারে যা দেখার কথা নয়।",
            "প্যারামিটারযুক্ত কুয়েরি ব্যবহার করুন: স্টেটমেন্টে একটি স্থানধারক রাখুন "
            "এবং মানটি ডাটাবেস ড্রাইভারকে আলাদা আর্গুমেন্ট হিসেবে দিন, যাতে মানটি "
            "শুধুই ডেটা থাকে।",
        ),
    },
    "js-eval-and-function-constructor": {
        "en": RuleStory(
            "The page takes a piece of text and runs it as JavaScript code.",
            "Whoever controls that text controls the page. It could read what the "
            "visitor is looking at, act as the visitor, or send data out.",
            "Do not run the text. Read it as data instead: for a number, convert "
            "it; for a list or an object, use the JSON reader.",
        ),
        "bn": RuleStory(
            "পেজটি একটি টেক্সট নিয়ে সেটিকে JavaScript কোড হিসেবে চালায়।",
            "ওই টেক্সট যে নিয়ন্ত্রণ করে সে পেজটিই নিয়ন্ত্রণ করে। সে দর্শক কী দেখছে তা "
            "পড়তে, দর্শকের পরিচয়ে কাজ করতে, বা তথ্য বাইরে পাঠাতে পারে।",
            "টেক্সটটি চালাবেন না। সেটিকে ডেটা হিসেবে পড়ুন: সংখ্যা হলে রূপান্তর করুন; "
            "তালিকা বা অবজেক্ট হলে JSON রিডার ব্যবহার করুন।",
        ),
    },
    "js-shell-command": {
        "en": RuleStory(
            "The program starts another program by handing one line of text to the "
            "shell, and part of that line comes from outside.",
            "The shell treats some characters as instructions. Someone who "
            "controls the value could add their own command, and the shell would "
            "run it with the rights of your program.",
            "Use the variant that takes the program and its arguments separately, "
            "as a list, so the shell never reads the value as a command.",
        ),
        "bn": RuleStory(
            "প্রোগ্রামটি এক লাইন টেক্সট শেলকে দিয়ে আরেকটি প্রোগ্রাম চালু করে, আর সেই "
            "লাইনের একটি অংশ বাইরে থেকে আসে।",
            "শেল কিছু অক্ষরকে নির্দেশ হিসেবে ধরে। মানটি যে নিয়ন্ত্রণ করে সে নিজের "
            "কমান্ড যোগ করতে পারে, আর শেল সেটি আপনার প্রোগ্রামের অধিকারে চালাবে।",
            "প্রোগ্রাম ও তার আর্গুমেন্ট আলাদাভাবে তালিকা হিসেবে নেয় এমন রূপ ব্যবহার করুন, "
            "যাতে শেল মানটিকে কমান্ড হিসেবে না পড়ে।",
        ),
    },
    "js-tls-verification-disabled": {
        "en": RuleStory(
            "The program makes a network connection but stops checking that the "
            "server is really the one it asked for.",
            "Anyone on the same network, or on the path between you and the "
            "server, can then pretend to be the server. They can read what is "
            "sent and change it, and the program will not notice.",
            "Leave the certificate check on and remove any setting that switches "
            "it off. If a certificate is the problem, add it to the machine's "
            "trusted store instead.",
        ),
        "bn": RuleStory(
            "প্রোগ্রামটি নেটওয়ার্ক সংযোগ করে, কিন্তু সার্ভারটি সত্যিই সেই সার্ভার কি না "
            "তা যাচাই করা বন্ধ করে দেয়।",
            "একই নেটওয়ার্কে বা আপনার ও সার্ভারের মাঝের পথে থাকা যে কেউ সার্ভারের ছদ্মবেশ "
            "ধরতে পারে। তারা যা পাঠানো হয় তা পড়তে ও বদলাতে পারে, আর প্রোগ্রাম টের "
            "পাবে না।",
            "সার্টিফিকেট যাচাই চালু রাখুন এবং এটি বন্ধ করে এমন সেটিং সরিয়ে দিন। "
            "সার্টিফিকেট নিয়ে সমস্যা হলে সেটি মেশিনের বিশ্বস্ত স্টোরে যোগ করুন।",
        ),
    },
    "js-hardcoded-signing-secret": {
        "en": RuleStory(
            "A key used to sign or encrypt data is written in the code. The "
            "program uses it to prove that a message really came from this app.",
            "Anyone who can read the code has the same key. They could make "
            "tokens or messages that look genuine, and the program would accept "
            "them.",
            "Read the key from the environment and make a new one, then stop "
            "using the old key. It is already in the project's history, so it "
            "must be treated as known to others.",
        ),
        "bn": RuleStory(
            "ডেটা স্বাক্ষর বা এনক্রিপ্ট করার একটি কী কোডে লেখা আছে। কোনো বার্তা সত্যিই "
            "এই অ্যাপ থেকে এসেছে কি না তা প্রমাণ করতে প্রোগ্রামটি এটি ব্যবহার করে।",
            "কোড যে পড়তে পারে তার কাছেও একই কী থাকে। সে এমন টোকেন বা বার্তা বানাতে "
            "পারে যা আসল দেখায়, আর প্রোগ্রাম তা মেনে নেবে।",
            "কী-টি এনভায়রনমেন্ট থেকে পড়ুন এবং নতুন কী নিন, তারপর পুরনো কী ব্যবহার "
            "বন্ধ করুন। এটি আগেই প্রজেক্টের হিস্ট্রিতে আছে, তাই ধরে নিতে হবে যে অন্যরা "
            "এটি জানে।",
        ),
    },
    "js-unsafe-html": {
        "en": RuleStory(
            "The page puts a value straight into its own markup, without turning "
            "it into harmless text first.",
            "Someone who controls the value could add their own markup or script "
            "to the page. A visitor's browser would then run it as if it came from "
            "the site.",
            "Set the value as plain text instead of as markup, or turn it into "
            "plain text before it is set.",
        ),
        "bn": RuleStory(
            "পেজটি একটি মান সরাসরি নিজের মার্কআপে বসায়, আগে সেটিকে নিরীহ টেক্সটে রূপান্তর "
            "না করে।",
            "মানটি যে নিয়ন্ত্রণ করে সে পেজে নিজের মার্কআপ বা স্ক্রিপ্ট যোগ করতে পারে। "
            "তখন দর্শকের ব্রাউজার সেটি সাইট থেকেই এসেছে ভেবে চালাবে।",
            "মার্কআপ হিসেবে না বসিয়ে মানটি সাধারণ টেক্সট হিসেবে বসান, অথবা বসানোর আগে "
            "সেটিকে সাধারণ টেক্সটে রূপান্তর করুন।",
        ),
    },
    "js-open-cors": {
        "en": RuleStory(
            "The web service allows requests from every website, not just the one "
            "it belongs to.",
            "Any page a visitor opens could then ask this service for data from "
            "inside their browser, using the visitor's own login, and read the "
            "answer.",
            "List the exact site that needs access instead of allowing all of "
            "them.",
        ),
        "bn": RuleStory(
            "ওয়েব সার্ভিসটি সব ওয়েবসাইট থেকে অনুরোধ গ্রহণ করে, শুধু নিজের সাইট থেকে "
            "নয়।",
            "দর্শক যে পেজই খুলুক না কেন, সেটি দর্শকের ব্রাউজার থেকে দর্শকের নিজের "
            "লগইন ব্যবহার করে এই সার্ভিসে তথ্য চাইতে পারে এবং উত্তর পড়তে পারে।",
            "সব সাইট অনুমোদন না করে যে সাইটটির অ্যাক্সেস প্রয়োজন তার নাম লিখুন।",
        ),
    },
}

FALLBACK_STORY: dict[str, RuleStory] = {
    "en": RuleStory(
        "ShipSafe's rules flagged this line, but ShipSafe has no written story "
        "for this rule yet.",
        "ShipSafe cannot say what an attacker could do with it, so treat it as "
        "something to read carefully rather than something already understood.",
        "Read the line and the rule name, then change the code so the rule no "
        "longer matches. Ask a reviewer who knows this area if you are unsure.",
    ),
    "bn": RuleStory(
        "ShipSafe-এর রুল এই লাইনটি চিহ্নিত করেছে, কিন্তু এই রুলের জন্য এখনো লিখিত "
        "গল্প নেই।",
        "এটি দিয়ে আক্রমণকারী কী করতে পারে তা ShipSafe বলতে পারে না, তাই এটিকে বোঝা "
        "হয়ে গেছে এমন কিছু না ভেবে মনোযোগ দিয়ে পড়ার মতো কিছু ধরুন।",
        "লাইনটি ও রুলের নাম পড়ুন, তারপর কোড এমনভাবে বদলান যেন রুলটি আর না মেলে। "
        "নিশ্চিত না হলে এই বিষয়ে জানেন এমন রিভিউয়ারকে জিজ্ঞাসা করুন।",
    ),
}


def normalise_language(language: str | None) -> str:
    """Return a supported language code, defaulting to English."""
    if language in LANGUAGES:
        return language
    return DEFAULT_LANGUAGE


def rule_story(rule: str, language: str = DEFAULT_LANGUAGE) -> RuleStory:
    """ShipSafe's own plain story for a rule, in the requested language."""
    entry = RULE_STORY.get(rule)
    if entry is None:
        return FALLBACK_STORY[normalise_language(language)]
    return entry[normalise_language(language)]


def known_rules() -> tuple[str, ...]:
    return tuple(sorted(RULE_STORY))


__all__ = [
    "DEFAULT_LANGUAGE",
    "FALLBACK_STORY",
    "LANGUAGES",
    "MAX_STORY_FIELD_CHARS",
    "RULE_STORY",
    "RuleStory",
    "known_rules",
    "normalise_language",
    "rule_story",
]
