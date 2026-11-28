#!/usr/bin/env python3
"""Detection eval: gitleaks (gitleaks-guard config) vs ggshield.

All fixtures are generated at runtime from random data and written to a
throwaway directory. ggshield sends scanned content to GitGuardian, so ONLY
synthetic fixtures are ever scanned. No credentials are read or stored here.

Usage: compare.py WORKDIR OUT_JSON [--no-ggshield] [--positives N]
"""
from __future__ import annotations

import base64
import json
import os
import random
import shutil
import string
import subprocess
import sys
import time
import uuid
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from tests import helpers as H  # noqa: E402
from guardlib.scan import scan_text  # noqa: E402
from guardlib.settings import Settings  # noqa: E402

R = random.SystemRandom()
ALNUM = string.ascii_letters + string.digits


def pick(alpha, n):
    return "".join(R.choice(alpha) for _ in range(n))


def b64url(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def fake_stripe():
    return "STRIPE_SECRET_KEY=" + "sk_" + "live_" + pick(ALNUM, 24)


def fake_slack():
    return "SLACK_BOT_TOKEN=" + "xo" + "xb-" + pick(string.digits, 11) + "-" + pick(string.digits, 12) + "-" + pick(ALNUM, 24)


def fake_pem():
    body = base64.b64encode(os.urandom(1190)).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END " + "RSA PRIVATE KEY-----"


def fake_jwt():
    h = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64url(json.dumps({"sub": pick(string.digits, 10), "name": "Test User", "iat": 1700000000}).encode())
    return "Authorization: Bearer " + h + "." + p + "." + b64url(os.urandom(32))


def fake_google():
    return "GOOGLE_API_KEY=" + "AI" + "za" + pick(ALNUM + "_-", 35)


def fake_password():
    return 'password = "' + pick(ALNUM + "!#%^*", 16) + '"'


def fake_npm():
    return "//registry.npmjs.org/:_authToken=" + "np" + "m_" + pick(ALNUM, 36)


def fake_sendgrid():
    return "SENDGRID_API_KEY=" + "S" + "G." + pick(ALNUM + "_-", 22) + "." + pick(ALNUM + "_-", 43)


CATEGORIES = {
    "aws_access_key": H.fake_aws,
    "github_pat": H.fake_github_token,
    "db_url_password": H.fake_db_url,
    "generic_api_key": H.fake_generic_key,
    "stripe_live_shape": fake_stripe,
    "slack_bot_shape": fake_slack,
    "private_key_pem": fake_pem,
    "jwt_shape": fake_jwt,
    "google_api_key_shape": fake_google,
    "generic_password": fake_password,
    "npm_token_shape": fake_npm,
    "sendgrid_shape": fake_sendgrid,
}


def negatives():
    u = lambda: str(uuid.uuid4())
    return [
        'api_key = "your-api-key-here"',
        "password = changeme",
        'SECRET_KEY="<replace-me>"',
        "AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
        "aws_secret_access_key = <your-secret-access-key>",
        "DATABASE_URL=postgres://user:password@localhost:5432/db",
        "See https://example.com/docs/api?ref=readme for details",
        "curl https://api.example.org/v1/items -H 'Accept: application/json'",
        "request_id: " + u(),
        "trace=" + u() + " span=" + u(),
        "sha256: " + hashlib.sha256(os.urandom(16)).hexdigest(),
        "commit " + hashlib.sha1(os.urandom(16)).hexdigest(),
        "md5=" + hashlib.md5(os.urandom(16)).hexdigest(),
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor.",
        "The quick brown fox jumps over the lazy dog. Pack my box with five dozen liquor jugs.",
        "token = process.env.GITHUB_TOKEN",
        'const apiKey = getenv("API_KEY");',
        "export STRIPE_KEY=sk_test_xxxxxxxxxxxxxxxxxxxxxxxx",
        "Authorization: Bearer <token>",
        "build_hash=" + b64url(os.urandom(24)) + " # asset fingerprint",
        "color: #1a2b3c; font-family: Inter, sans-serif;",
        "git@github.com:example/repo.git",
    ]


def build(work, n_pos):
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    items = []  # (name, category, label, text)
    for cat, gen in CATEGORIES.items():
        for i in range(n_pos):
            items.append(("pos_%s_%d.txt" % (cat, i), cat, "pos", gen() + "\n"))
    for i, t in enumerate(negatives()):
        items.append(("neg_%02d.txt" % i, "negatives", "neg", t + "\n"))
    for name, _, _, text in items:
        with open(os.path.join(work, name), "w") as fh:
            fh.write(text)
    return items


def run_gitleaks(items):
    s = Settings()
    hits, per = {}, []
    t_all = time.perf_counter()
    for name, _, _, text in items:
        t = time.perf_counter()
        f = scan_text(text, s)
        per.append(time.perf_counter() - t)
        hits[name] = sorted({x.rule_id for x in f})
    return hits, {"total_s": time.perf_counter() - t_all, "mean_per_scan_s": sum(per) / len(per), "scans": len(per)}


def run_ggshield(work):
    cmd = ["ggshield", "secret", "scan", "path", "-r", "--json", "--yes", work]
    t = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=work)
    dt = time.perf_counter() - t
    meta = {"total_s": dt, "returncode": p.returncode, "invocations": 1}
    try:
        data = json.loads(p.stdout)
    except ValueError:
        meta["error"] = (p.stderr or p.stdout)[:400]
        return None, meta
    hits = {}
    for ent in data.get("entities_with_incidents", []):
        hits[os.path.basename(ent["filename"])] = sorted({i.get("type", "?") for i in ent.get("incidents", [])})
    return hits, meta


def summarize(items, hits):
    out = {}
    for name, cat, label, _ in items:
        c = out.setdefault(cat, {"n": 0, "detected": 0, "types": {}})
        c["n"] += 1
        found = hits.get(name, [])
        if found:
            c["detected"] += 1
            for r in found:
                c["types"][r] = c["types"].get(r, 0) + 1
    return out


def main():
    args = sys.argv[1:]
    work, outp = args[0], args[1]
    npos = int(args[args.index("--positives") + 1]) if "--positives" in args else 5
    items = build(work, npos)
    res = {"date": time.strftime("%Y-%m-%d"), "positives_per_category": npos,
           "gitleaks_version": subprocess.run(["gitleaks", "version"], capture_output=True, text=True).stdout.strip(),
           "ggshield_version": subprocess.run(["ggshield", "--version"], capture_output=True, text=True).stdout.strip()}
    gh, gmeta = run_gitleaks(items)
    res["gitleaks"] = {"meta": gmeta, "summary": summarize(items, gh)}
    if "--no-ggshield" not in args:
        sh, smeta = run_ggshield(work + "/")
        res["ggshield"] = {"meta": smeta, "summary": summarize(items, sh) if sh is not None else None}
    with open(outp, "w") as fh:
        json.dump(res, fh, indent=2)
    print(json.dumps(res, indent=1)[:6000])


if __name__ == "__main__":
    main()
