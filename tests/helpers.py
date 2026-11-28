from __future__ import annotations

import math
import random
import string
from collections import Counter

_BASE32 = string.ascii_uppercase + "234567"
_ALNUM = string.ascii_letters + string.digits


def _pick(alphabet: str, n: int) -> str:
    return "".join(random.SystemRandom().choice(alphabet) for _ in range(n))


def fake_aws() -> str:
    while True:  # gitleaks needs base32 body with enough entropy
        body = _pick(_BASE32, 16)
        if len(set(body)) >= 11:
            return "aws_access_key_id = " + "AK" + "IA" + body


def fake_github_token() -> str:
    return "token = " + "gh" + "p_" + _pick(_ALNUM, 36)


def fake_db_url() -> str:
    return "DATABASE_URL=postgres" + "://app_user:" + _pick(_ALNUM, 14) + "@db.internal.example.org:5432/appdb"


def _entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def fake_generic_key() -> str:
    # gitleaks generic-api-key drops matches whose body contains any of its
    # dictionary stopwords (case-insensitive substrings such as "lazy", "vpn",
    # "md5"). Alternating letter/digit keeps letters from ever being adjacent,
    # so no stopword can form; resample until entropy clears the 3.5 threshold
    # with margin.
    while True:
        body = "".join(
            _pick(string.ascii_letters, 1) + _pick(string.digits, 1) for _ in range(16)
        )
        if _entropy(body) >= 4.0:
            return 'api_key = "' + body + '"'
