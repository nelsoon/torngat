#!/usr/bin/env python3
"""Makes a file of ML-DSA token vectors, signed by the openssl program (3.5 or later) and not by
the code under test. As make-vectors.py: the keys are made for the run and thrown away, and a new
vector goes into a new file.

Usage: make-ml-dsa-vectors.py NEW_FILE
"""

import base64
import json
import subprocess
import sys
import tempfile

NOW = 1_800_000_000
ISSUER = "https://login.example.com/acme"
PUBLIC = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
CLAIMS = {"iss": ISSUER, "aud": "torngat", "sub": "alice-1", "iat": NOW - 60, "exp": NOW + 600,
          "groups": ["dev", "ops"]}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, stdout=subprocess.PIPE).stdout


class Key:
    def __init__(self, directory, name, alg):
        self.alg, self.kid = alg, name
        self.file, self.message = f"{directory}/{name}.pem", f"{directory}/message"
        openssl("genpkey", "-algorithm", alg, "-out", self.file)

    def jwk(self, **changed):
        # The raw key is the end of the DER form.
        der = openssl("pkey", "-in", self.file, "-pubout", "-outform", "DER")
        jwk = {"kty": "AKP", "kid": self.kid, "alg": self.alg, "pub": b64(der[-PUBLIC[self.alg]:])}
        return {k: v for k, v in {**jwk, **changed}.items() if v is not None}

    def token(self, *options, **header):
        header = {"alg": self.alg, "typ": "JWT", "kid": self.kid, **header}
        signed = ".".join(b64(json.dumps(x, separators=(",", ":")).encode()) for x in (header, CLAIMS))
        with open(self.message, "w") as message:
            message.write(signed)
        signature = openssl("pkeyutl", "-sign", "-rawin", "-in", self.message, "-inkey", self.file, *options)
        return f"{signed}.{b64(signature)}"


with tempfile.TemporaryDirectory() as directory, open(sys.argv[1], "x") as out:
    keys = [Key(directory, f"key-{alg[-2:]}", alg) for alg in PUBLIC]
    small, middle, _ = keys
    other = Key(directory, "other", "ML-DSA-44")
    jwks = [key.jwk() for key in keys] + [small.jwk(kid="no-alg", alg=None)]
    vectors = [[key.alg, key.token(), "ok"] for key in keys] + [
        ["another key, the same kid", other.token(kid=small.kid), "Signature"],
        ["ML-DSA-65 with a key of ML-DSA-44", middle.token(kid=small.kid), "KeyAlgorithm"],
        ["ML-DSA-44 that says ML-DSA-65", small.token(alg="ML-DSA-65"), "Signature"],
        ["a key without alg", small.token(kid="no-alg"), "UnknownKey"],
        ["signed with a context string", small.token("-pkeyopt", "context-string:JWT"), "Signature"],
    ]
    lines = ",\n".join(json.dumps(v) for v in vectors)
    out.write(f'{{"now": {NOW},\n"issuer": "{ISSUER}",\n"jwks": {json.dumps({"keys": jwks})},\n"vectors": [\n{lines}\n]}}\n')
