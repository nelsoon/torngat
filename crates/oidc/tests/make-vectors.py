#!/usr/bin/env python3
"""Makes a file of token vectors, signed by python3-cryptography and not by the code under test.

Usage: make-vectors.py NEW_FILE. The private keys are made for the run and thrown away, so a run
never makes the same file twice: a file under vectors-add-only/ is never made again, a new vector
goes into a new file. Each vector is [what it is, the token, the refusal's name or "ok"].
"""

import base64
import json
import sys

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

NOW = 1_800_000_000
ISSUER = "https://login.example.com/acme"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def number(n):
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


EC, OTHER_EC = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
RSA = rsa.generate_private_key(65537, 2048)


def ec_jwk(key, kid):
    p = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
            "x": b64(p.x.to_bytes(32, "big")), "y": b64(p.y.to_bytes(32, "big"))}


def rsa_jwk(key, kid):
    p = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "use": "sig", "n": number(p.n), "e": number(p.e)}


def es256(data, key=EC):
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def rs256(data):
    return RSA.sign(data, padding.PKCS1v15(), hashes.SHA256())


def hs256(secret):
    def sign(data):
        mac = hmac.HMAC(secret, hashes.SHA256())
        mac.update(data)
        return mac.finalize()
    return sign


def token(header, claims, sign=es256):
    text = [x if isinstance(x, str) else json.dumps(x, separators=(",", ":")) for x in (header, claims)]
    signed = ".".join(b64(x.encode()) for x in text)
    return signed + "." + b64(sign(signed.encode()))


HEADER = {"alg": "ES256", "typ": "JWT", "kid": "ec-1"}
RSA_HEADER = {"alg": "RS256", "typ": "JWT", "kid": "rsa-1"}
CLAIMS = {"iss": ISSUER, "aud": "torngat", "sub": "alice-1", "iat": NOW - 60, "exp": NOW + 600,
          "groups": ["dev", "ops"], "email": "alice@example.com"}


def claims(**changed):
    return {k: v for k, v in {**CLAIMS, **changed}.items() if v is not None}


def header(base=HEADER, **changed):
    return {k: v for k, v in {**base, **changed}.items() if v is not None}


PEM = RSA.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
UNIT = {**rsa_jwk(RSA, "unit"), "e": "AQ"}


def unit(data):
    """What anyone can make for a key of exponent 1: the padded digest itself."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    info = bytes.fromhex("3031300d060960864801650304020105000420") + digest.finalize()
    return b"\x00\x01" + b"\xff" * (256 - 3 - len(info)) + b"\x00" + info


VECTORS = [
    ["ES256", token(HEADER, CLAIMS), "ok"],
    ["RS256", token(RSA_HEADER, CLAIMS, rs256), "ok"],
    ["no typ, a list of audiences with azp", token(header(typ=None), claims(aud=["x", "torngat"], azp="torngat")), "ok"],
    ["alg none, no signature", token(header(alg="none"), CLAIMS, lambda _: b""), "NotAToken"],
    ["alg none, a signature", token(header(alg="none"), CLAIMS), "Algorithm"],
    ["HS256, the RSA key's PEM as the secret", token(header(RSA_HEADER, alg="HS256"), CLAIMS, hs256(PEM)), "Algorithm"],
    ["RS384", token(header(RSA_HEADER, alg="RS384"), CLAIMS, rs256), "Algorithm"],
    ["RS256 named for the EC key", token(header(alg="RS256"), CLAIMS), "KeyAlgorithm"],
    ["another provider's key, the same kid", token(HEADER, CLAIMS, lambda d: es256(d, OTHER_EC)), "Signature"],
    ["a signature in DER", token(HEADER, CLAIMS, lambda d: EC.sign(d, ec.ECDSA(hashes.SHA256()))), "Signature"],
    ["a signature of zeros", token(HEADER, CLAIMS, lambda _: bytes(64)), "Signature"],
    ["a key of exponent 1", token(header(RSA_HEADER, kid="unit"), CLAIMS, unit), "UnknownKey"],
    ["its own key in the header", token(header(kid="mine", jwk=ec_jwk(OTHER_EC, "mine")), CLAIMS, lambda d: es256(d, OTHER_EC)), "UnknownKey"],
    ["no kid", token(header(kid=None), CLAIMS), "NoKeyId"],
    ["crit", token(header(crit=["exp"]), CLAIMS), "CriticalHeader"],
    ["an access token (RFC 9068)", token(header(typ="at+jwt"), CLAIMS), "TokenType"],
    ["an access token (Keycloak)", token(HEADER, claims(typ="Bearer")), "TokenType"],
    ["a logout token", token(HEADER, claims(events={"http://schemas.openid.net/event/backchannel-logout": {}})), "LogoutToken"],
    ["a claim twice", token(HEADER, '{"sub":"mallory",' + json.dumps(CLAIMS)[1:]), "NameTwice"],
    ["another issuer", token(HEADER, claims(iss=ISSUER + "/")), "Issuer"],
    ["another audience", token(HEADER, claims(aud="wiki")), "Audience"],
    ["two audiences, no azp", token(HEADER, claims(aud=["torngat", "wiki"])), "AuthorizedParty"],
    ["another azp", token(HEADER, claims(azp="wiki")), "AuthorizedParty"],
    ["no exp", token(HEADER, claims(exp=None)), "BadTimes"],
    ["no iat", token(HEADER, claims(iat=None)), "BadTimes"],
    ["expired", token(HEADER, claims(exp=NOW - 90)), "TokenExpired"],
    ["from the future", token(HEADER, claims(iat=NOW + 90)), "TokenFromTheFuture"],
    ["not yet valid", token(HEADER, claims(nbf=NOW + 90)), "TokenFromTheFuture"],
    ["too old", token(HEADER, claims(iat=NOW - 3660)), "TokenTooOld"],
    ["no subject", token(HEADER, claims(sub=None)), "NoSubject"],
    ["groups in one string", token(HEADER, claims(groups="dev,ops")), "BadGroups"],
    ["257 groups", token(HEADER, claims(groups=[str(n) for n in range(257)])), "TooManyGroups"],
    ["groups elsewhere", token(HEADER, claims(groups=None, _claim_names={"groups": "src1"}, _claim_sources={"src1": {"endpoint": "https://graph.example.com/x"}})), "GroupsNotInToken"],
    ["hasgroups", token(HEADER, claims(groups=None, hasgroups=True)), "GroupsNotInToken"],
]

with open(sys.argv[1], "x") as out:
    keys = {"keys": [ec_jwk(EC, "ec-1"), rsa_jwk(RSA, "rsa-1"), UNIT]}
    lines = ",\n".join(json.dumps(v) for v in VECTORS)
    out.write(f'{{"now": {NOW},\n"issuer": "{ISSUER}",\n"jwks": {json.dumps(keys)},\n"vectors": [\n{lines}\n]}}\n')
