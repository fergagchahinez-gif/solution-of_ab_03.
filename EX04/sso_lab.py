"""
Exercise 04 - SSO and Identity Federation (educational simulation)
Part B: Local SSO (IdP + two Service Providers)
Part C: Identity federation (University A IdP -> University B SP)

SECURITY NOTE: simplified simulation only. Real deployments need SAML 2.0 /
OpenID Connect, TLS, asymmetric signatures (RS256/ES256), key management,
replay protection, session protection and organisational trust configuration.
"""
import base64
import hashlib
import hmac
import json
import secrets
import time

# ----------------------------------------------------------------------------
# Shared helpers: compact signed token  =  base64url(payload) . base64url(HMAC)
# ----------------------------------------------------------------------------
def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(payload: dict, key: bytes) -> str:
    body = b64e(json.dumps(payload, sort_keys=True).encode())
    sig = b64e(hmac.new(key, body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def peek(token: str):
    """Decode the payload WITHOUT trusting it (used only to find the issuer)."""
    try:
        return json.loads(b64d(token.split(".")[0]))
    except Exception:
        return None


def open_signed(token, key: bytes):
    """Return (payload, error). error is None when the signature is valid."""
    if not token:
        return None, "MISSING_TOKEN"
    try:
        body, sig = token.split(".")
        expected = b64e(hmac.new(key, body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None, "INVALID_SIGNATURE"
        return json.loads(b64d(body)), None
    except Exception:
        return None, "MALFORMED_TOKEN"


def show(label, ok, message):
    print(f"  [{'ACCESS GRANTED' if ok else 'ACCESS DENIED '}] {label:<38} -> {message}")


# ----------------------------------------------------------------------------
# PART B - Local SSO
# ----------------------------------------------------------------------------
class IdentityProvider:
    """University IdP: the ONLY component that sees the password."""

    def __init__(self, issuer: str, key: bytes, ttl: int = 600):
        self.issuer, self.key, self.ttl = issuer, key, ttl
        self._users = {}

    def register(self, username: str, password: str):
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
        self._users[username] = (salt, digest)

    def authenticate(self, username: str, password: str, now: float = None):
        """B.1 verify credentials  +  B.2 create session token."""
        now = time.time() if now is None else now
        record = self._users.get(username)
        if record is None:
            return None  # same generic failure for unknown user / wrong password
        salt, digest = record
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
        if not hmac.compare_digest(candidate, digest):
            return None
        payload = {
            "sub": username,
            "iss": self.issuer,
            "aud": ["moodle", "library", "sis"],  # services this SSO session covers
            "iat": int(now),
            "exp": int(now) + self.ttl,
            "jti": secrets.token_hex(8),
        }
        return sign(payload, self.key)


class ServiceProvider:
    """B.3 SP: never sees the password, only verifies the IdP token."""

    def __init__(self, name: str, idp_key: bytes, trusted_issuer: str):
        self.name, self._key, self._issuer = name, idp_key, trusted_issuer

    def access(self, token, now: float = None):
        now = time.time() if now is None else now
        claims, err = open_signed(token, self._key)
        if err:
            return False, err
        if claims.get("iss") != self._issuer:
            return False, "UNTRUSTED_ISSUER"
        if self.name not in claims.get("aud", []):
            return False, "WRONG_AUDIENCE"
        if now >= claims.get("exp", 0):
            return False, "TOKEN_EXPIRED"
        return True, f"Welcome {claims['sub']} to {self.name}"


def part_b():
    print("=" * 72)
    print("PART B - LOCAL SSO SIMULATION")
    print("=" * 72)
    idp_key = secrets.token_bytes(32)
    idp = IdentityProvider("https://idp.univ-a.example", idp_key, ttl=600)
    idp.register("student01", "S3cure#Pass")
    moodle = ServiceProvider("moodle", idp_key, idp.issuer)
    library = ServiceProvider("library", idp_key, idp.issuer)

    t0 = 1_800_000_000  # fixed clock so the demo is reproducible

    print("\n[1] Failed login (wrong password):")
    print("   token =", idp.authenticate("student01", "wrong", now=t0))

    print("\n[2] One successful authentication at the IdP:")
    token = idp.authenticate("student01", "S3cure#Pass", now=t0)
    print("   token issued:", token[:40] + "...")
    print("   payload     :", peek(token))

    print("\n[3] Same token used on both services (no new password prompt):")
    for sp in (moodle, library):
        show(sp.name, *sp.access(token, now=t0 + 60))

    print("\n[4] Negative tests:")
    show("missing token (Moodle)", *moodle.access(None, now=t0 + 60))
    show("random string (Library)", *library.access("abc.def", now=t0 + 60))
    body, sig = token.split(".")
    tampered_payload = json.loads(b64d(body))
    tampered_payload["sub"] = "admin"
    forged = b64e(json.dumps(tampered_payload, sort_keys=True).encode()) + "." + sig
    show("tampered payload (Moodle)", *moodle.access(forged, now=t0 + 60))
    show("token signed by another key", *moodle.access(
        sign(peek(token), secrets.token_bytes(32)), now=t0 + 60))
    show("expired token (Moodle, +11 min)", *moodle.access(token, now=t0 + 660))
    show("expired token (Library, +11 min)", *library.access(token, now=t0 + 660))

    print("\n[5] After expiry the user must re-authenticate at the IdP:")
    new_token = idp.authenticate("student01", "S3cure#Pass", now=t0 + 700)
    show("Moodle with new token", *moodle.access(new_token, now=t0 + 710))


# ----------------------------------------------------------------------------
# PART C - Identity federation
# ----------------------------------------------------------------------------
class HomeIdP:
    """University A (home organisation) issues assertions for external SPs."""

    def __init__(self, issuer: str, key: bytes):
        self.issuer, self.key = issuer, key

    def issue_assertion(self, user_id: str, audience: str, now: float, validity=300):
        return sign({
            "sub": user_id,
            "iss": self.issuer,
            "aud": audience,
            "iat": int(now),
            "exp": int(now) + validity,
        }, self.key)


class ExternalSP:
    """University B service. Federation trust = {issuer: verification key}."""

    def __init__(self, entity_id: str, trust_store: dict):
        self.entity_id, self.trust = entity_id, trust_store

    def accept(self, assertion: str, now: float):
        claims = peek(assertion)
        if not claims:
            return False, "MALFORMED_ASSERTION"
        key = self.trust.get(claims.get("iss"))
        if key is None:                                  # 1) issuer trusted?
            return False, "UNTRUSTED_ISSUER"
        _, err = open_signed(assertion, key)             #    integrity / origin
        if err:
            return False, err
        if claims.get("aud") != self.entity_id:          # 2) audience matches?
            return False, "WRONG_AUDIENCE"
        if now >= claims.get("exp", 0):                  # 3) still valid?
            return False, "ASSERTION_EXPIRED"
        return True, f"User {claims['sub']}@{claims['iss']} granted access to {self.entity_id}"


def part_c():
    print("\n" + "=" * 72)
    print("PART C - IDENTITY FEDERATION (University A -> University B)")
    print("=" * 72)
    key_a = secrets.token_bytes(32)
    idp_a = HomeIdP("https://idp.univ-a.example", key_a)
    sp_b = ExternalSP("https://research-portal.univ-b.example",
                      trust_store={idp_a.issuer: key_a})  # agreed federation trust
    rogue = HomeIdP("https://idp.unknown.example", secrets.token_bytes(32))
    spoof = HomeIdP("https://idp.univ-a.example", secrets.token_bytes(32))  # claims to be A

    t0 = 1_800_000_000
    aud = sp_b.entity_id

    print("\nHome IdP   :", idp_a.issuer)
    print("External SP:", sp_b.entity_id)

    ok = idp_a.issue_assertion("student01", aud, t0)
    print("\nAssertion payload:", peek(ok))

    print("\nTests:")
    show("valid assertion", *sp_b.accept(ok, now=t0 + 30))
    show("unknown issuer", *sp_b.accept(
        rogue.issue_assertion("student01", aud, t0), now=t0 + 30))
    show("spoofed issuer (wrong key)", *sp_b.accept(
        spoof.issue_assertion("student01", aud, t0), now=t0 + 30))
    show("incorrect audience", *sp_b.accept(
        idp_a.issue_assertion("student01", "https://other-service.univ-b.example", t0),
        now=t0 + 30))
    show("expired assertion (+10 min)", *sp_b.accept(ok, now=t0 + 600))
    body, sig = ok.split(".")
    p = json.loads(b64d(body)); p["sub"] = "professor"
    show("tampered assertion", *sp_b.accept(
        b64e(json.dumps(p, sort_keys=True).encode()) + "." + sig, now=t0 + 30))


if __name__ == "__main__":
    part_b()
    part_c()
