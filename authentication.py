"""
Exercise 02 - Authentication Methods (educational simulation)
Part A: password hashing (PBKDF2-HMAC-SHA256 + salt)
Part B: simplified one-time password (NOT a real TOTP/HOTP)
Part C: multi-factor authentication (password + OTP)
Run:  python3 authentication.py          (scripted demo)
      python3 authentication.py --live   (type the OTP yourself)
"""
import hashlib
import hmac
import secrets
import sys
import time

ITERATIONS = 600_000   # OWASP-recommended order of magnitude for PBKDF2-HMAC-SHA256
OTP_TTL = 120          # seconds
MAX_ATTEMPTS = 3

# ------------------------------------------------------------ Part A: password
USERS = {}  # username -> {"salt": bytes, "hash": bytes}   (no plaintext password)


def derive(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def register(username: str, password: str):
    salt = secrets.token_bytes(16)
    USERS[username] = {"salt": salt, "hash": derive(password, salt)}


def verify_password(username: str, password: str) -> bool:
    rec = USERS.get(username)
    if rec is None:
        derive(password, b"\x00" * 16)          # similar cost for unknown users
        return False
    return hmac.compare_digest(derive(password, rec["salt"]), rec["hash"])


# ------------------------------------------------------------------ Part B: OTP
class OTP:
    def __init__(self, ttl=OTP_TTL, max_attempts=MAX_ATTEMPTS, now=None):
        self.code = f"{secrets.randbelow(1_000_000):06d}"
        self.issued = time.time() if now is None else now
        self.ttl, self.max_attempts = ttl, max_attempts
        self.attempts, self.used = 0, False

    def verify(self, entered: str, now=None):
        now = time.time() if now is None else now
        if self.used:
            return False, "REJECTED: code already used"
        if self.attempts >= self.max_attempts:
            return False, "REJECTED: maximum attempts reached (locked)"
        self.attempts += 1
        if now - self.issued > self.ttl:
            return False, "REJECTED: code expired"
        if hmac.compare_digest(entered.strip(), self.code):
            self.used = True                      # single use
            return True, "ACCEPTED"
        return False, f"REJECTED: wrong code (attempt {self.attempts}/{self.max_attempts})"


def run_otp_step(otp: OTP, get_code):
    """Ask for the code up to MAX_ATTEMPTS times."""
    while True:
        ok, msg = otp.verify(get_code())
        print(f"      OTP check -> {msg}")
        if ok:
            return True
        if otp.attempts >= otp.max_attempts:
            return False


# ------------------------------------------------------------------ Part C: MFA
def mfa_login(username, password, get_code):
    """Both factors are always evaluated; the user only sees a generic failure."""
    pw_ok = verify_password(username, password)
    otp = OTP()
    print(f"      [simulated SMS/app channel] your code is: {otp.code}")
    otp_ok = run_otp_step(otp, get_code)
    granted = pw_ok and otp_ok
    print(f"      factor 1 (password) = {pw_ok} | factor 2 (OTP) = {otp_ok}")
    return granted


def main():
    live = "--live" in sys.argv
    print("=" * 74, "\nPART A - PASSWORD HASHING\n" + "=" * 74)
    TEST_PW = "Lab#Test-2026!"                       # fictitious test password
    register("student01", TEST_PW)
    rec = USERS["student01"]
    print(f"  stored salt (hex): {rec['salt'].hex()}")
    print(f"  stored hash (hex): {rec['hash'].hex()}")
    print(f"  iterations={ITERATIONS}, plaintext stored: NO")
    register("student02", TEST_PW)                    # same password, different salt
    print(f"  same password, other salt -> same hash? "
          f"{USERS['student01']['hash'] == USERS['student02']['hash']}")
    print(f"  correct password   -> {verify_password('student01', TEST_PW)}")
    print(f"  incorrect password -> {verify_password('student01', 'wrong-password')}")
    print(f"  unknown user       -> {verify_password('ghost', TEST_PW)}")

    print("\n" + "=" * 74, "\nPART B - OTP SIMULATION\n" + "=" * 74)
    otp = OTP()
    print(f"  code sent through a separate channel: {otp.code}")
    print("  1) correct code    ->", otp.verify(otp.code)[1])
    print("  2) same code again ->", otp.verify(otp.code)[1])
    otp = OTP()
    wrong = "000000" if otp.code != "000000" else "111111"
    print("  3) three wrong codes:")
    for _ in range(3):
        print("     ->", otp.verify(wrong)[1])
    print("     correct code after lock ->", otp.verify(otp.code)[1])
    otp = OTP(now=1000.0)
    print("  4) expired code (+3 min) ->", otp.verify(otp.code, now=1000.0 + 180)[1])

    print("\n" + "=" * 74, "\nPART C - MFA (password + OTP)\n" + "=" * 74)

    def scripted(kind):
        state = {"i": 0}

        def f():
            state["i"] += 1
            if kind == "correct":
                return last_code[0]
            return "000000" if last_code[0] != "000000" else "111111"
        return f

    last_code = [None]
    orig_init = OTP.__init__

    def spy(self, *a, **k):
        orig_init(self, *a, **k)
        last_code[0] = self.code
    OTP.__init__ = spy

    cases = [("Case 1: correct password + correct OTP", TEST_PW, "correct"),
             ("Case 2: correct password + incorrect OTP", TEST_PW, "wrong"),
             ("Case 3: incorrect password + correct OTP", "wrong-password", "correct")]
    for title, pw, kind in cases:
        print(f"\n  {title}")
        getter = (lambda: input("      enter OTP: ")) if (live and kind == "correct" and pw == TEST_PW) else scripted(kind)
        ok = mfa_login("student01", pw, getter)
        print(f"      RESULT: {'AUTHENTICATION SUCCESSFUL - ACCESS GRANTED' if ok else 'AUTHENTICATION FAILED - ACCESS DENIED'}")


if __name__ == "__main__":
    main()
