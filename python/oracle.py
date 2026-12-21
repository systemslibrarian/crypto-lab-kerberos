"""The offline password guessing game: a toy Kerberos login server with four accounts.

Every game makes a new realm. Each account gets a password from wordlist.txt. Your job is to find
the password of one account by testing the words on one encrypted login message.

This file is a separate Python version of the game on the page. It uses only the Python standard
library and the small Kerberos functions in labkit/kerberos.py.
"""

import json
import secrets
import time
from collections import namedtuple
from pathlib import Path

from labkit import kerberos

EXERCISES = ("as-rep-roasting", "recorded-login")
WORDS = tuple(Path(__file__).with_name("wordlist.txt").read_text(encoding="utf-8").split())

ACCOUNT_COUNT = 4
REQUEST_LIMIT = 8
FREE_CALL_LIMIT = 256
BATCH_LIMIT = 100
PASSWORD_LIMIT = 64
SALT_LIMIT = 128
KEY_BYTES = 32
KEY_USAGE_LIMIT = 1023
CIPHERTEXT_MIN = 28  # a 16-byte random start and a 12-byte check value
CIPHERTEXT_MAX = 512

# RFC 4120 section 7.5.1 gives every kind of message its own key usage number.
KEY_USAGE = {"as-rep-roasting": 3, "recorded-login": 1}
TICKET_USAGE = 2
MESSAGE_NAME = {"as-rep-roasting": "login reply", "recorded-login": "recorded login request"}

Realm = namedtuple("Realm", "name accounts passwords target")
Result = namedtuple("Result", "won title detail")


def new_realm():
    """New random names and passwords. `target` is the position of the account to attack."""
    accounts = []
    while len(accounts) < ACCOUNT_COUNT:
        account = f"user-{secrets.token_hex(3)}"
        if account not in accounts:
            accounts.append(account)
    return Realm(
        name=f"LAB-{secrets.token_hex(3).upper()}.EXAMPLE",
        accounts=tuple(accounts),
        passwords=tuple(secrets.choice(WORDS) for _ in accounts),
        target=secrets.randbelow(ACCOUNT_COUNT),
    )


def password_decrypts(password, realm_name, account, key_usage, ciphertext):
    """The win condition: the key made from this password decrypts the login message."""
    key = kerberos.string_to_key(password, realm_name + account)
    return kerberos.decrypt(key, key_usage, ciphertext) is not None


def judge(answer, exercise, realm, ciphertext, requests=0, refused=0):
    """Check one answer and say in plain words what happened."""
    account, password = realm.accounts[realm.target], realm.passwords[realm.target]
    message = f"the {MESSAGE_NAME[exercise]} of {account}"
    count = f" Login requests in this game: {requests}. Refused by the KDC: {refused}." if requests else ""
    if password_decrypts(answer, realm.name, account, KEY_USAGE[exercise], ciphertext):
        return Result(True, "Password recovered", f'The key made from "{answer}" decrypts {message}.{count}')
    if answer not in WORDS:
        return Result(
            False, "This text is not on the word list",
            f'You returned "{answer}". Every password in this game is on the list. The password of {account} was "{password}".{count}',
        )
    return Result(
        False, "Wrong password",
        f'The key made from "{answer}" does not decrypt {message}. The password was "{password}".{count}',
    )


def _json(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def _receive(value):
    """Turn a value from your program into the form in which the page receives it.

    Tuples become lists, every kind of bytes becomes bytes, and 3.0 becomes 3. Half of a two-part
    character, which is not valid text, becomes the replacement character.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)):
        return [_receive(item) for item in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        return value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return value


def _receive_call(arguments):
    """As on the page, one argument arrives as itself, and several arrive as a list."""
    return _receive(arguments[0] if len(arguments) == 1 else arguments)


def _check_text(value, name, limit):
    # The page counts characters as JavaScript does: most count as one, an emoji as two or more.
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-16-le")) // 2 <= limit:
        raise TypeError(f"{name} must be text with 1 to {limit} characters.")


def _check_batch(values, method, things):
    if not 1 <= len(values) <= BATCH_LIMIT:
        raise ValueError(f"oracle.{method} takes 1 to {BATCH_LIMIT} {things} in one call, and you sent {len(values)}.")


class Game:
    """One fresh game. Your program receives its methods as `oracle`, all except finish()."""

    def __init__(self, exercise, realm=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._realm = realm or new_realm()
        self._account = self._realm.accounts[self._realm.target]
        self._account_key = kerberos.string_to_key(self._realm.passwords[self._realm.target], self._realm.name + self._account)
        self._kdc_key = secrets.token_bytes(KEY_BYTES)
        self._free_calls = self._requests = self._refused = 0
        # The message that the answer is tested on: the recorded one, or the last reply.
        self._message = self._recorded_time() if exercise == "recorded-login" else None

    def _recorded_time(self):
        """What the owner's computer sends to prove that it knows the password: the encrypted time."""
        stamp = {"patimestamp": int(time.time() * 1000), "pausec": secrets.randbelow(1_000_000)}
        return kerberos.encrypt(self._account_key, 1, _json(stamp))

    def _login_reply(self):
        """The two encrypted parts of an AS-REP. Only enc_part uses the key made from the password."""
        name, tgs = self._realm.name, f"krbtgt/{self._realm.name}"
        now, session_key = int(time.time() * 1000), secrets.token_hex(32)
        end = now + 8 * 60 * 60 * 1000
        ticket = {
            "client_principal": self._account, "realm": name, "session_key_hex": session_key,
            "starttime": now, "endtime": end, "authtime": now, "flags": ["initial"], "sname": tgs,
        }
        part = {"ksession_tgs_hex": session_key, "nonce": secrets.token_hex(16), "endtime": end, "realm": name, "sname": tgs}
        self._message = kerberos.encrypt(self._account_key, 3, _json(part))
        return {"error": None, "enc_part": self._message, "ticket": kerberos.encrypt(self._kdc_key, TICKET_USAGE, _json(ticket))}

    def _count_free_call(self):
        self._free_calls += 1
        if self._free_calls > FREE_CALL_LIMIT:
            raise RuntimeError(f"This game allows at most {FREE_CALL_LIMIT} calls to info(), string_to_key() and decrypt() together.")

    def info(self, *arguments):
        """info(): the public facts, which are the realm, the four account names and the 100 words."""
        self._count_free_call()
        if _receive_call(arguments) not in (None, []):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        facts = {"realm": self._realm.name, "accounts": list(self._realm.accounts), "words": list(WORDS)}
        if self._exercise == "recorded-login":
            facts["recorded_login"] = {"account": self._account, "enc_timestamp": self._message}
        return facts

    def as_req(self, *arguments):
        """as_req(account): send a login request (AS-REQ) without pre-authentication and return the KDC's answer."""
        self._requests += 1
        if self._requests > REQUEST_LIMIT:
            raise RuntimeError(f"Over budget: this game allows {REQUEST_LIMIT} login requests to the KDC.")
        account = _receive_call(arguments)
        if not isinstance(account, str):
            raise TypeError('oracle.as_req needs one account name as text, for example oracle.as_req(info["accounts"][0]).')
        if account not in self._realm.accounts:
            raise ValueError(f'This realm has no account named "{account[:40]}". Use a name from info["accounts"].')
        if self._exercise == "recorded-login" or account != self._account:
            self._refused += 1
            refusal = f"KDC_ERR_PREAUTH_REQUIRED: {account} requires PA-ENC-TIMESTAMP in the AS-REQ"
            return {"error": refusal, "enc_part": None, "ticket": None}
        return self._login_reply()

    def string_to_key(self, *arguments):
        """string_to_key(passwords, salt): make one 32-byte key from each password. The salt is the realm, then the account name."""
        self._count_free_call()
        received = _receive_call(arguments)
        if not isinstance(received, list) or len(received) != 2 or not isinstance(received[0], list):
            raise TypeError("oracle.string_to_key needs a list of passwords and then the salt: oracle.string_to_key(words, salt).")
        passwords, salt = received
        _check_batch(passwords, "string_to_key", "passwords")
        for password in passwords:
            _check_text(password, "Each password", PASSWORD_LIMIT)
        _check_text(salt, "The salt", SALT_LIMIT)
        return [kerberos.string_to_key(password, salt) for password in passwords]

    def decrypt(self, *arguments):
        """decrypt(keys, key_usage, ciphertext): try each key. The result is a list: the plaintext for the right key, None for a wrong one."""
        self._count_free_call()
        received = _receive_call(arguments)
        if not isinstance(received, list) or len(received) != 3 or not isinstance(received[0], list):
            raise TypeError("oracle.decrypt needs a list of keys, the key usage and the ciphertext: oracle.decrypt(keys, key_usage, ciphertext).")
        keys, key_usage, ciphertext = received
        _check_batch(keys, "decrypt", "keys")
        if not all(isinstance(key, bytes) and len(key) == KEY_BYTES for key in keys):
            raise ValueError(f"Each key must be {KEY_BYTES} bytes, as oracle.string_to_key returns it.")
        if isinstance(key_usage, bool) or not isinstance(key_usage, int) or not 1 <= key_usage <= KEY_USAGE_LIMIT:
            raise ValueError(f"The key usage must be a whole number from 1 to {KEY_USAGE_LIMIT}.")
        if ciphertext is None:
            raise ValueError('The ciphertext is None. The KDC sends no ciphertext when it refuses a request, so look at "error" in the reply first.')
        if not isinstance(ciphertext, bytes) or not CIPHERTEXT_MIN <= len(ciphertext) <= CIPHERTEXT_MAX:
            raise ValueError(f"The ciphertext must be {CIPHERTEXT_MIN} to {CIPHERTEXT_MAX} bytes.")
        return [kerberos.decrypt(key, key_usage, ciphertext) for key in keys]

    def finish(self, answer):
        """Check the answer of your program. run_game.py calls this after your program has ended."""
        answer = _receive(answer)
        if isinstance(answer, bytes):
            raise TypeError('recover(oracle) must return the password as text (str), but it returned bytes. Add .decode("ascii") to turn bytes into text.')
        _check_text(answer, "The password that recover(oracle) returns", PASSWORD_LIMIT)
        if self._message is None:
            self._login_reply()  # The program never got a reply, so the lab makes one to test the answer on.
        return judge(answer, self._exercise, self._realm, self._message, self._requests, self._refused)


def create_game(exercise):
    return Game(exercise)
