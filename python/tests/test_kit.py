"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import kerberos  # noqa: E402
from labkit.aes import AES256  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "offline-guessing.json").read_text(encoding="utf-8"))
GAME = FIXTURE["game"]
REALM = oracle.Realm(GAME["realm"], tuple(GAME["accounts"]), tuple(GAME["passwords"]), GAME["target"])
ACCOUNT, PASSWORD = REALM.accounts[REALM.target], REALM.passwords[REALM.target]
FILES = {"as-rep-roasting": "as_rep_roasting.py", "recorded-login": "recorded_login.py"}
unhex = bytes.fromhex


def program(folder, name, old="", new=""):
    """Load a program of the kit. With `old` and `new`, change it first, as a control does."""
    path = ROOT / folder / name
    if not old:
        return run_game.load_program(path)
    source = path.read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    space = {}
    exec(source.replace(old, new), space)
    return lambda: space["recover"]


def play(start, exercise):
    """Play one game without showing what the program prints."""
    with contextlib.redirect_stdout(io.StringIO()):
        return run_game.play(start(), exercise)


class KerberosTests(unittest.TestCase):
    def test_the_published_vectors_are_reproduced(self):
        block = FIXTURE["aes256_block"]
        aes = AES256(unhex(block["key"]))
        self.assertEqual(aes.encrypt(unhex(block["plaintext"])).hex(), block["ciphertext"])
        self.assertEqual(aes.decrypt(unhex(block["ciphertext"])).hex(), block["plaintext"])
        for row in FIXTURE["n_fold"]:
            self.assertEqual(kerberos.n_fold(row["input"].encode(), row["bits"] // 8).hex(), row["output"], row["input"])
        for row in FIXTURE["string_to_key"]:
            self.assertEqual(kerberos.string_to_key(row["password"], row["salt"], row["iterations"]).hex(), row["key"])
        for row in FIXTURE["decrypt"]:
            key, ciphertext = unhex(row["key"]), unhex(row["ciphertext"])
            self.assertEqual(kerberos.decrypt(key, row["key_usage"], ciphertext), row["plaintext"].encode())
            self.assertIsNone(kerberos.decrypt(key, row["key_usage"] + 1, ciphertext))

    def test_the_messages_from_mit_kerberos_are_read(self):
        key = kerberos.string_to_key(PASSWORD, GAME["salt"])
        self.assertEqual(key.hex(), GAME["key"])
        for name, usage, secret in (("enc_part", 3, key), ("enc_timestamp", 1, key), ("ticket", 2, unhex(GAME["kdc_key"]))):
            self.assertEqual(kerberos.decrypt(secret, usage, unhex(GAME[name])).decode(), GAME[f"{name}_plaintext"], name)

    def test_every_length_can_be_encrypted_and_decrypted(self):
        key = unhex(GAME["key"])
        for size in range(50):
            text = bytes(range(size))
            ciphertext = kerberos.encrypt(key, 3, text)
            self.assertEqual(len(ciphertext), 16 + size + 12)
            self.assertEqual(kerberos.decrypt(key, 3, ciphertext), text)
            changed = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
            self.assertIsNone(kerberos.decrypt(key, 3, changed))


class GameTests(unittest.TestCase):
    def test_the_word_list_and_the_limits_are_those_of_the_page(self):
        self.assertEqual((len(oracle.WORDS), len(set(oracle.WORDS))), (100, 100))
        for word in oracle.WORDS:
            self.assertRegex(word, r"\A[A-Za-z0-9!]{6,11}\Z")
        limits = (oracle.ACCOUNT_COUNT, oracle.REQUEST_LIMIT, oracle.FREE_CALL_LIMIT, oracle.BATCH_LIMIT, oracle.PASSWORD_LIMIT,
                  oracle.SALT_LIMIT, oracle.KEY_BYTES, oracle.KEY_USAGE_LIMIT, oracle.CIPHERTEXT_MIN, oracle.CIPHERTEXT_MAX)
        self.assertEqual(limits, (4, 8, 256, 100, 64, 128, 32, 1023, 28, 512))
        self.assertEqual((kerberos.ROUNDS, oracle.KEY_USAGE), (4096, {"as-rep-roasting": 3, "recorded-login": 1}))

    def test_the_win_condition_gives_the_outside_verdicts(self):
        for row in FIXTURE["verdicts"]:
            decrypts = oracle.password_decrypts(
                row["password"], REALM.name, row["account"], row["key_usage"], unhex(GAME[row["message"]]))
            self.assertEqual(decrypts, row["decrypts"], row["case"])

    def test_only_the_password_of_the_target_wins(self):
        for exercise in oracle.EXERCISES:
            for index, password in enumerate(REALM.passwords):
                result = oracle.Game(exercise, REALM).finish(password)
                self.assertEqual(result.won, index == REALM.target, password)
                self.assertEqual(result.title, "Password recovered" if result.won else "Wrong password")

    def test_the_result_says_in_plain_words_what_happened(self):
        reply, recorded = unhex(GAME["enc_part"]), unhex(GAME["enc_timestamp"])
        self.assertEqual(oracle.judge("river22", "as-rep-roasting", REALM, reply, 3, 2), (
            True, "Password recovered",
            f'The key made from "river22" decrypts the login reply of {ACCOUNT}. Login requests in this game: 3. Refused by the KDC: 2.'))
        self.assertEqual(oracle.judge("not found", "as-rep-roasting", REALM, reply), (
            False, "This text is not on the word list",
            f'You returned "not found". Every password in this game is on the list. The password of {ACCOUNT} was "river22".'))
        self.assertEqual(oracle.judge("tiger7", "recorded-login", REALM, recorded), (
            False, "Wrong password",
            f'The key made from "tiger7" does not decrypt the recorded login request of {ACCOUNT}. The password was "river22".'))

    def test_the_kdc_answers_for_one_account_or_for_none(self):
        for target in range(oracle.ACCOUNT_COUNT):
            for exercise in oracle.EXERCISES:
                game = oracle.Game(exercise, REALM._replace(target=target))
                for index, account in enumerate(REALM.accounts):
                    reply = game.as_req(account)
                    self.assertEqual(set(reply), {"error", "enc_part", "ticket"})
                    if exercise == "as-rep-roasting" and index == target:
                        self.assertIsNone(reply["error"])
                        key = game.string_to_key([REALM.passwords[index]], REALM.name + account)
                        self.assertIn(b"krbtgt/" + REALM.name.encode(), game.decrypt(key, 3, reply["enc_part"])[0])
                        self.assertEqual(game.decrypt(key, 2, reply["ticket"]), [None])
                    else:
                        self.assertEqual(reply["error"], f"KDC_ERR_PREAUTH_REQUIRED: {account} requires PA-ENC-TIMESTAMP in the AS-REQ")
                        self.assertEqual((reply["enc_part"], reply["ticket"]), (None, None))

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("as-rep-roasting", REALM).info()
        self.assertEqual(facts, {"realm": REALM.name, "accounts": list(REALM.accounts), "words": list(oracle.WORDS)})
        facts = oracle.Game("recorded-login", REALM).info()
        self.assertEqual(set(facts), {"realm", "accounts", "words", "recorded_login"})
        self.assertEqual((set(facts["recorded_login"]), facts["recorded_login"]["account"]), ({"account", "enc_timestamp"}, ACCOUNT))

        realms = [oracle.new_realm() for _ in range(600)]
        self.assertGreater(len({realm.name for realm in realms}), 590)
        self.assertEqual({realm.target for realm in realms}, {0, 1, 2, 3})
        # 2,400 draws miss one particular word with probability 0.99**2400, about 3 in 10**11.
        self.assertEqual({password for realm in realms for password in realm.passwords}, set(oracle.WORDS))
        # Every account gets a password of its own: all four differ in about 565 of 600 realms, give or take 6.
        self.assertGreater(sum(len(set(realm.passwords)) == 4 for realm in realms), 500)
        for realm in realms:
            self.assertTrue(re.fullmatch(r"LAB-[0-9A-F]{6}\.EXAMPLE", realm.name))
            self.assertEqual(len(set(realm.accounts)), oracle.ACCOUNT_COUNT)

    def test_every_message_is_new_and_made_now(self):
        key, now = unhex(GAME["key"]), time.time() * 1000
        self.assertNotEqual(kerberos.encrypt(key, 3, b"the same text"), kerberos.encrypt(key, 3, b"the same text"))
        first, second = oracle.Game("as-rep-roasting", REALM), oracle.Game("as-rep-roasting", REALM)
        self.assertNotEqual(first._kdc_key, second._kdc_key)
        replies = [first.as_req(ACCOUNT) for _ in range(2)]
        self.assertNotEqual(replies[0]["ticket"], replies[1]["ticket"])
        parts = [json.loads(first.decrypt([key], 3, reply["enc_part"])[0]) for reply in replies]
        for name in ("nonce", "ksession_tgs_hex"):
            self.assertNotEqual(parts[0][name], parts[1][name], name)
        eight_hours = 8 * 60 * 60 * 1000
        self.assertLess(abs(parts[0]["endtime"] - eight_hours - now), 60_000)
        recorded = oracle.Game("recorded-login", REALM).info()["recorded_login"]["enc_timestamp"]
        self.assertLess(abs(json.loads(first.decrypt([key], 1, recorded)[0])["patimestamp"] - now), 60_000)

    def test_wrong_calls_stop_the_game(self):
        key, reply, salt = bytes(32), unhex(GAME["enc_part"]), GAME["salt"]
        for method, arguments, error, message in (
            ("as_req", (7,), TypeError, "one account name as text"),
            ("as_req", ("nobody",), ValueError, 'no account named "nobody"'),
            ("string_to_key", ("river22", salt), TypeError, "a list of passwords and then the salt"),
            ("string_to_key", (["river22"], salt, 1), TypeError, "a list of passwords and then the salt"),
            ("string_to_key", ([], salt), ValueError, "you sent 0"),
            ("string_to_key", (["river22"] * 101, salt), ValueError, "you sent 101"),
            ("string_to_key", (["x" * 65], salt), TypeError, "1 to 64 characters"),
            ("string_to_key", (["river22"], "x" * 129), TypeError, "1 to 128 characters"),
            ("decrypt", (key, 3, reply), TypeError, "a list of keys"),
            ("decrypt", ([key], 3, reply, 1), TypeError, "a list of keys"),
            ("decrypt", ([], 3, reply), ValueError, "you sent 0"),
            ("decrypt", ([key] * 101, 3, reply), ValueError, "you sent 101"),
            ("decrypt", ([key[1:]], 3, reply), ValueError, "Each key must be 32 bytes"),
            ("decrypt", (["x" * 32], 3, reply), ValueError, "Each key must be 32 bytes"),
            ("decrypt", ([key], 0, reply), ValueError, "whole number from 1 to 1023"),
            ("decrypt", ([key], 1024, reply), ValueError, "whole number from 1 to 1023"),
            ("decrypt", ([key], 3, None), ValueError, "The ciphertext is None"),
            ("decrypt", ([key], 3, "x" * 28), ValueError, "28 to 512 bytes"),
            ("decrypt", ([key], 3, bytes(27)), ValueError, "28 to 512 bytes"),
            ("decrypt", ([key], 3, bytes(513)), ValueError, "28 to 512 bytes"),
        ):
            with self.assertRaisesRegex(error, message):
                getattr(oracle.Game("as-rep-roasting", REALM), method)(*arguments)

    def test_wrong_answers_and_too_many_calls_stop_the_game(self):
        for wrong in (None, "", b"river22", 7, ["river22"], "x" * 65):
            with self.assertRaises(TypeError):
                oracle.Game("as-rep-roasting", REALM).finish(wrong)
        with self.assertRaisesRegex(TypeError, "but it returned bytes"):
            oracle.Game("as-rep-roasting", REALM).finish(b"river22")
        asking, reading = oracle.Game("as-rep-roasting", REALM), oracle.Game("as-rep-roasting", REALM)
        for _ in range(oracle.REQUEST_LIMIT):
            asking.as_req(ACCOUNT)
        with self.assertRaisesRegex(RuntimeError, "allows 8 login requests"):
            asking.as_req(ACCOUNT)
        for _ in range(oracle.FREE_CALL_LIMIT):
            reading.info()
        with self.assertRaisesRegex(RuntimeError, "at most 256 calls"):
            reading.decrypt([bytes(32)], 3, unhex(GAME["enc_part"]))


class SameAsThePageTests(unittest.TestCase):
    """What your program can do is the same here and on the page."""

    def play(self, recover, exercise="as-rep-roasting"):
        with mock.patch.object(oracle, "new_realm", return_value=REALM):
            return run_game.play(recover, exercise)

    def test_unusual_answers_are_decided_by_the_table_of_the_page(self):
        for row in FIXTURE["rules"]["answers"]:
            with self.subTest(row["case"]):
                if row["title"] is None:
                    with self.assertRaisesRegex(TypeError, "must be text with 1 to 64 characters"):
                        self.play(lambda _, answer=row["answer"]: answer)
                else:
                    result = self.play(lambda _, answer=row["answer"]: answer)
                    self.assertEqual((result.title, result.won), (row["title"], row["title"] == "Password recovered"))

    def test_unusual_calls_are_decided_by_the_table_of_the_page(self):
        for row in FIXTURE["rules"]["calls"]:
            with self.subTest(row["method"], arguments=row["arguments"]):
                game = oracle.Game("as-rep-roasting", REALM)
                if row["answered"]:
                    getattr(game, row["method"])(*row["arguments"])
                else:
                    self.assertRaises((TypeError, ValueError), getattr(game, row["method"]), *row["arguments"])
        # Python has more than one kind of bytes and of whole numbers. The page receives them all as one.
        key, reply = unhex(GAME["key"]), unhex(GAME["enc_part"])
        opened = oracle.Game("as-rep-roasting", REALM).decrypt([key], 3, reply)
        for keys, usage, ciphertext in (([bytearray(key)], 3, bytearray(reply)), ((memoryview(key),), 3.0, memoryview(reply))):
            self.assertEqual(oracle.Game("as-rep-roasting", REALM).decrypt(keys, usage, ciphertext), opened)
        for usage in (True, 3.5, float("nan"), "3", None):
            self.assertRaises(ValueError, oracle.Game("as-rep-roasting", REALM).decrypt, [key], usage, reply)

    def test_a_program_gets_the_four_calls_and_cannot_hide_a_broken_rule(self):
        def looks_inside(api):
            names = [name for name in ("info", "as_req", "string_to_key", "decrypt", "finish", "_realm") if hasattr(api, name)]
            self.assertEqual(names, ["info", "as_req", "string_to_key", "decrypt"])
            api.info()["words"].clear()  # a copy, so the word list of the game stays complete
            self.assertEqual(len(api.info()["words"]), 100)
            return PASSWORD

        def hides_an_error(api):
            try:
                api.as_req("nobody")
            except ValueError:
                pass
            return PASSWORD

        self.assertTrue(self.play(looks_inside).won)
        with self.assertRaisesRegex(ValueError, "no account named"):
            self.play(hides_an_error)


class ProgramTests(unittest.TestCase):
    def test_the_solutions_win_fresh_games_and_the_controls_do_not(self):
        for exercise, name in FILES.items():
            for _ in range(2):
                self.assertTrue(play(program("solutions", name), exercise).won, exercise)
        # Control 1: test the words on the ticket, which is encrypted with the KDC's random key.
        ticket = program("solutions", "as_rep_roasting.py", '3, reply["enc_part"]', '3, reply["ticket"]')
        # Control 2: the first solution, unchanged, when every account requires pre-authentication.
        first = program("solutions", "as_rep_roasting.py")
        for start, exercise in ((ticket, "as-rep-roasting"), (first, "recorded-login")):
            result = play(start, exercise)
            self.assertEqual((result.won, result.title), (False, "This text is not on the word list"))
        self.assertIn("Login requests in this game: 4. Refused by the KDC: 4.", result.detail)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "recorded_login.py", "recorded-login: 1/1 wins"),
            ("starters", "as_rep_roasting.py", "as-rep-roasting: 0/1 wins"),
            ("starters", "recorded_login.py", "recorded-login: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
