"""Step 5: USER_ passwords stored as scrypt hashes. Plain values keep working until each user is switched.

Every password here is made up and hashed inside the test run. Nothing real is read.
"""
import io
import os
import statistics
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import FivetTestCase, main, VISITOR_A

import passwords
import make_hash

PW_CARL = "carl-made-up-pass"
PW_DORA = "dora:with:colons:made-up"


def env_with(**users):
    return mock.patch.dict(os.environ, {f"USER_{k.upper()}": v for k, v in users.items()})


class Base(FivetTestCase):
    def login(self, user, pw, ip=VISITOR_A):
        return self.client.post("/api/auth/login", json={"username": user, "password": pw},
                                headers={"CF-Connecting-IP": ip})

    def actions(self):
        return [e.get("action") for e in self.audit]


class HashedLogin(Base):
    def setUp(self):
        super().setUp()
        self.carl = passwords.make_hash(PW_CARL)
        p = env_with(carl=f"{self.carl}:user:Carl Tester")
        p.start()
        self.addCleanup(p.stop)

    def test_the_right_password_logs_in_and_the_token_works(self):
        r = self.login("carl", PW_CARL)
        self.assertEqual(200, r.status_code)
        body = r.get_json()
        self.assertEqual(("user", "Carl Tester"), (body["role"], body["name"]))
        self.assertEqual("carl", main.verify_session_token(body["token"])["username"])

    def test_a_wrong_password_is_refused_like_an_unknown_user(self):
        a = self.login("carl", "wrong-guess")
        b = self.login("nobody-here", "wrong-guess")
        self.assertEqual((401, 401), (a.status_code, b.status_code))
        self.assertEqual(a.get_json(), b.get_json())

    def test_the_stored_hash_itself_is_not_a_password(self):
        self.assertEqual(401, self.login("carl", self.carl).status_code)

    def test_a_hashed_value_is_not_the_plain_text_of_anything(self):
        users = main.get_users()
        self.assertEqual(passwords.HASHED, users["carl"]["kind"])
        self.assertNotIn(PW_CARL, users["carl"]["password"])

    def test_the_hash_has_a_random_salt_so_two_hashes_of_one_password_differ(self):
        self.assertNotEqual(passwords.make_hash(PW_CARL), passwords.make_hash(PW_CARL))

    def test_failed_hashed_logins_count_toward_the_lockout_like_any_other(self):
        for i in range(main.LOGIN_MAX_ATTEMPTS):
            self.assertEqual(401, self.login("carl", "bad", ip=f"8.8.4.{i + 1}").status_code)
        r = self.login("carl", PW_CARL, ip="8.8.8.200")
        self.assertEqual(429, r.status_code)
        self.assertIn("LOGIN_BLOCKED", self.actions())

    def test_passwords_and_hashes_never_reach_the_audit_log(self):
        self.login("carl", "a-wrong-secret-guess")
        self.login("carl", PW_CARL)
        text = self.audit_text()
        for secret in ("a-wrong-secret-guess", PW_CARL, self.carl, self.carl.split("$")[1]):
            self.assertNotIn(secret, text)


class ParsingAndMixing(Base):
    def test_a_hash_and_a_password_with_colons_both_parse_from_the_right(self):
        h = passwords.make_hash(PW_DORA)
        with env_with(dora=f"{h}:admin:Dora Tester", plainone=f"{PW_DORA}:user:Plain One"):
            users = main.get_users()
            self.assertEqual(("admin", "Dora Tester", passwords.HASHED),
                             (users["dora"]["role"], users["dora"]["name"], users["dora"]["kind"]))
            self.assertEqual(("user", "Plain One", passwords.PLAIN),
                             (users["plainone"]["role"], users["plainone"]["name"], users["plainone"]["kind"]))
            self.assertEqual(200, self.login("dora", PW_DORA).status_code)
            self.assertEqual(200, self.login("plainone", PW_DORA).status_code)

    def test_plain_text_users_keep_working_next_to_hashed_ones(self):
        with env_with(carl=f"{passwords.make_hash(PW_CARL)}:user:Carl Tester"):
            self.assertEqual(200, self.login("alice", "alice-test-password").status_code)
            self.assertEqual(200, self.login("carl", PW_CARL).status_code)
            self.assertEqual(401, self.login("alice", "wrong").status_code)

    def test_switching_a_user_to_a_hash_does_not_end_the_login_already_open(self):
        token = self.login("alice", "alice-test-password").get_json()["token"]
        self.assertIsNotNone(main.verify_session_token(token))
        with env_with(alice=f"{passwords.make_hash('alice-test-password')}:user:Alice Tester"):
            self.assertIsNotNone(main.verify_session_token(token))
            self.assertEqual(200, self.login("alice", "alice-test-password").status_code)

    def test_the_old_plain_text_stops_working_only_when_the_value_changes_to_a_different_password(self):
        with env_with(alice=f"{passwords.make_hash('a-new-password')}:user:Alice Tester"):
            self.assertEqual(401, self.login("alice", "alice-test-password").status_code)
            self.assertEqual(200, self.login("alice", "a-new-password").status_code)


class DamagedHashes(Base):
    def good(self):
        return passwords.make_hash(PW_CARL)

    def assert_unreadable_and_refused(self, stored):
        with env_with(carl=f"{stored}:user:Carl Tester"):
            self.assertEqual(passwords.UNREADABLE, main.get_users()["carl"]["kind"])
            self.assertEqual(401, self.login("carl", PW_CARL).status_code)
            # it is never read as plain text: the damaged value itself is not a password either
            self.assertEqual(401, self.login("carl", stored).status_code)

    def test_a_cut_off_hash_is_refused_and_not_read_as_plain_text(self):
        self.assert_unreadable_and_refused(self.good()[:-10])

    def test_a_hash_with_a_changed_prefix_is_refused(self):
        self.assert_unreadable_and_refused("scrypt:" + self.good()[len("scrypt:"):].replace("$", "#", 1))

    def test_a_pbkdf2_value_is_unreadable_not_plain_text(self):
        self.assert_unreadable_and_refused("pbkdf2:sha256:600000$abcdefgh$" + "a" * 64)

    def test_a_hash_asking_for_huge_memory_is_unreadable_and_never_computed(self):
        h = self.good().replace("scrypt:32768:8:1", "scrypt:33554432:8:1")
        real = passwords.check_password_hash
        seen = []
        with mock.patch.object(passwords, "check_password_hash", lambda s, p: seen.append(s) or real(s, p)):
            self.assert_unreadable_and_refused(h)
        self.assertNotIn(h, seen)      # only the harmless throw-away value is ever hashed

    def test_a_hash_with_a_weaker_than_allowed_cost_is_unreadable(self):
        self.assertEqual(passwords.UNREADABLE, passwords.classify(self.good().replace("scrypt:32768:8:1", "scrypt:1024:8:1")))
        self.assertEqual(passwords.UNREADABLE, passwords.classify(self.good().replace("scrypt:32768:8:1", "scrypt:32768:8:9")))
        self.assertEqual(passwords.UNREADABLE, passwords.classify(self.good().replace("scrypt:32768:8:1", "scrypt:20000:8:1")))
        # the earlier, lighter setting is below the allowed minimum now
        self.assertEqual(passwords.UNREADABLE, passwords.classify(self.good().replace("scrypt:32768:8:1", "scrypt:16384:8:1")))

    def test_a_cost_that_is_in_range_but_not_a_power_of_two_is_unreadable(self):
        self.assertEqual(passwords.UNREADABLE, passwords.classify(self.good().replace("scrypt:32768:8:1", "scrypt:40000:8:1")))
        self.assertEqual(passwords.HASHED, passwords.classify(self.good().replace("scrypt:32768:8:1", "scrypt:65536:8:1")))

    def test_only_the_block_size_8_is_accepted(self):
        for r in (1, 4, 16):
            self.assertEqual(passwords.UNREADABLE,
                             passwords.classify(self.good().replace("scrypt:32768:8:1", f"scrypt:32768:{r}:1")), r)

    def test_a_salt_that_is_not_exactly_16_characters_is_unreadable(self):
        h = self.good()
        salt = h.split("$")[1]
        for bad in (salt[:10], salt + "ab", ""):
            self.assertEqual(passwords.UNREADABLE, passwords.classify(h.replace("$" + salt + "$", "$" + bad + "$")), bad)

    def test_checking_an_unreadable_value_directly_never_runs_the_hash(self):
        real = passwords.check_password_hash
        seen = []
        huge = self.good().replace("scrypt:32768:8:1", "scrypt:33554432:8:1")
        with mock.patch.object(passwords, "check_password_hash", lambda st, pw: seen.append(st) or real(st, pw)):
            self.assertFalse(passwords.check_hashed(PW_CARL, huge))
            self.assertFalse(passwords.check_hashed(PW_CARL, self.good()[:-10]))
            self.assertFalse(passwords.check_hashed(PW_CARL, PW_CARL))      # plain text is not a hash
        self.assertEqual([], seen)

    def test_an_ordinary_password_is_plain(self):
        for pw in ("alice-test-password", "has:colons:in:it", "scryptic-but-not-a-hash", "$ecret"):
            self.assertEqual(passwords.PLAIN, passwords.classify(pw))


class Cost(Base):
    def test_the_chosen_settings_fit_a_small_server(self):
        self.assertEqual("scrypt:32768:8:1", passwords.HASH_METHOD)
        mib = 128 * passwords.SCRYPT_N * passwords.SCRYPT_R / 2 ** 20
        self.assertEqual(32, mib)                       # Werkzeug's standard setting
        self.assertLessEqual(mib * passwords.MAX_CONCURRENT_CHECKS, 64)
        self.assertEqual(2, passwords.MAX_CONCURRENT_CHECKS)

    def test_a_hashed_login_stays_within_a_sensible_time_on_this_machine(self):
        h = passwords.make_hash(PW_CARL)
        with env_with(carl=f"{h}:user:Carl Tester"):
            self.login("carl", PW_CARL)                      # warm up
            good, bad = [], []
            for _ in range(5):
                t = time.perf_counter(); r = self.login("carl", PW_CARL); good.append(time.perf_counter() - t)
                self.assertEqual(200, r.status_code)
            for i in range(3):
                t = time.perf_counter(); r = self.login("carl", "wrong", ip=f"8.8.4.{i + 1}"); bad.append(time.perf_counter() - t)
                self.assertEqual(401, r.status_code)
        # a desktop takes about 0.1 s; 1 s is a generous ceiling that still catches a setting that is far too heavy
        self.assertLess(statistics.median(good), 1.0, good)
        self.assertLess(statistics.median(bad), 1.0, bad)
        # and not suspiciously fast: a cost of nothing would mean the hash is not doing its job
        self.assertGreater(statistics.median(good), 0.005, good)

    def test_a_wrong_login_for_an_unknown_or_plain_user_costs_about_one_hash_check(self):
        calls = []
        real = passwords.check_password_hash
        with mock.patch.object(passwords, "check_password_hash", lambda s, p: calls.append(1) or real(s, p)):
            self.login("nobody-here", "x")
            self.login("alice", "wrong")
            self.assertEqual(2, len(calls))
            calls.clear()
            self.login("alice", "alice-test-password")       # a right plain login needs no extra work
            self.assertEqual(0, len(calls))

    def test_no_more_than_the_limit_of_checks_run_at_once(self):
        h = passwords.make_hash(PW_CARL)
        lock, state = threading.Lock(), {"now": 0, "peak": 0}

        def slow(stored, pw):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.05)
            with lock:
                state["now"] -= 1
            return True
        with mock.patch.object(passwords, "check_password_hash", slow):
            ts = [threading.Thread(target=passwords.check_hashed, args=(PW_CARL, h)) for _ in range(8)]
            [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(passwords.MAX_CONCURRENT_CHECKS, state["peak"])

    def test_when_every_slot_is_busy_the_login_says_busy_and_is_not_a_failed_attempt(self):
        h = passwords.make_hash(PW_CARL)
        held = [passwords._slots.acquire() for _ in range(passwords.MAX_CONCURRENT_CHECKS)]
        self.addCleanup(lambda: [passwords._slots.release() for _ in held])
        with env_with(carl=f"{h}:user:Carl Tester"), mock.patch.object(passwords, "CHECK_WAIT_SECONDS", 0.05):
            r = self.login("carl", PW_CARL)
        self.assertEqual(503, r.status_code)
        self.assertEqual({}, {k: v for k, v in main._login_attempts.items() if v})
        self.assertNotIn("LOGIN_FAILED", self.actions())


class CountsOnly(Base):
    def setUp(self):
        super().setUp()
        self.h = passwords.make_hash(PW_CARL)
        p = env_with(carl=f"{self.h}:user:Carl Tester", broken="scrypt:oops:user:Broken Person")
        p.start()
        self.addCleanup(p.stop)

    def test_health_shows_counts_by_kind_and_nothing_else(self):
        body = self.client.get("/api/health").get_json()
        self.assertEqual({"hashed": 1, "plain_text": 4, "unreadable": 1}, body["user_passwords"])

    def test_health_holds_no_user_name_password_or_hash(self):
        text = self.client.get("/api/health").get_data(as_text=True).lower()
        for secret in ("alice", "carl", "broken", "tester", "made-up", "alice-test-password", self.h.lower(),
                       self.h.split("$")[1].lower()):
            self.assertNotIn(secret, text)

    def test_the_deep_check_row_has_counts_only_and_makes_no_login(self):
        import test_deep_check as t
        case = t.ToolsAndOthers("test_supabase_is_not_queried")
        case.setUp(); self.addCleanup(case.tearDown)
        data = case.run_check()
        row = [r for r in data["results"] if r["name"] == "User passwords"][0]
        self.assertEqual("NOT TESTED", row["result"])
        self.assertIn("1 on a hash, 4 still plain text, 1 unreadable", row["note"])
        blob = repr(data) + repr(case.audit)
        for secret in ("alice", "carl", "broken person", "alice-test-password", self.h):
            self.assertNotIn(secret, blob.lower() if secret.islower() else blob)

    def test_the_deep_check_no_longer_lists_nmap(self):
        import test_deep_check as t
        case = t.ToolsAndOthers("test_supabase_is_not_queried")
        case.setUp(); self.addCleanup(case.tearDown)
        names = [r["name"] for r in case.run_check()["results"]]
        self.assertNotIn("nmap", names)


class MakeHashScript(Base):
    def run_script(self, secrets_, answers=()):
        secrets_, answers = list(secrets_), list(answers)
        copied, out = [], io.StringIO()
        with mock.patch.object(make_hash.getpass, "getpass", lambda prompt="": secrets_.pop(0)), \
             mock.patch("builtins.input", lambda prompt="": answers.pop(0) if answers else ""), \
             mock.patch.object(make_hash, "copy_to_clipboard", lambda t: copied.append(t) or True), \
             mock.patch.object(make_hash, "clear_clipboard", lambda: copied.append("<cleared>")), \
             redirect_stdout(out):
            make_hash.main()
        return copied, out.getvalue()

    def test_a_pasted_setting_becomes_hash_role_name_with_the_password_unchanged(self):
        copied, shown = self.run_script([f"{PW_DORA}:admin:Dora Tester"])
        value = copied[0]
        h, role, name = value.rsplit(":", 2)
        self.assertEqual(("admin", "Dora Tester"), (role, name))
        self.assertEqual(passwords.HASHED, passwords.classify(h))
        self.assertTrue(passwords.check_hashed(PW_DORA, h))
        self.assertEqual("<cleared>", copied[-1])

    def test_nothing_secret_is_ever_printed(self):
        copied, shown = self.run_script([f"{PW_DORA}:admin:Dora Tester"])
        for secret in (PW_DORA, copied[0], copied[0].rsplit(":", 2)[0]):
            self.assertNotIn(secret, shown)
        self.assertIn("Nothing was printed", shown)

    def test_a_new_password_can_be_typed_twice_with_role_and_name(self):
        copied, shown = self.run_script(["", PW_CARL, PW_CARL], ["user", "Carl Tester"])
        h, role, name = copied[0].rsplit(":", 2)
        self.assertEqual(("user", "Carl Tester"), (role, name))
        self.assertTrue(passwords.check_hashed(PW_CARL, h))
        self.assertNotIn(PW_CARL, shown)

    def test_a_value_that_is_already_a_hash_is_refused_and_nothing_is_copied(self):
        with self.assertRaises(SystemExit) as cm:
            self.run_script([f"{passwords.make_hash(PW_CARL)}:user:Carl Tester"])
        self.assertIn("already holds a hash", str(cm.exception))

    def test_mismatched_new_passwords_a_bad_role_and_a_bad_name_are_refused(self):
        for secrets_, answers in ((["", "one-pass", "two-pass"], ["user", "X"]),
                                  (["", "one-pass", "one-pass"], ["owner", "X"]),
                                  (["", "one-pass", "one-pass"], ["user", ""]),
                                  (["not-a-setting-at-all:x"], [])):
            with self.assertRaises(SystemExit):
                self.run_script(secrets_, answers)

    def test_a_display_name_with_a_colon_is_refused(self):
        with self.assertRaises(SystemExit) as cm:
            self.run_script(["", "one-pass", "one-pass"], ["user", "Name: With Colon"])
        self.assertIn("colon", str(cm.exception))

    def test_a_hash_that_does_not_verify_is_never_copied(self):
        copied = []
        with mock.patch.object(make_hash.getpass, "getpass", lambda prompt="": f"{PW_CARL}:user:Carl Tester"), \
             mock.patch.object(make_hash.passwords, "check_hashed", lambda pw, h: False), \
             mock.patch.object(make_hash, "copy_to_clipboard", lambda t: copied.append(t) or True):
            with self.assertRaises(SystemExit) as cm:
                make_hash.main()
        self.assertEqual([], copied)
        self.assertIn("did not verify", str(cm.exception))

    def test_no_clipboard_means_nothing_is_shown(self):
        out = io.StringIO()
        with mock.patch.object(make_hash.getpass, "getpass", lambda prompt="": f"{PW_CARL}:user:Carl Tester"), \
             mock.patch.object(make_hash, "copy_to_clipboard", lambda t: False), redirect_stdout(out):
            with self.assertRaises(SystemExit):
                make_hash.main()
        self.assertNotIn(PW_CARL, out.getvalue())
        self.assertNotIn("scrypt", out.getvalue())

    def test_the_script_takes_no_arguments_and_writes_no_file(self):
        with open(os.path.join(os.path.dirname(make_hash.__file__), "make_hash.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("sys.argv", src)
        self.assertNotIn("open(", src)


if __name__ == "__main__":
    unittest.main()


class StartupAccountLine(Base):
    def test_line_has_names_and_count_but_no_value_role_or_display_name(self):
        secrets = ["zq-secret-pw-1", "zq-secret-pw-2"]
        with env_with(zed=f"{secrets[0]}:admin:Zed Madeup", yan=f"{secrets[1]}:user:Yan Madeup"):
            line = main.startup_account_line()
        self.assertIn("USER_ZED", line)
        self.assertIn("USER_YAN", line)
        for bad in secrets + ["Zed Madeup", "Yan Madeup", "Madeup", ":admin", ":user"]:
            self.assertNotIn(bad, line)

    def test_hashed_value_never_appears_in_the_line(self):
        from werkzeug.security import generate_password_hash
        h = generate_password_hash(PW_CARL, method="scrypt")
        with env_with(carl=f"{h}:user:Carl Tester"):
            line = main.startup_account_line()
        self.assertIn("USER_CARL", line)
        self.assertNotIn(h, line)
        self.assertNotIn(h.split("$")[1], line)
        self.assertNotIn("scrypt:", line)

    def test_count_matches_the_loader_and_odd_settings_are_skipped_by_name_only(self):
        with env_with(odd="no-colons-here-value"):
            line = main.startup_account_line()
            users = main.get_users()
        self.assertNotIn("odd", users)
        self.assertIn("Accounts loaded from settings: %d (" % len(users), line)
        self.assertIn("not loaded: 1 (USER_ODD (not in password:role:name form))", line)
        self.assertNotIn("no-colons-here-value", line)

    def test_line_is_printed_once_at_startup_without_values(self):
        # the real startup call is the only print of this line; it uses the function tested above
        with open(main.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertEqual(src.count("print(startup_account_line())"), 1)


class AccountRules(Base):
    """Only genuine accounts load: role on a fixed list (capitals and spaces ignored), plain name, nothing empty.
    The role text is kept as written, so what an account can do does not change."""

    def users_with(self, **kw):
        with env_with(**kw):
            return main.get_users()

    def test_three_role_spellings_load(self):
        u = self.users_with(rx="pw-one:Admin:Rex Madeup", ry="pw-two:investigator:Ray Madeup",
                            rz="pw-three: ADMIN :Rez Madeup")
        self.assertIn("rx", u)
        self.assertIn("ry", u)
        self.assertIn("rz", u)

    def test_admin_user_and_investigator_all_load_as_written(self):
        u = self.users_with(ra="pw:admin:A Madeup", rb="pw:user:B Madeup", rc="pw:investigator:C Madeup")
        self.assertEqual([u["ra"]["role"], u["rb"]["role"], u["rc"]["role"]], ["admin", "user", "investigator"])

    def test_role_text_is_not_rewritten_so_permissions_do_not_change(self):
        u = self.users_with(rx="pw-one:Admin:Rex Madeup", rz="pw-three: admin :Rez Madeup")
        self.assertEqual(u["rx"]["role"], "Admin")          # still not exactly "admin": same access as today
        self.assertEqual(u["rz"]["role"], " admin ")

    def test_only_exact_admin_is_an_administrator_at_login(self):
        with env_with(rx="pw-rx-madeup:Admin:Rex Madeup", ry="pw-ry-madeup:investigator:Ray Madeup",
                      rw="pw-rw-madeup:admin:Rew Madeup"):
            roles = {}
            for i, (name, pw) in enumerate((("rx", "pw-rx-madeup"), ("ry", "pw-ry-madeup"), ("rw", "pw-rw-madeup"))):
                r = self.login(name, pw, ip=f"8.8.{i + 20}.1")
                self.assertEqual(r.status_code, 200)
                roles[name] = r.get_json()["role"]
        self.assertEqual(roles, {"rx": "Admin", "ry": "investigator", "rw": "admin"})
        self.assertFalse(main.get_users()["alice"]["role"] == "admin")

    def test_unknown_or_empty_role_is_not_an_account(self):
        u = self.users_with(rq="pw:superuser:Q Madeup", rr="pw::R Madeup", rs="pw:administrator:S Madeup")
        for n in ("rq", "rr", "rs"):
            self.assertNotIn(n, u)

    def test_run_command_is_refused_by_name_in_any_case_and_cannot_log_in(self):
        for var in ("RUN_COMMAND", "Run_Command"):
            with mock.patch.dict(os.environ, {"USER_" + var: "cmd-pw-madeup:admin:Cmd Madeup"}):
                self.assertNotIn("run_command", main.get_users())
                self.assertEqual(self.login("run_command", "cmd-pw-madeup", ip="8.8.30.1").status_code, 401)
                self.assertIn("USER_RUN_COMMAND (blocked name)", main.startup_account_line().upper().replace("BLOCKED NAME", "blocked name"))

    def test_other_rules_empty_password_empty_name_odd_username(self):
        u = self.users_with(rt=":user:T Madeup", ru="pw:user:  ", **{"bad-name": "pw:user:V Madeup"})
        self.assertNotIn("rt", u)
        self.assertNotIn("ru", u)
        self.assertNotIn("bad-name", u)
        self.assertNotIn("x" * 33, self.users_with(**{"x" * 33: "pw:user:W Madeup"}))

    def test_skipped_settings_show_by_name_and_reason_only_never_a_value(self):
        with env_with(rq="zz-secret-pw:superuser:Q Madeup"):
            line = main.startup_account_line()
        self.assertIn("USER_RQ (role not on the list)", line)
        for bad in ("zz-secret-pw", "superuser", "Q Madeup"):
            self.assertNotIn(bad, line)

    def test_health_counts_refused_settings_and_odd_admin_spelling_without_names(self):
        with env_with(rq="pw:superuser:Q Madeup", rx="pw:Admin:X Madeup"):
            r = self.client.get("/api/health")
        info = r.get_json()["user_settings"]
        self.assertEqual(info, {"not_loaded": 1, "admin_spelled_differently": 1})
        self.assertNotIn("RQ", r.get_data(as_text=True).upper().replace("REQUEST", ""))

    def test_existing_four_test_accounts_still_load(self):
        self.assertEqual(len(main.get_users()), 4)

    def test_make_hash_accepts_investigator_and_keeps_pasted_role_text(self):
        for pasted_role in ("investigator", "Admin", " admin "):
            seq = iter([f"mh-pass-madeup:{pasted_role}:Mh Madeup"])
            value, role, _ = make_hash.build_value(prompt_secret=lambda *_: next(seq), prompt=lambda *_: "")
            self.assertEqual(role, pasted_role)
            self.assertTrue(value.endswith(f":{pasted_role}:Mh Madeup"))
        seq = iter(["", "new-pw-madeup", "new-pw-madeup"])
        answers = iter(["Investigator", "Mh Madeup"])
        value, role, _ = make_hash.build_value(prompt_secret=lambda *_: next(seq), prompt=lambda *_: next(answers))
        self.assertEqual(role, "investigator")

    def test_make_hash_refuses_a_role_off_the_list(self):
        seq = iter(["mh-pass-madeup:superuser:Mh Madeup"])
        with self.assertRaises(SystemExit):
            make_hash.build_value(prompt_secret=lambda *_: next(seq), prompt=lambda *_: "")

    def test_access_is_unchanged_only_exact_admin_reaches_admin_features(self):
        """Deep check is admin-only. Capitals or other roles load as accounts but get no admin access, as before."""
        with env_with(rx="pw-rx-madeup:Admin:Rex Madeup", ry="pw-ry-madeup:investigator:Ray Madeup",
                      rw="pw-rw-madeup:admin:Rew Madeup"):
            codes = {}
            for i, (name, pw) in enumerate((("rx", "pw-rx-madeup"), ("ry", "pw-ry-madeup"), ("rw", "pw-rw-madeup"))):
                tok = self.login(name, pw, ip=f"8.8.{i + 40}.1").get_json()["token"]
                with mock.patch.object(main, "run_deep_check", side_effect=RuntimeError("stop here")):
                    try:
                        codes[name] = self.client.post("/api/admin/deep-check", json={"token": tok}).status_code
                    except RuntimeError:
                        codes[name] = "reached the deep check"
        self.assertEqual(codes["rx"], 403)
        self.assertEqual(codes["ry"], 403)
        self.assertNotEqual(codes["rw"], 403)

    def test_startup_line_never_shows_a_role_in_any_form(self):
        with env_with(rv="pw-rv-madeup:investigator:Rv Madeup"):
            line = main.startup_account_line()
        self.assertIn("USER_RV", line)
        self.assertNotIn("investigator", line.lower())
        self.assertNotIn("rv madeup", line.lower())
