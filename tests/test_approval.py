"""Tests for asking a human later: check_call(..., defer_ask=True) and finish_approval.

The proxy and the hook cannot block inside check_call while a human thinks:
the answer arrives later, on another path. So check_call can hand back a
pending decision, and finish_approval turns the answer into the final one.
"""

import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from support import POLICY, audit_records, without_ref
from agent_sentinel import Decision, Firewall, Policy, audit_chain
from agent_sentinel import firewall as firewall_module
from agent_sentinel.policy import NOT_PERMITTED

EMAIL = {"to": "a@example.com"}


def read_audit(path):
    return audit_records(Path(path))


class PendingDecisions(unittest.TestCase):
    def test_an_ask_becomes_pending_without_calling_the_approver(self):
        called = []
        firewall = Firewall(POLICY, approver=lambda *a: called.append(a) or True)
        decision = firewall.check_call("send_email", EMAIL, defer_ask=True)
        self.assertTrue(decision.pending)
        self.assertFalse(decision.allowed)
        self.assertFalse(decision)  # code that ignores `pending` treats it as a refusal
        self.assertEqual(called, [])
        self.assertEqual(decision.rule, "tools.send_email")
        self.assertRegex(decision.ref, r"\A[0-9a-f]{8}\Z")
        self.assertIn("waiting for approval", decision.reason)

    def test_without_an_approver_an_ask_can_still_be_deferred(self):
        self.assertTrue(Firewall(POLICY).check_call("send_email", EMAIL, defer_ask=True).pending)

    def test_only_an_ask_is_ever_pending(self):
        firewall = Firewall(POLICY)
        allowed = firewall.check_call("read_file", {"path": "a.txt"}, defer_ask=True)
        blocked = firewall.check_call("delete_file", {"path": "a.txt"}, defer_ask=True)
        self.assertEqual((allowed.allowed, allowed.pending), (True, False))
        self.assertEqual((blocked.allowed, blocked.pending), (False, False))

    def test_the_secret_guard_and_the_policy_run_before_anything_is_pending(self):
        firewall = Firewall(POLICY)
        bad_address = firewall.check_call("send_email", {"to": "x@evil.example"}, defer_ask=True)
        secret = firewall.check_call("send_email", {"to": "a@example.com", "body": "ghp_" + "a1B2c3D4e5" * 4},
                                     defer_ask=True)
        self.assertFalse(bad_address.pending or secret.pending)
        self.assertEqual(secret.rule, "secrets")

    def test_the_rate_limit_is_counted_before_the_call_is_pending(self):
        policy = Policy.from_dict({"tools": {"send": {"action": "ask", "max_calls_per_minute": 1}}})
        firewall = Firewall(policy)
        self.assertTrue(firewall.check_call("send", {}, defer_ask=True).pending)
        second = firewall.check_call("send", {}, defer_ask=True)
        self.assertEqual((second.pending, second.rule), (False, "tools.send.max_calls_per_minute"))

    def test_monitor_mode_never_waits(self):
        decision = Firewall(POLICY, monitor=True).check_call("send_email", EMAIL, defer_ask=True)
        self.assertEqual((decision.allowed, decision.pending), (True, False))

    def test_a_pending_decision_cannot_be_allowed(self):
        with self.assertRaises(ValueError):
            Decision(True, "x", pending=True)

    def test_a_pending_decision_carries_the_digest_of_the_call_to_show_with_the_question(self):
        firewall = Firewall(POLICY)
        pending = firewall.check_call("send_email", {"to": "a@example.com", "subject": "Lunch"}, defer_ask=True)
        written = b'["send_email",{"subject":"Lunch","to":"a@example.com"}]'
        self.assertEqual(pending.call_digest, hashlib.sha256(written).hexdigest()[:16])
        other = firewall.check_call("send_email", {"to": "a@example.com", "subject": "lunch"}, defer_ask=True)
        self.assertNotEqual(other.call_digest, pending.call_digest)
        # Only a call that waits for a person has one.
        self.assertIsNone(firewall.check_call("read_file", {"path": "a.txt"}, defer_ask=True).call_digest)
        self.assertIsNone(firewall.check_call("delete_file", {"path": "a.txt"}, defer_ask=True).call_digest)

    def test_arguments_json_cannot_write_wait_without_a_digest(self):
        # bytes reach the checks as they are (only a library caller can pass them); no digest could stand for them.
        policy = Policy.from_dict({"tools": {"upload": "ask"}})
        pending = Firewall(policy).check_call("upload", {"data": b"\x00\x01"}, defer_ask=True)
        self.assertEqual((pending.pending, pending.call_digest), (True, None))


class FinishingAnApproval(unittest.TestCase):
    def setUp(self):
        self.firewall = Firewall(POLICY)
        self.pending = self.firewall.check_call("send_email", EMAIL, defer_ask=True)

    def test_exactly_true_approves(self):
        final = self.firewall.finish_approval(self.pending, True, "dialog")
        self.assertTrue(final.allowed)
        self.assertFalse(final.pending)
        self.assertEqual((final.rule, final.call_id), ("tools.send_email", self.pending.call_id))
        self.assertIn("approved by dialog", final.reason)

    def test_anything_else_refuses_and_keeps_the_reference(self):
        for answer in (False, None, 1, "yes", "true", [True]):
            with self.subTest(answer=answer):
                firewall = Firewall(POLICY)  # a new one each time: send_email allows 5 calls a minute
                pending = firewall.check_call("send_email", EMAIL, defer_ask=True)
                final = firewall.finish_approval(pending, answer, "elicitation")
                self.assertFalse(final.allowed)
                self.assertEqual(final.ref, pending.ref)
                self.assertTrue(final.public_reason.endswith(f"(ref {pending.ref})"))
                self.assertEqual(without_ref(final.public_reason), NOT_PERMITTED)
                self.assertNotIn("elicitation", final.public_reason)

    def test_a_decision_can_be_finished_only_once(self):
        self.assertFalse(self.firewall.finish_approval(self.pending, False, "timeout").allowed)
        late = self.firewall.finish_approval(self.pending, True, "dialog")
        self.assertFalse(late.allowed)
        self.assertIn("not waiting", late.reason)

    def test_a_pending_decision_from_another_firewall_is_refused(self):
        other = Firewall(POLICY).check_call("send_email", EMAIL, defer_ask=True)
        self.assertFalse(self.firewall.finish_approval(other, True, "dialog").allowed)

    def test_a_copy_of_a_pending_decision_is_refused(self):
        import dataclasses

        copy = dataclasses.replace(self.pending)
        self.assertFalse(self.firewall.finish_approval(copy, True, "dialog").allowed)
        self.assertTrue(self.firewall.finish_approval(self.pending, True, "dialog").allowed)

    def test_only_a_pending_decision_can_be_finished(self):
        allowed = self.firewall.check_call("read_file", {"path": "a.txt"})
        for decision in (allowed, Decision(False, "x"), "pending", None):
            with self.subTest(decision=decision):
                with self.assertRaises(ValueError):
                    self.firewall.finish_approval(decision, True, "dialog")

    def test_the_oldest_waiting_call_is_forgotten_and_then_refused(self):
        with mock.patch.object(firewall_module, "MAX_PENDING_APPROVALS", 2):
            first = self.firewall.check_call("send_email", EMAIL, defer_ask=True)
            for _ in range(2):
                self.firewall.check_call("send_email", EMAIL, defer_ask=True)
        self.assertFalse(self.firewall.finish_approval(self.pending, True, "dialog").allowed)
        self.assertFalse(self.firewall.finish_approval(first, True, "dialog").allowed)

    def test_monitor_mode_does_not_turn_a_refused_or_unmatched_answer_into_an_approval(self):
        # Monitor mode lifts what the policy would block. A human's "no", or an answer
        # for a call this firewall is not waiting for, is not a policy block.
        foreign = Firewall(POLICY).check_call("send_email", EMAIL, defer_ask=True)
        monitor = Firewall(POLICY, monitor=True)
        self.assertFalse(monitor.finish_approval(foreign, True, "dialog").allowed)
        self.firewall.monitor = True  # switched on while the call waited
        final = self.firewall.finish_approval(self.pending, False, "dialog")
        self.assertFalse(final.allowed)
        self.assertEqual(final.ref, self.pending.ref)

    def test_a_refusal_says_whether_anyone_was_asked(self):
        # "refused": a person or program said no, or let the time run out. "unavailable": nobody could be asked.
        refused = self.firewall.finish_approval(self.pending, False, "dialog (no answer within 120 seconds)")
        nobody = Firewall(POLICY)
        pending = nobody.check_call("send_email", EMAIL, defer_ask=True)
        unavailable = nobody.finish_approval(pending, False, "nobody (dialog: no display)", asked=False)
        self.assertEqual((refused.allowed, refused.approval), (False, "refused"))
        self.assertEqual((unavailable.allowed, unavailable.approval, unavailable.ref),
                         (False, "unavailable", pending.ref))

    def test_a_hostile_approver_label_is_made_printable_and_short(self):
        final = self.firewall.finish_approval(self.pending, False, "dia\x1b[2Jlog" + "x" * 1000)
        self.assertNotIn("\x1b", final.reason)
        self.assertLess(len(final.reason), 400)

    def test_answers_from_two_threads_finish_the_call_once(self):
        results = []
        threads = [
            threading.Thread(target=lambda: results.append(self.firewall.finish_approval(self.pending, True, "t")))
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(1 for decision in results if decision.allowed), 1)


class FlowsWhileACallWaits(unittest.TestCase):
    POLICY = Policy.from_dict({
        "tools": {
            "fetch_page": {"action": "allow", "labels": ["untrusted"]},
            "read_file": {"action": "allow", "labels": ["private"]},
            "send_email": {"action": "ask", "labels": ["sink"]},
        },
        "flows": [{"after": ["untrusted", "private"], "action": "block"}],
    })

    def test_an_approved_call_is_refused_if_a_flow_now_blocks_it(self):
        firewall = Firewall(self.POLICY)
        pending = firewall.check_call("send_email", EMAIL, defer_ask=True)
        firewall.run("fetch_page", {"url": "u"}, lambda url: "page")
        firewall.run("read_file", {"path": "p"}, lambda path: "notes")
        final = firewall.finish_approval(pending, True, "dialog")
        self.assertFalse(final.allowed)
        self.assertEqual((final.rule, final.ref), ("flows[0]", pending.ref))
        self.assertIn("while the call waited", final.reason)

    def test_a_flow_that_asks_can_be_deferred_and_approved(self):
        policy = Policy.from_dict({
            "tools": {"fetch_page": {"action": "allow", "labels": ["untrusted"]},
                      "send_email": {"action": "allow", "labels": ["sink"]}},
            "flows": [{"after": ["untrusted"], "action": "ask"}],
        })
        firewall = Firewall(policy)
        firewall.run("fetch_page", {"url": "u"}, lambda url: "page")
        pending = firewall.check_call("send_email", EMAIL, defer_ask=True)
        self.assertEqual((pending.pending, pending.rule), (True, "flows[0]"))
        self.assertTrue(firewall.finish_approval(pending, True, "dialog").allowed)


class TheAuditTrail(unittest.TestCase):
    def test_the_wait_and_the_answer_are_both_recorded_with_one_call_id_and_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.jsonl"
            firewall = Firewall(POLICY, audit_path=audit)
            pending = firewall.check_call("send_email", EMAIL, defer_ask=True)
            firewall.finish_approval(pending, False, "dialog")
            asked, answered = read_audit(audit)
        self.assertEqual((asked["event"], asked["action"], asked["args"]), ("call", "ask", EMAIL))
        self.assertEqual((answered["event"], answered["action"]), ("approval", "block"))
        self.assertEqual(asked["call_id"], answered["call_id"])
        self.assertEqual(asked["ref"], answered["ref"])
        self.assertIn("refused by dialog", answered["reason"])
        self.assertNotIn("args", answered)

    def answered(self, approved, **how):
        """The records of one deferred call: (the pending decision, the final one, the wait, the answer)."""
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.jsonl"
            firewall = Firewall(POLICY, audit_path=audit, log_args=False)
            pending = firewall.check_call("send_email", EMAIL, defer_ask=True)
            final = firewall.finish_approval(pending, approved, "dialog (OK)", **how)
            return (pending, final, *read_audit(audit))

    def test_the_answer_is_recorded_with_the_digest_of_the_call_and_the_approver_that_was_asked(self):
        digest = hashlib.sha256(b'["send_email",{"to":"a@example.com"}]').hexdigest()[:16]
        for approved in (True, False):
            with self.subTest(approved=approved):
                pending, final, asked, answered = self.answered(approved, approver="dialog")
                self.assertEqual((pending.call_digest, final.call_digest, final.approver), (digest, digest, "dialog"))
                self.assertEqual((answered["event"], answered["approver"], answered["call_digest"]),
                                 ("approval", "dialog", digest))
                # The record of the wait names the same call, also when its arguments are not logged.
                self.assertEqual(asked["call_digest"], digest)
                self.assertNotIn("args", asked)
                self.assertNotIn("approver", asked)  # nobody had been asked yet

    def test_an_answer_that_names_no_approver_records_none(self):
        # Nobody could be asked, or a caller of its own (the hook, `check --history`) asked in its own way.
        _, final, _, answered = self.answered(False, asked=False)
        self.assertIsNone(final.approver)
        self.assertNotIn("approver", answered)
        self.assertIn("call_digest", answered)

    def test_a_hostile_approver_name_is_recorded_printable_and_short(self):
        _, final, _, answered = self.answered(False, approver="dia\x1b[2Jlog" + "x" * 1000)
        self.assertNotIn("\x1b", answered["approver"])
        self.assertLess(len(answered["approver"]), 100)

    def test_the_answer_is_recorded_with_how_long_it_took(self):
        # A command approver that always prints yes approves in a moment; the record lets the operator see it.
        for approved in (True, False):
            with self.subTest(approved=approved):
                _, final, asked, answered = self.answered(approved, approver="command", answer_seconds=0.0041234)
                self.assertEqual((final.answer_seconds, answered["answer_seconds"]), (0.004, 0.004))
                self.assertNotIn("answer_seconds", asked)
                self.assertLess(list(answered).index("call_digest"), list(answered).index("answer_seconds"))
        _, final, _, answered = self.answered(True, approver="dialog", answer_seconds=7)
        self.assertEqual(answered["answer_seconds"], 7.0)

    def test_an_answer_whose_time_is_not_known_records_none(self):
        # As every caller before 0.8.0 calls it, and for a time that is no time: the answer itself stands.
        for how in ({}, {"answer_seconds": None}, {"answer_seconds": -1.0}, {"answer_seconds": float("nan")},
                    {"answer_seconds": float("inf")}, {"answer_seconds": True}, {"answer_seconds": "0.5"},
                    {"answer_seconds": 10 ** 400}):
            with self.subTest(how=how):
                _, final, _, answered = self.answered(True, approver="command", **how)
                self.assertTrue(final.allowed)
                self.assertIsNone(final.answer_seconds)
                self.assertNotIn("answer_seconds", answered)

    def test_a_log_from_before_the_digest_still_verifies_with_the_new_records_after_it(self):
        # Before 0.6.1 an answer was recorded without "call_digest" and "approver". The chain covers each line as
        # it was written, so such a log keeps verifying when a newer proxy adds records that have them.
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.jsonl"
            with mock.patch.object(firewall_module, "_digest_to_show", return_value=None):
                old = Firewall(POLICY, audit_path=audit)
                old.finish_approval(old.check_call("send_email", EMAIL, defer_ask=True), False, "dialog (Cancel)")
            new = Firewall(POLICY, audit_path=audit)
            new.finish_approval(new.check_call("send_email", EMAIL, defer_ask=True), True, "dialog (OK)",
                                approver="dialog", answer_seconds=4.2)
            answers = [record for record in read_audit(audit) if record["event"] == "approval"]
            self.assertEqual(audit_chain.check_files([str(audit)]).state, audit_chain.INTACT)
        self.assertEqual([("call_digest" in record, record.get("approver")) for record in answers],
                         [(False, None), (True, "dialog")])

    def test_an_answer_for_a_call_that_is_not_waiting_is_recorded_without_a_digest_of_another_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.jsonl"
            firewall = Firewall(POLICY, audit_path=audit)
            foreign = Firewall(POLICY).check_call("send_email", {"to": "b@example.com"}, defer_ask=True)
            final = firewall.finish_approval(foreign, True, "dialog", approver="dialog")
            (answered,) = read_audit(audit)
        self.assertFalse(final.allowed)
        self.assertNotIn("call_digest", answered)  # this firewall never checked that call


if __name__ == "__main__":
    unittest.main()
