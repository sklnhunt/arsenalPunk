"""Scheduler tests: dependencies, host lanes, failures and the task ledger."""
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal.scheduler import Scheduler, Task
from arsenal.store import Store


class TestScheduling(unittest.TestCase):
    def test_dependencies_run_first(self):
        order = []
        done = Scheduler(workers=2).run([
            Task("b", lambda: order.append("b") or "B", deps=("a",)),
            Task("a", lambda: order.append("a") or "A"),
        ])
        self.assertEqual(done, {"a": "A", "b": "B"})
        self.assertEqual(order, ["a", "b"])

    def test_independent_tasks_really_run_at_once(self):
        both = threading.Barrier(2)

        def wait():
            both.wait(timeout=3)
            return "ok"

        done = Scheduler(workers=2).run([
            Task("a", wait), Task("b", wait)])
        self.assertEqual(done, {"a": "ok", "b": "ok"})

    def test_two_tasks_for_one_host_do_not_overlap(self):
        active = set()
        overlaps = []
        lock = threading.Lock()

        def work(name):
            with lock:
                if active:
                    overlaps.append(name)
                active.add(name)
            time.sleep(0.05)
            with lock:
                active.discard(name)

        Scheduler(workers=2).run([
            Task("a", lambda: work("a"), host="one"),
            Task("b", lambda: work("b"), host="one"),
        ])
        self.assertEqual(overlaps, [])

    def test_a_failure_stops_new_work_and_is_raised(self):
        ran = []

        def bad():
            time.sleep(0.05)
            raise ValueError("boom")

        tasks = [
            Task("bad", bad),
            Task("later", lambda: ran.append("later"), deps=("bad",)),
        ]
        with self.assertRaises(ValueError):
            Scheduler(workers=2).run(tasks)
        self.assertEqual(ran, [])

    def test_a_cycle_is_refused(self):
        with self.assertRaises(ValueError):
            Scheduler().run([
                Task("a", lambda: None, deps=("b",)),
                Task("b", lambda: None, deps=("a",)),
            ])

    def test_the_store_gets_the_task_and_event_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(Path(d) / "assets.db")
            self.addCleanup(store.close)
            Scheduler(workers=2, store=store, stage="lab").run([
                Task("a", lambda: 1, host="one", kind="discover_host", target="http://one"),
                Task("b", lambda: 2, host="two", kind="discover_host", target="http://two"),
            ])
            rows = {r["task_id"]: r for r in store.task_rows()}
            self.assertEqual({k: r["status"] for k, r in rows.items()},
                             {"a": "done", "b": "done"})
            self.assertEqual(rows["a"]["stage"], "lab")
            self.assertEqual(rows["a"]["kind"], "discover_host")
            starts = store.db.execute(
                "SELECT message FROM events WHERE kind='task.started'").fetchall()
            self.assertEqual([r[0] for r in starts], ["discover_host", "discover_host"])
            finishes = store.db.execute(
                "SELECT message FROM events WHERE kind='task.finished'").fetchall()
            self.assertEqual(sorted(r[0] for r in finishes), ["done", "done"])

    def test_a_failed_task_is_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(Path(d) / "assets.db")
            self.addCleanup(store.close)

            def boom():
                raise RuntimeError("bad task")

            with self.assertRaises(RuntimeError):
                Scheduler(store=store, stage="lab").run([Task("a", boom)])
            row = store.task_rows()[0]
            self.assertEqual(row["status"], "failed")
            self.assertIn("bad task", row["error"])


if __name__ == "__main__":
    unittest.main()
