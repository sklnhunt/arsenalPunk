"""A small dependency-aware task scheduler.

The pipeline's stages stay the unit of resume. Inside a stage, independent work can
be submitted as tasks: the scheduler runs up to `workers` of them, never two tasks
for the same host at once, records each in the store's task/event ledger, and stops
starting new work when one task fails. A task is a no-argument callable; its result
is kept in the returned mapping.

This is the foundation for the agent layer: the planner will submit tasks here
instead of calling stage functions directly. It deliberately does not know about
scope, tools, or the target: those stay in the code that builds the tasks.
"""
from __future__ import annotations

import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class Task:
    id: str
    fn: Callable[[], Any]
    deps: tuple[str, ...] = ()
    host: str | None = None
    kind: str = "task"
    target: str | None = None
    data: dict = field(default_factory=dict)


class Scheduler:
    def __init__(self, workers: int = 1, store=None, stage: str | None = None,
                 cancel: threading.Event | None = None):
        self.workers = max(1, int(workers))
        self.store = store
        self.stage = stage
        self.cancel = cancel or threading.Event()

    def _started(self, task: Task):
        if self.store is not None:
            self.store.task_started(task.id, self.stage or "", task.kind,
                                    task.target, task.host, task.data)

    def _finished(self, task: Task, status: str, error: str | None = None):
        if self.store is not None:
            self.store.task_finished(task.id, status, error)

    def run(self, tasks) -> dict[str, Any]:
        tasks = list(tasks)
        by_id: dict[str, Task] = {}
        for task in tasks:
            if task.id in by_id:
                raise ValueError(f"duplicate task id: {task.id}")
            by_id[task.id] = task
        for task in tasks:
            for dep in task.deps:
                if dep not in by_id:
                    raise ValueError(f"task {task.id} depends on unknown task {dep}")

        remaining = {t.id: len(t.deps) for t in tasks}
        dependents: dict[str, list[str]] = {t.id: [] for t in tasks}
        for task in tasks:
            for dep in task.deps:
                dependents[dep].append(task.id)
        ready = [t.id for t in tasks if not t.deps]
        running: dict = {}
        active_hosts: set[str] = set()
        results: dict[str, Any] = {}
        failure: BaseException | None = None

        with ThreadPoolExecutor(max_workers=self.workers,
                                thread_name_prefix="arsenal-task") as pool:
            while ready or running:
                launch = failure is None and not self.cancel.is_set()
                while launch and len(running) < self.workers:
                    pick = next((i for i, tid in enumerate(ready)
                                 if by_id[tid].host is None
                                 or by_id[tid].host not in active_hosts), None)
                    if pick is None:
                        break
                    task = by_id[ready.pop(pick)]
                    if task.host is not None:
                        active_hosts.add(task.host)
                    self._started(task)
                    running[pool.submit(task.fn)] = task
                if not running:
                    break
                done, _ = wait(running, timeout=0.2,
                               return_when=FIRST_COMPLETED)
                for fut in done:
                    task = running.pop(fut)
                    if task.host is not None:
                        active_hosts.discard(task.host)
                    try:
                        results[task.id] = fut.result()
                    except BaseException as exc:      # noqa: BLE001 — propagated below
                        if failure is None:
                            failure = exc
                        self._finished(task, "failed", exc)
                        self.cancel.set()
                    else:
                        self._finished(task, "done")
                    for dependent in dependents[task.id]:
                        remaining[dependent] -= 1
                        if remaining[dependent] == 0:
                            ready.append(dependent)

        if failure is not None:
            raise failure
        if len(results) < len(by_id) and not self.cancel.is_set():
            raise ValueError("task graph could not be scheduled (cycle or blocked host)")
        return results
