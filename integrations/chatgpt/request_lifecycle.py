"""One bounded caller wait with retained ownership of a possibly blocked worker.

No thread can be forcibly cancelled safely here. A timed-out/cancelled operation
quarantines this instance until explicit reconciliation observes worker exit.
Native cleanup UNKNOWN additionally requires owning-host stop; recording the
failure or stopping the Python worker cannot reopen that quarantined instance.
Startup, read, client cleanup and failure sink all occupy that same single slot.
No executor queue, automatic retry, detached replacement worker or listener.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import math
import threading
import time
from typing import Any, Callable


class RequestFailure(RuntimeError):
    def __init__(self, code, *, observation):
        super().__init__(code)
        self.observation = observation


@dataclass
class _Call:
    deadline: float
    cancel: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None
    evidence_thread: threading.Thread | None = None
    read_worker_stop_observed: bool = False
    result: Any = None
    original: BaseException | None = None
    sink_error: BaseException | None = None
    sink_acknowledged: bool = False
    sink_offered: bool = False
    waiter_active: bool = True
    stage: str = "CREATED"
    abandoned: bool = False
    native_cleanup_unknown: bool = False


class BoundedRequestLifecycle:
    """Use from one asyncio loop; work/sink run on owned daemon threads.

    A delivery-side failure can need one evidence-only continuation, after the
    read worker has been observed stopped and joined. It retains the same slot,
    never repeats the read and never offers an existing failure to its sink twice.

    Daemon is not a shutdown proof or durable evidence guarantee. The embedding
    process must remain alive for reconciliation or use its existing OS supervisor.
    Permanently blocked I/O/sink needs that supervisor; no new one is created here.
    """

    def __init__(self, *, maximum_seconds=30.0, clock=time.monotonic):
        if (type(maximum_seconds) not in (int, float) or not math.isfinite(maximum_seconds)
                or not 0 < maximum_seconds <= 120 or not callable(clock)):
            raise ValueError("FINITE_REQUEST_BOUND_REQUIRED")
        self.maximum_seconds, self.clock = maximum_seconds, clock
        self._state = "NEW"
        self._call = None
        self._lock = threading.Lock()

    def start(self):
        with self._lock:
            if self._state != "NEW":
                raise ValueError("LIFECYCLE_CANNOT_RESTART")
            self._state = "OPEN"

    def _snapshot(self, call):
        thread = call.evidence_thread or call.thread
        alive = thread is not None and thread.is_alive()
        pending = call.waiter_active and call.original is None
        result = {"worker": ("UNKNOWN_STILL_ACTIVE" if alive or pending else
                           "OBSERVED_STOPPED" if thread is not None and thread.ident is not None
                           else "NOT_STARTED"),
                "read_worker_stop_observed": call.read_worker_stop_observed,
                "delivery_finalization_pending": pending,
                "stage": call.stage, "result_used": False,
                "failure_recording": "ACKNOWLEDGED" if call.sink_acknowledged else "UNKNOWN",
                "automatic_retry": False, "admission": self._state}
        if call.native_cleanup_unknown:
            result["native_cleanup"] = "UNKNOWN_OWNING_HOST_STOP_REQUIRED"
        return result

    async def invoke(self, work: Callable, retain_failure: Callable, *, seconds=None,
                     delivery_check: Callable | None = None):
        """Read once and optionally check current delivery authority before return.

        delivery_check is a quick synchronous, non-I/O callback on the caller's
        loop. It must be bounded; this method cannot preempt a blocking callback.
        Its failure retains the completed readback through this operation's sink.
        """
        duration = self.maximum_seconds if seconds is None else min(seconds, self.maximum_seconds)
        if (type(duration) not in (int, float) or not math.isfinite(duration) or duration <= 0
                or not callable(work) or not callable(retain_failure)
                or (delivery_check is not None and not callable(delivery_check))):
            raise ValueError("FINITE_REQUEST_AND_CALLBACKS_REQUIRED")
        with self._lock:
            if self._state != "OPEN" or self._call is not None:
                raise RequestFailure("APPLICATION_BUSY_OR_CLOSED", observation={
                    "admission": self._state, "automatic_retry": False})
            call = _Call(self.clock() + duration)
            self._call = call

        try:
            def checkpoint():
                if call.cancel.is_set() or self.clock() >= call.deadline:
                    raise TimeoutError("APPLICATION_REQUEST_CANCELLED_OR_EXPIRED")

            def retain_original():
                # Only the owned thread invokes a sink; reconciliation never retries.
                if call.sink_offered:
                    return
                # A saved failure and a stopped Python thread cannot attest that
                # native handles closed. Capture this before an external sink can
                # mutate the exception; this lifecycle has no host-stop/clear API.
                if getattr(call.original, 'application_tool_native_cleanup_unknown', False) is True:
                    call.native_cleanup_unknown = True
                    with self._lock:
                        if self._state == "OPEN":
                            self._state = "QUARANTINED"
                call.sink_offered = True
                call.stage = "FAILURE_SINK"
                try:
                    call.sink_acknowledged = retain_failure(call.original) is True
                except BaseException as sink_error:
                    call.sink_error = sink_error
                    call.original.application_tool_sink_error = sink_error
                call.original.application_tool_failure_acknowledged = call.sink_acknowledged
                call.stage = "FAILED"

            def abandon():
                call.cancel.set()
                call.abandoned = True
                with self._lock:
                    if self._state == "OPEN":
                        self._state = "QUARANTINED"

            def retain_delivery_failure(original):
                # The first worker must be stopped/joined before a sink continuation
                # is created. Keep its identity and stop observation separately.
                if call.original is not None or call.sink_offered:
                    return
                if not call.read_worker_stop_observed or call.thread.is_alive():
                    raise RuntimeError("READ_WORKER_STOP_OBSERVATION_REQUIRED")
                call.original = original
                original.application_tool_readback = call.result
                original.application_tool_failure_acknowledged = False
                call.stage = "FAILURE_SINK_STARTING"
                try:
                    call.evidence_thread = threading.Thread(target=retain_original,
                        name="ca-mcp-owned-evidence", daemon=True)
                    call.evidence_thread.start()
                except BaseException as error:
                    # Starting a sink is not a retention acknowledgement. Preserve
                    # the delivery failure/result rather than replacing it with this
                    # independent inability to start its evidence continuation.
                    original.application_tool_sink_start_error = error
                    call.stage = "FAILURE_SINK_START_FAILED"
                    abandon()
                    if isinstance(original, Exception) and not isinstance(error, Exception):
                        error.application_tool_original_failure = original
                        raise

            async def wait_owned(thread):
                while thread.is_alive():
                    remaining = call.deadline - self.clock()
                    if remaining <= 0:
                        abandon()
                        raise RequestFailure("APPLICATION_DEADLINE_OUTCOME_UNKNOWN",
                                             observation=self._snapshot(call))
                    await asyncio.sleep(min(.005, remaining))
                if thread.ident is not None:
                    thread.join(timeout=0)

            def run():
                try:
                    call.stage = "STARTUP_READ_CLEANUP"
                    checkpoint()
                    result = work(call.deadline, call.cancel, checkpoint)
                    try:
                        checkpoint()
                    except BaseException as late:
                        late.application_tool_readback = result
                        raise
                    call.result = result
                    call.stage = "COMPLETED"
                except BaseException as original:
                    call.original = original
                    retain_original()

            call.thread = threading.Thread(target=run, name="ca-mcp-owned-read", daemon=True)
            try:
                call.thread.start()
            except BaseException as error:
                call.original = error
                call.stage = "THREAD_START_FAILED"
                with self._lock:
                    self._state = "QUARANTINED"
                raise
            try:
                await wait_owned(call.thread)
                call.read_worker_stop_observed = True
                if call.original is None:
                    try:
                        if call.abandoned or call.cancel.is_set() or self._state != "OPEN":
                            raise TimeoutError("APPLICATION_STOPPED_RESULT_WITHHELD")
                        if self.clock() >= call.deadline:
                            raise TimeoutError("APPLICATION_RESULT_EXPIRED_BEFORE_DELIVERY")
                        if delivery_check is not None:
                            delivery_check()
                        if self.clock() >= call.deadline:
                            raise TimeoutError("APPLICATION_RESULT_EXPIRED_BEFORE_DELIVERY")
                    except BaseException as original:
                        retain_delivery_failure(original)
                if call.evidence_thread is not None and not call.abandoned:
                    await wait_owned(call.evidence_thread)
                if self.clock() >= call.deadline:
                    abandon()
                    retain_delivery_failure(TimeoutError("APPLICATION_RESULT_EXPIRED_BEFORE_DELIVERY"))
                    raise RequestFailure("APPLICATION_DEADLINE_OUTCOME_UNKNOWN",
                                         observation=self._snapshot(call))
            except asyncio.CancelledError as cancellation:
                abandon()
                if not call.thread.is_alive() and call.original is None:
                    call.thread.join(timeout=0)
                    call.read_worker_stop_observed = True
                    retain_delivery_failure(cancellation)
                cancellation.application_request_observation = self._snapshot(call)
                raise
            with self._lock:
                # Shutdown may have requested cancellation concurrently.
                if ((self._state != "OPEN" or call.abandoned or self._call is not call)
                        and call.original is None):
                    raise RequestFailure("APPLICATION_STOPPED_RESULT_WITHHELD", observation=self._snapshot(call))
                if call.original is not None and (not call.sink_acknowledged
                        or call.native_cleanup_unknown or call.abandoned or self._state != "OPEN"):
                    if self._state == "OPEN":
                        self._state = "QUARANTINED"
                else:
                    self._call = None
            if call.original is not None:
                if not isinstance(call.original, Exception):
                    raise call.original
                if call.sink_error is not None and not isinstance(call.sink_error, Exception):
                    call.sink_error.application_tool_original_failure = call.original
                    raise call.sink_error
                failure = RequestFailure("APPLICATION_READ_FAILED", observation=self._snapshot(call))
                # Retained locally, never copied to tool text/structured output.
                failure.original = call.original
                raise failure from None
            return call.result
        finally:
            call.waiter_active = False

    def reconcile(self):
        """Explicit observer, not resubmission; late results are never returned."""
        with self._lock:
            call = self._call
            if call is None:
                return {"worker": "NONE", "admission": self._state, "automatic_retry": False}
            if call.waiter_active:
                result = self._snapshot(call)
                result["reconciliation"] = "CALLER_STILL_OWNS_OPERATION"
                return result
            thread = call.evidence_thread or call.thread
            if thread is not None and thread.is_alive():
                return self._snapshot(call)
            if thread is not None and thread.ident is not None:
                thread.join(timeout=0)
            result = self._snapshot(call)
            if call.native_cleanup_unknown:
                result["reconciliation"] = "NATIVE_CLEANUP_UNKNOWN_OWNING_HOST_STOP_REQUIRED"
                return result
            # Do not lose unacknowledged original failure; keep it for the owner.
            if call.original is not None and not call.sink_acknowledged:
                result["reconciliation"] = "LOCAL_FAILURE_ACKNOWLEDGEMENT_REQUIRED"
                return result
            self._call = None
            if self._state == "QUARANTINED":
                self._state = "OPEN"
            result["admission"] = self._state
            result["reconciliation"] = "WORKER_STOP_OBSERVED_NO_RESULT_REPLAY"
            return result

    async def shutdown(self, *, seconds=1.0):
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or not 0 <= seconds <= 5:
            raise ValueError("FINITE_SHUTDOWN_BOUND_REQUIRED")
        with self._lock:
            self._state = "DRAINING"
            call = self._call
            if call is not None:
                call.abandoned = True
                call.cancel.set()
        deadline = self.clock() + seconds
        while call is not None:
            thread = call.evidence_thread or call.thread
            if thread is None or not thread.is_alive():
                break
            left = deadline - self.clock()
            if left <= 0:
                return self._snapshot(call)
            await asyncio.sleep(min(.005, left))
        if call is not None:
            if call.thread is not None and call.thread.ident is not None and not call.thread.is_alive():
                call.thread.join(timeout=0)
                call.read_worker_stop_observed = True
            if call.waiter_active and call.original is None:
                # A stopped read may still need a delivery-failure sink. The
                # waiter owns finalization; do not claim stop or wait on the
                # very caller that may currently be observing this shutdown.
                return self._snapshot(call)
        with self._lock:
            if call is not None and call.native_cleanup_unknown:
                self._state = "QUARANTINED"
                return self._snapshot(call)
            self._state = "CLOSED"
        return self._snapshot(call) if call is not None else {
            "worker": "NONE", "admission": "CLOSED", "automatic_retry": False}
