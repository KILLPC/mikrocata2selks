#!/usr/bin/env python3
"""Patch Suricata 8 library reload synchronization for the ICAP direct-packet API.

v2: Adds worker-registration lifecycle synchronization to the detection-context
replacement path. The v1 reload-sync gate serialized direct packet injection
against the det_ctx swap, but left a race between lazy worker-thread creation
(TmThreadAppend publishes the TV into tv_root before its FlowWorker slot_data /
det_ctx exists) and the reload's separate TmThreadCountThreadsByTmmFlags count +
tv_root enumeration. A worker created during a reload could (a) shift the count
between the count and the enumeration, tripping BUG_ON(i != no_of_detect_tvs),
or (b) be enumerated with slot_data == NULL, dereferencing NULL in
FlowWorkerGetDetectCtxPtr, or (c) be enumerated with a det_ctx that was never
bound, leaving a worker whose fw->detect_thread stays NULL so FlowWorker skips
Detect() entirely (rv=0 / X-Response-Info: continue with no error logged).

v2 fixes this by:
  * computing the swap-set count INSIDE the same tv_root_lock hold as the
    enumeration (consistent synchronized snapshot — requirement 2);
  * skipping partially-initialized / not-yet-spawned workers (slot_data == NULL
    or det_ctx == NULL) from the swap set — they bind to the current engine on
    their own spawn via DetectEngineThreadCtxInit (requirement 5);
  * preserving the v1 packet-injection gate (SCRunModeLibReloadSyncBegin/End)
    unchanged (requirement 3);
  * introducing NO new locks, NO forced gate resets, NO arbitrary timeouts, and
    NO additional fail-open behavior (requirements 4, 6);
  * leaving inspection policy and the hot-path packet processing untouched
    (requirement 7) — the change is confined to the reload swap path.

v3: Extends the v2 synchronization to the worker-lifecycle boundary itself.
While v2 made the reload's snapshot internally consistent (count + enumeration
share one tv_root_lock hold and a skip predicate), worker INITIALIZATION
(FlowWorkerThreadInit) and worker REGISTRATION (TmThreadAppend / slot_data
publication) still ran on ICAP request threads OUTSIDE the reload gate. The v1
packet-injection gate only serialized direct TmThreadsSlotProcessPkt() calls,
so a lazy worker created on a request-handling thread (suri_init_request_data /
request-end paths, which are not injection calls) could publish its TV and run
FlowWorkerThreadInit concurrently with the reload's tv_root_lock snapshot. The
v2 skip predicate already handles such workers correctly, but the synchronization
was implicit (a publish-after-init invariant) rather than explicit. In the rare
init-failure-after-swap case — a worker publishes slot_data, the reload swaps in
a new det_ctx, and a later FlowWorkerThreadInit step then fails and calls
FlowWorkerThreadDeinit — the Deinit would free the reload-swapped det_ctx and
leave the worker with detect_thread == NULL. That is not a crash (FlowWorker
skips detection when det_ctx == NULL) and not reachable in the current harness,
but it is an unsynchronized lifecycle transition.

v3 closes this by serializing worker CREATION against the reload swap phase:
  * a thread-local gate-depth counter (g_gate_depth) tracks whether the current
    thread already holds the reload gate;
  * suri_packet_gate_enter/leave maintain the depth (re-entrant safe);
  * suri_worker_gate_enter/leave acquire the reload gate ONLY when the current
    thread does not already hold it (depth == 0), so the already-gated
    InjectSinglePacket path (which holds the gate across GetThreadWorkerVars)
    does not deadlock on a recursive acquisition;
  * the worker-creation block of GetThreadWorkerVars (SCRunModeLibCreateThreadVars
    + TmThreadContinue + SCRunModeLibSpawnWorker) is wrapped in
    suri_worker_gate_enter/leave, so worker init + registration cannot interleave
    with the reload's tv_root_lock snapshot + det_ctx swap.
This makes worker initialization, registration and detection-context replacement
explicitly synchronized throughout a reload, while preserving the v2 snapshot
guarantees, the inspection policy, steady-state performance (the gate blocks only
during a reload), and the no-new-locks / no-timeouts / no-fail-open constraints.

This script runs inside the ICAP Docker builder after cloning both source trees.
It is intentionally strict: unexpected source layouts abort the image build.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

MARKER = "DamiNet ICAP library reload synchronization v3"


def fail(message: str) -> None:
    raise SystemExit(f"ERROR: {message}")


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        fail(f"{label}: expected exactly one source anchor, found {count}")
    return text.replace(old, new, 1)


def find_matching_brace(text: str, opening: int) -> int:
    """Return matching closing brace, ignoring C comments and string literals."""
    if text[opening] != "{":
        fail("internal parser error: opening position is not a brace")
    depth = 0
    state = "code"
    escaped = False
    i = opening
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "line_comment":
            if ch == "\n":
                state = "code"
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 1
        elif state in ("string", "char"):
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                state = "code"
        else:
            if ch == "/" and nxt == "/":
                state = "line_comment"
                i += 1
            elif ch == "/" and nxt == "*":
                state = "block_comment"
                i += 1
            elif ch == '"':
                state = "string"
            elif ch == "'":
                state = "char"
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    fail("unterminated C function body")
    return -1


def function_span(text: str, signature_pattern: str, label: str) -> tuple[int, int, int]:
    matches = list(re.finditer(signature_pattern, text, re.MULTILINE))
    if len(matches) != 1:
        fail(f"{label}: expected one function definition, found {len(matches)}")
    start = matches[0].start()
    brace = text.find("{", matches[0].end())
    if brace < 0:
        fail(f"{label}: function opening brace not found")
    end = find_matching_brace(text, brace)
    return start, brace, end


def patch_runmode_lib(root: Path) -> None:
    header = root / "src/runmode-lib.h"
    source = root / "src/runmode-lib.c"
    h = header.read_text(encoding="utf-8")
    c = source.read_text(encoding="utf-8")
    if MARKER in h or MARKER in c:
        fail("Suricata library reload API patch is already present")

    api = f"""
/* {MARKER}
 * Optional application barrier for library-mode packet processors that call
 * TmThreadsSlotProcessPkt() directly instead of consuming an input queue.
 */
typedef int (*SCRunModeLibReloadSyncLockFunc)(void *ctx);
typedef void (*SCRunModeLibReloadSyncUnlockFunc)(void *ctx);
int SCRunModeLibRegisterReloadSyncCallbacks(SCRunModeLibReloadSyncLockFunc lock_cb,
        SCRunModeLibReloadSyncUnlockFunc unlock_cb, void *ctx);
int SCRunModeLibReloadSyncCallbacksRegistered(void);
int SCRunModeLibReloadSyncBegin(void);
void SCRunModeLibReloadSyncEnd(void);
"""
    h = replace_once(h, "#endif /* SURICATA_RUNMODE_LIB_H */", api + "\n#endif /* SURICATA_RUNMODE_LIB_H */", "runmode-lib.h API declaration")

    impl = f"""

/* {MARKER} */
static SCRunModeLibReloadSyncLockFunc g_reload_sync_lock_cb = NULL;
static SCRunModeLibReloadSyncUnlockFunc g_reload_sync_unlock_cb = NULL;
static void *g_reload_sync_context = NULL;

/* Registration is performed once during library initialization, before the
 * Suricata main loop is released to service reload commands. */
int SCRunModeLibRegisterReloadSyncCallbacks(SCRunModeLibReloadSyncLockFunc lock_cb,
        SCRunModeLibReloadSyncUnlockFunc unlock_cb, void *ctx)
{{
    if (lock_cb == NULL || unlock_cb == NULL || g_reload_sync_lock_cb != NULL ||
            g_reload_sync_unlock_cb != NULL) {{
        return -1;
    }}
    g_reload_sync_context = ctx;
    g_reload_sync_unlock_cb = unlock_cb;
    g_reload_sync_lock_cb = lock_cb;
    return 0;
}}

int SCRunModeLibReloadSyncCallbacksRegistered(void)
{{
    return g_reload_sync_lock_cb != NULL && g_reload_sync_unlock_cb != NULL;
}}

int SCRunModeLibReloadSyncBegin(void)
{{
    if (!SCRunModeLibReloadSyncCallbacksRegistered()) {{
        return 0;
    }}
    return g_reload_sync_lock_cb(g_reload_sync_context);
}}

void SCRunModeLibReloadSyncEnd(void)
{{
    if (SCRunModeLibReloadSyncCallbacksRegistered()) {{
        g_reload_sync_unlock_cb(g_reload_sync_context);
    }}
}}
"""
    c += impl
    header.write_text(h, encoding="utf-8")
    source.write_text(c, encoding="utf-8")


def patch_detect_engine(root: Path) -> None:
    path = root / "src/detect-engine.c"
    text = path.read_text(encoding="utf-8")
    if MARKER in text:
        fail("detect-engine.c reload integration patch is already present")

    if '#include "runmode-lib.h"' not in text:
        text = replace_once(
            text,
            '#include "runmodes.h"',
            '#include "runmodes.h"\n#include "runmode-lib.h"',
            "detect-engine.c runmode-lib include",
        )

    # v2: replace the count + VLA + memset + enumeration + BUG_ON + swap + unlock
    # block with a synchronized-snapshot version. The block is bounded by the
    # unique '/* count detect threads in use */' comment and the first
    # 'SCMutexUnlock(&tv_root_lock);' that follows the 'BUG_ON(i !=
    # no_of_detect_tvs);' assertion. Both anchors are unique in suricata-8.0.8.
    start_marker = "    /* count detect threads in use */"
    if text.count(start_marker) != 1:
        fail(f"detect-engine.c: expected one count anchor, found {text.count(start_marker)}")
    si = text.index(start_marker)
    bug_on = "    BUG_ON(i != no_of_detect_tvs);"
    if text.count(bug_on) != 1:
        fail(f"detect-engine.c: expected one BUG_ON anchor, found {text.count(bug_on)}")
    bo = text.index(bug_on, si)
    unlock_stmt = "    SCMutexUnlock(&tv_root_lock);"
    ui = text.index(unlock_stmt, bo)
    block_end = ui + len(unlock_stmt)
    pristine_block = text[si:block_end]

    v2_block = f"""    /* {MARKER}: synchronized worker-registration snapshot.
     *
     * The v1 path counted FlowWorker threads with a separate
     * TmThreadCountThreadsByTmmFlags() call (which locks/unlocks tv_root_lock
     * internally) and then enumerated tv_root under a second tv_root_lock hold.
     * A lazy library worker created between those two acquisitions could shift
     * the count (tripping BUG_ON) or be observed with slot_data == NULL
     * (dereferencing NULL in FlowWorkerGetDetectCtxPtr) before its FlowWorker
     * slot had been initialized by SCRunModeLibSpawnWorker.
     *
     * v2 computes the swap-set count and performs the enumeration + det_ctx
     * swap under a SINGLE tv_root_lock hold, and skips workers whose FlowWorker
     * slot_data or det_ctx is not yet bound. Those workers bind to the current
     * (new) engine on their own spawn via DetectEngineThreadCtxInit, so skipping
     * them is correct and leak-free. The packet-injection barrier
     * (SCRunModeLibReloadSyncBegin/End) is acquired before the swap and released
     * after old contexts are freed, exactly as in v1. No new locks, no forced
     * gate resets, no arbitrary timeouts, no additional fail-open behavior. */
    bool reload_sync_locked = false;

    /* Pause direct library-mode packet injection for the short swap phase.
     * Rule parsing/building has already completed. */
    if (SCRunModeLibReloadSyncCallbacksRegistered()) {{
        const int sync_rc = SCRunModeLibReloadSyncBegin();
        if (sync_rc != 0) {{
            SCLogError("Library reload synchronization callback failed: %d", sync_rc);
            return -1;
        }}
        reload_sync_locked = true;
    }}

    /* Acquire tv_root_lock ONCE and take a consistent snapshot: count only
     * workers that are fully initialized (slot_data bound AND det_ctx non-NULL)
     * so the swap arrays are sized to the actual swappable set with no
     * count/enumeration mismatch and no NULL dereference. */
    SCMutexLock(&tv_root_lock);

    uint32_t no_of_detect_tvs = 0;
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {{
        if ((tv->tmm_flags & TM_FLAG_FLOWWORKER_TM) == 0) {{
            continue;
        }}
        for (TmSlot *s = tv->tm_slots; s != NULL; s = s->slot_next) {{
            TmModule *tm = TmModuleGetById(s->tm_id);
            if (!(tm->flags & TM_FLAG_FLOWWORKER_TM)) {{
                continue;
            }}
            void *fw = SC_ATOMIC_GET(s->slot_data);
            if (fw == NULL) {{
                /* worker appended but not yet spawned: skip (binds to current
                 * engine on its own spawn) */
                break;
            }}
            if (FlowWorkerGetDetectCtxPtr(fw) == NULL) {{
                /* FlowWorker slot initialized but det_ctx not bound (or already
                 * deinited during shutdown): skip */
                break;
            }}
            no_of_detect_tvs++;
            break;
        }}
    }}
    /* can be zero in unix socket mode, or when every worker is mid-creation */
    if (no_of_detect_tvs == 0) {{
        SCMutexUnlock(&tv_root_lock);
        if (reload_sync_locked) {{
            SCRunModeLibReloadSyncEnd();
            reload_sync_locked = false;
        }}
        return 0;
    }}

    /* prepare swap structures (sized to the in-lock snapshot count) */
    DetectEngineThreadCtx *old_det_ctx[no_of_detect_tvs];
    DetectEngineThreadCtx *new_det_ctx[no_of_detect_tvs];
    ThreadVars *detect_tvs[no_of_detect_tvs];
    memset(old_det_ctx, 0x00, (no_of_detect_tvs * sizeof(DetectEngineThreadCtx *)));
    memset(new_det_ctx, 0x00, (no_of_detect_tvs * sizeof(DetectEngineThreadCtx *)));
    memset(detect_tvs, 0x00, (no_of_detect_tvs * sizeof(ThreadVars *)));

    /* get reference to tv's and setup new_det_ctx array (same lock hold).
     * 'i' is the function-scope counter declared above; reuse it. */
    i = 0;
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {{
        if ((tv->tmm_flags & TM_FLAG_FLOWWORKER_TM) == 0) {{
            continue;
        }}
        for (TmSlot *s = tv->tm_slots; s != NULL; s = s->slot_next) {{
            TmModule *tm = TmModuleGetById(s->tm_id);
            if (!(tm->flags & TM_FLAG_FLOWWORKER_TM)) {{
                continue;
            }}

            if (suricata_ctl_flags != 0) {{
                SCMutexUnlock(&tv_root_lock);
                goto error;
            }}

            void *fw = SC_ATOMIC_GET(s->slot_data);
            if (fw == NULL || FlowWorkerGetDetectCtxPtr(fw) == NULL) {{
                /* partially-initialized / not-yet-spawned worker: skip, exactly
                 * as counted above so the snapshot stays consistent */
                break;
            }}

            old_det_ctx[i] = FlowWorkerGetDetectCtxPtr(fw);
            detect_tvs[i] = tv;

            new_det_ctx[i] = DetectEngineThreadCtxInitForReload(tv, new_de_ctx, 1);
            if (new_det_ctx[i] == NULL) {{
                SCLogError("Detect engine thread init "
                           "failure in live rule swap.  Let's get out of here");
                SCMutexUnlock(&tv_root_lock);
                goto error;
            }}
            SCLogDebug("live rule swap created new det_ctx - %p and de_ctx "
                       "- %p\\n", new_det_ctx[i], new_de_ctx);
            i++;
            break;
        }}
    }}
    /* The count above and this enumeration share one tv_root_lock hold and the
     * same skip predicate, so they must agree. Keep a defensive check that does
     * not rely on a separate pre-lock count. */
    if (i != no_of_detect_tvs) {{
        SCLogError("detect thread snapshot inconsistency: counted %u, enumerated %u",
                   no_of_detect_tvs, i);
        SCMutexUnlock(&tv_root_lock);
        goto error;
    }}

    /* atomically replace the det_ctx data (same lock hold) */
    i = 0;
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {{
        if ((tv->tmm_flags & TM_FLAG_FLOWWORKER_TM) == 0) {{
            continue;
        }}
        for (TmSlot *s = tv->tm_slots; s != NULL; s = s->slot_next) {{
            TmModule *tm = TmModuleGetById(s->tm_id);
            if (!(tm->flags & TM_FLAG_FLOWWORKER_TM)) {{
                continue;
            }}
            void *fw = SC_ATOMIC_GET(s->slot_data);
            if (fw == NULL || FlowWorkerGetDetectCtxPtr(fw) == NULL) {{
                break;
            }}
            SCLogDebug("swapping new det_ctx - %p with older one - %p",
                       new_det_ctx[i], fw);
            FlowWorkerReplaceDetectCtx(fw, new_det_ctx[i++]);
            break;
        }}
    }}
    SCMutexUnlock(&tv_root_lock);"""

    text = text[:si] + v2_block + text[block_end:]

    # v2 tail: re-apply the v1 no-queue acknowledgement + SyncEnd releases so the
    # library workers (inq == NULL) are acked for the synthetic reload packet and
    # the injection barrier is released on both success and error paths. These
    # edits are scoped to the DetectEngineReloadThreads function body (the same
    # anchors are not unique file-wide), exactly as the v1 patch does.
    fstart, fbrace, fend = function_span(
        text,
        r"static\s+int\s+DetectEngineReloadThreads\s*\(\s*DetectEngineCtx\s*\*\s*new_de_ctx\s*\)",
        "DetectEngineReloadThreads",
    )
    body = text[fbrace : fend + 1]

    inject_anchor = "InjectPackets(detect_tvs, new_det_ctx, no_of_detect_tvs);"
    mark_block = f"""
    /* {MARKER}: no-queue library workers cannot consume Suricata's synthetic
     * reload packet. The registered application barrier guarantees that no
     * direct packet call is still using the old context, and gates new calls
     * until old contexts are freed. Their swapped contexts are therefore safe. */
    if (reload_sync_locked) {{
        for (i = 0; i < no_of_detect_tvs; i++) {{
            if (detect_tvs[i]->inq == NULL) {{
                SC_ATOMIC_SET(new_det_ctx[i]->so_far_used_by_detect, 1);
            }}
        }}
    }}

    """
    body = replace_once(body, inject_anchor, mark_block + inject_anchor, "DetectEngineReloadThreads no-queue acknowledgement (v2)")

    success_anchor = "SRepReloadComplete();\n\n    return 1;"
    success_block = "SRepReloadComplete();\n\n    if (reload_sync_locked) {\n        SCRunModeLibReloadSyncEnd();\n        reload_sync_locked = false;\n    }\n\n    return 1;"
    body = replace_once(body, success_anchor, success_block, "DetectEngineReloadThreads successful unlock (v2)")

    error_anchor = "    return -1;\n}"
    error_block = "    if (reload_sync_locked) {\n        SCRunModeLibReloadSyncEnd();\n        reload_sync_locked = false;\n    }\n    return -1;\n}"
    body = replace_once(body, error_anchor, error_block, "DetectEngineReloadThreads error unlock (v2)")

    text = text[:fbrace] + body + text[fend + 1 :]
    path.write_text(text, encoding="utf-8")


def patch_icapsuricata(root: Path) -> None:
    path = root / "srv_suricata.c"
    text = path.read_text(encoding="utf-8")
    if MARKER in text:
        fail("srv_suricata.c reload gate patch is already present")

    has_runmode_include = re.search(
        r'(?m)^\s*#\s*include\s*[<\"][^>\"]*runmode-lib\.h[>\"]', text
    )
    if not has_runmode_include:
        include_re = re.compile(
            r'(?m)^[ \t]*#\s*include[ \t]*[<\"](?P<path>[^>\"]+)[>\"][^\r\n]*(?:\r?\n|$)'
        )
        include_matches = list(include_re.finditer(text))
        preferred = [
            m for m in include_matches
            if Path(m.group("path")).name == "suricata.h"
        ]
        if not preferred:
            preferred = [
                m for m in include_matches
                if Path(m.group("path")).name == "suricata-common.h"
            ]
        if not preferred:
            fail(
                "ICAP runmode-lib header: could not find an include of suricata.h "
                "or suricata-common.h; refusing to guess where the API include belongs"
            )
        anchor = preferred[-1]
        anchor_text = anchor.group(0)
        newline = "\r\n" if anchor_text.endswith("\r\n") else "\n"
        insertion = anchor.end()
        text = text[:insertion] + f'#include "runmode-lib.h"{newline}' + text[insertion:]

    gate_code = f"""

/* {MARKER}
 * Writer-preferring gate for direct TmThreadsSlotProcessPkt() calls and for
 * lazy worker creation. Multiple ICAP workers remain concurrent; a reload waits
 * for active calls to drain and prevents new calls (and new worker
 * initialization/registration) from starting until Suricata has swapped/freed
 * contexts.
 *
 * g_gate_depth is thread-local and tracks how many times the current thread has
 * acquired the gate. It makes worker-creation gating re-entrant safe: the
 * InjectSinglePacket path already holds the gate across GetThreadWorkerVars, so
 * suri_worker_gate_enter must NOT try to acquire the gate recursively (the gate
 * mutex is non-recursive). It only acquires when depth == 0.
 */
static pthread_mutex_t g_reload_gate_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_reload_gate_cond = PTHREAD_COND_INITIALIZER;
static unsigned int g_reload_gate_inflight = 0;
static int g_reload_gate_waiting = 0;
static int g_reload_gate_active = 0;
static __thread unsigned int g_gate_depth = 0;

static int suri_packet_gate_enter(void)
{{
    int rc = pthread_mutex_lock(&g_reload_gate_mutex);
    if (rc != 0) return rc;
    while (g_reload_gate_waiting || g_reload_gate_active) {{
        rc = pthread_cond_wait(&g_reload_gate_cond, &g_reload_gate_mutex);
        if (rc != 0) {{
            pthread_mutex_unlock(&g_reload_gate_mutex);
            return rc;
        }}
    }}
    g_reload_gate_inflight++;
    g_gate_depth++;
    rc = pthread_mutex_unlock(&g_reload_gate_mutex);
    return rc;
}}

static void suri_packet_gate_leave(void)
{{
    int rc = pthread_mutex_lock(&g_reload_gate_mutex);
    if (rc != 0) {{
        suri_log(1, "Failed to lock ICAP reload gate on packet exit: %d\\n", rc);
        return;
    }}
    if (g_gate_depth > 0) g_gate_depth--;
    if (g_reload_gate_inflight > 0) g_reload_gate_inflight--;
    if (g_reload_gate_inflight == 0) pthread_cond_broadcast(&g_reload_gate_cond);
    rc = pthread_mutex_unlock(&g_reload_gate_mutex);
    if (rc != 0) suri_log(1, "Failed to unlock ICAP reload gate on packet exit: %d\\n", rc);
}}

/* v3: acquire the reload gate for worker creation only when the current thread
 * does not already hold it.
 *
 * Ownership/error contract (tri-state return value):
 *   1  = the caller now OWNS the gate and MUST call suri_worker_gate_leave(1)
 *        to release it exactly once;
 *   0  = the gate was already held by this thread (e.g. the InjectSinglePacket
 *        path holds it across GetThreadWorkerVars); the caller must NOT call
 *        suri_worker_gate_leave for this acquisition (the outer owner releases);
 *  <0  = acquiring the gate FAILED (pthread error, negated so it is negative).
 *        The caller must NOT proceed into the worker-creation block and must
 *        NOT call suri_worker_gate_leave. Returning a negative value (rather
 *        than the positive pthread errno) keeps the "<0 means failure" test in
 *        the caller correct and prevents a positive errno from being mistaken
 *        for an ownership token.
 *
 * Never blocks the reload path: when the reload gate is active/waiting and this
 * thread does not own it, the caller waits here exactly as an injection call
 * would, so worker init + registration cannot interleave with the reload's
 * tv_root_lock snapshot + det_ctx swap. */
static int suri_worker_gate_enter(void)
{{
    if (g_gate_depth > 0) {{
        /* this thread already holds the gate (e.g. InjectSinglePacket path):
         * worker creation is already serialized against the reload */
        return 0;
    }}
    int rc = pthread_mutex_lock(&g_reload_gate_mutex);
    if (rc != 0) return -rc;
    while (g_reload_gate_waiting || g_reload_gate_active) {{
        rc = pthread_cond_wait(&g_reload_gate_cond, &g_reload_gate_mutex);
        if (rc != 0) {{
            pthread_mutex_unlock(&g_reload_gate_mutex);
            return -rc;
        }}
    }}
    g_reload_gate_inflight++;
    g_gate_depth++;
    rc = pthread_mutex_unlock(&g_reload_gate_mutex);
    if (rc != 0) {{
        /* unlock failed after we incremented: roll back so the counters stay
         * consistent and the caller does not believe it owns the gate */
        g_gate_depth--;
        g_reload_gate_inflight--;
        return -rc;
    }}
    return 1;
}}

/* Release a worker-creation gate acquisition. Only acts when owned == 1 (the
 * caller actually acquired the gate via suri_worker_gate_enter returning 1).
 * owned == 0 (already-owned) or any negative error value is a no-op, so a
 * failed or redundant acquisition can never decrement counters it never
 * incremented. */
static void suri_worker_gate_leave(int owned)
{{
    if (owned != 1) return;
    int rc = pthread_mutex_lock(&g_reload_gate_mutex);
    if (rc != 0) {{
        suri_log(1, "Failed to lock ICAP reload gate on worker-creation exit: %d\\n", rc);
        return;
    }}
    if (g_gate_depth > 0) g_gate_depth--;
    if (g_reload_gate_inflight > 0) g_reload_gate_inflight--;
    if (g_reload_gate_inflight == 0) pthread_cond_broadcast(&g_reload_gate_cond);
    rc = pthread_mutex_unlock(&g_reload_gate_mutex);
    if (rc != 0) suri_log(1, "Failed to unlock ICAP reload gate on worker-creation exit: %d\\n", rc);
}}

static int suri_reload_gate_enter(void *ctx)
{{
    (void)ctx;
    int rc = pthread_mutex_lock(&g_reload_gate_mutex);
    if (rc != 0) return rc;
    if (g_reload_gate_waiting || g_reload_gate_active) {{
        pthread_mutex_unlock(&g_reload_gate_mutex);
        return -1;
    }}
    g_reload_gate_waiting = 1;
    while (g_reload_gate_inflight != 0) {{
        rc = pthread_cond_wait(&g_reload_gate_cond, &g_reload_gate_mutex);
        if (rc != 0) {{
            g_reload_gate_waiting = 0;
            pthread_cond_broadcast(&g_reload_gate_cond);
            pthread_mutex_unlock(&g_reload_gate_mutex);
            return rc;
        }}
    }}
    g_reload_gate_active = 1;
    g_reload_gate_waiting = 0;
    rc = pthread_mutex_unlock(&g_reload_gate_mutex);
    return rc;
}}

static void suri_reload_gate_leave(void *ctx)
{{
    (void)ctx;
    int rc = pthread_mutex_lock(&g_reload_gate_mutex);
    if (rc != 0) {{
        suri_log(1, "Failed to lock ICAP reload gate on reload exit: %d\\n", rc);
        return;
    }}
    g_reload_gate_active = 0;
    pthread_cond_broadcast(&g_reload_gate_cond);
    rc = pthread_mutex_unlock(&g_reload_gate_mutex);
    if (rc != 0) suri_log(1, "Failed to unlock ICAP reload gate on reload exit: %d\\n", rc);
}}
"""

    live_mutex_anchor = "static pthread_mutex_t g_live_device_mutex = PTHREAD_MUTEX_INITIALIZER;"
    text = replace_once(text, live_mutex_anchor, live_mutex_anchor + gate_code, "ICAP reload gate insertion")

    # v3: serialize lazy worker creation against the reload swap phase. Wrap the
    # worker-creation block of GetThreadWorkerVars (SCRunModeLibCreateThreadVars
    # + TmThreadContinue + SCRunModeLibSpawnWorker) in suri_worker_gate_enter/leave.
    # The gate is acquired only when the current thread does not already hold it
    # (the InjectSinglePacket path holds it across GetThreadWorkerVars), so this is
    # re-entrant safe and cannot deadlock. Worker init + registration then cannot
    # interleave with the reload's tv_root_lock snapshot + det_ctx swap.
    #
    # The gate helpers are defined later in the file (inserted at g_live_device_mutex),
    # but GetThreadWorkerVars appears earlier, so insert forward declarations right
    # before GetThreadWorkerVars to avoid an implicit-declaration error.
    wgv_sig_re = r"static\s+ThreadVars\s*\*\s*GetThreadWorkerVars\s*\(\s*void\s*\)"
    wgv_start, wgv_brace, wgv_end = function_span(text, wgv_sig_re, "GetThreadWorkerVars")
    fwd_decls = (
        "/* v3 forward declarations: the reload-gate worker helpers are defined "
        "later in this file (near g_live_device_mutex); declare them here so "
        "GetThreadWorkerVars can call them. */\n"
        "static int suri_worker_gate_enter(void);\n"
        "static void suri_worker_gate_leave(int owned);\n\n"
    )
    text = text[:wgv_start] + fwd_decls + text[wgv_start:]
    # recompute the function span after inserting the forward declarations
    wgv_start, wgv_brace, wgv_end = function_span(text, wgv_sig_re, "GetThreadWorkerVars")
    # Locate the worker-creation block: from the SCRunModeLibCreateThreadVars call
    # through the end of the SCRunModeLibSpawnWorker error-check block. Both anchors
    # are unique inside GetThreadWorkerVars.
    create_anchor = "        tv = SCRunModeLibCreateThreadVars(worker_id);"
    ci = text.index(create_anchor, wgv_start, wgv_end)
    spawn_err_anchor = (
        "        if (SCRunModeLibSpawnWorker(tv) != 0) {\n"
        "            suri_log(1, \"Critical: SCRunModeLibSpawnWorker failed, worker_id=%d\\n\", worker_id);\n"
        "            return NULL;\n"
        "        }"
    )
    sei = text.index(spawn_err_anchor, ci, wgv_end)
    block_end = sei + len(spawn_err_anchor)
    creation_block = text[ci:block_end]
    # The creation block has two error-exit paths (SCRunModeLibCreateThreadVars
    # failure and SCRunModeLibSpawnWorker failure) that 'return NULL;' directly.
    # Those paths must release the worker-creation gate before returning, or the
    # gate's inflight count would never drop and a concurrent reload would block
    # forever. Replace each bare 'return NULL;' inside the block with a
    # gate-releasing return. wgate_owned is in scope (declared just above).
    creation_block = creation_block.replace(
        "            return NULL;",
        "            suri_worker_gate_leave(wgate_owned);\n            return NULL;",
    )
    gated_block = (
        "        const int wgate_owned = suri_worker_gate_enter();\n"
        "        if (wgate_owned < 0) {\n"
        "            suri_log(1, \"Critical: failed to enter ICAP worker-creation reload gate, worker_id=%d\\n\", worker_id);\n"
        "            return NULL;\n"
        "        }\n"
        + creation_block + "\n"
        "        suri_worker_gate_leave(wgate_owned);"
    )
    text = text[:ci] + gated_block + text[block_end:]
    # function_span offsets shifted; recompute is unnecessary because no later
    # edit in this function depends on GetThreadWorkerVars offsets.

    sig_re = r"static\s+int\s+InjectSinglePacket\s*\("
    start, brace, end = function_span(text, sig_re, "InjectSinglePacket")
    signature_end = text.find("{", start, brace)
    signature = text[start:brace].rstrip()
    renamed_signature = re.sub(r"\bInjectSinglePacket\b", "InjectSinglePacketUnlocked", signature, count=1)
    text = text[:start] + renamed_signature + text[brace : end + 1] + text[end + 1 :]

    wrapper = f"""

static int InjectSinglePacket(ci_request_t *req, const char *data, int data_len,
        uint16_t flags, int toserver)
{{
    const int gate_rc = suri_packet_gate_enter();
    if (gate_rc != 0) {{
        suri_log(1, "Failed to enter ICAP packet reload gate: %d\\n", gate_rc);
        return -1;
    }}
    const int result = InjectSinglePacketUnlocked(req, data, data_len, flags, toserver);
    suri_packet_gate_leave();
    return result;
}}
"""
    start2, brace2, end2 = function_span(text, r"static\s+int\s+InjectSinglePacketUnlocked\s*\(", "InjectSinglePacketUnlocked")
    text = text[: end2 + 1] + wrapper + text[end2 + 1 :]

    registration_anchor = "    SuricataInit();\n\n    SCDetectEngineRegisterRateFilterCallback(RateFilterCallback, NULL);"
    registration = f"""    SuricataInit();

    if (SCRunModeLibRegisterReloadSyncCallbacks(
                suri_reload_gate_enter, suri_reload_gate_leave, NULL) != 0) {{
        suri_log(1, "Critical: failed to register library reload synchronization callbacks\\n");
        return;
    }}

    SCDetectEngineRegisterRateFilterCallback(RateFilterCallback, NULL);"""
    text = replace_once(text, registration_anchor, registration, "ICAP reload callback registration")
    path.write_text(text, encoding="utf-8")


def main() -> None:
    if len(sys.argv) != 3:
        fail("usage: patch_lib_reload_sync.py <suricata-source-root> <icapsuricata-source-root>")
    suricata_root = Path(sys.argv[1]).resolve()
    icap_root = Path(sys.argv[2]).resolve()
    if not (suricata_root / "src/detect-engine.c").is_file():
        fail(f"Suricata source not found under {suricata_root}")
    if not (icap_root / "srv_suricata.c").is_file():
        fail(f"ICAP source not found under {icap_root}")

    patch_runmode_lib(suricata_root)
    patch_detect_engine(suricata_root)
    patch_icapsuricata(icap_root)
    print("Applied DamiNet library-mode reload synchronization patch (v3).")
    print("Suricata and ICAP source anchors validated; the subsequent Docker build must compile both components.")


if __name__ == "__main__":
    main()
