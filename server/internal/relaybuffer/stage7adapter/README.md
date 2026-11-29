# Stage 7 adapter candidate source

First concrete Go adapter component: raw net.Conn deadline ownership below
TLS, one-way legacy/v2 classification boundary, exact requested legacy
deadline restoration, absolute control/data phase caps, run intersection,
sticky terminal close and raw accept-token callback.

ADR-0035 allows isolated source after R3. Build tag stage7_adapter_candidate
keeps both source and directed tests outside ordinary builds/tests.
No active listener, registered HTTP handler, production TLS caller, route registration, production
configuration, socket opening, real key access or effects. No dependency
change. The external validated classifier, routing owner, slot/worker
accounting, raw-listener wrapper, TLS and Windows adapters
are not implemented by this block. The guard's promotion calls are private
and require the sole validated caller to serialize them after old I/O
completion; do not expose them as user APIs or infer authorization.
No claim of actual Go/TLS runtime behavior from fake-connection tests.

Author static pass: inspect all transitions and the exact R3 contract;
tests cover legacy restore/zero, cross-mode denial, read-abort clear,
absolute phase caps, reservation and ticket expiry, setter failure,
uncertain close and exactly-once callback. No build/format/test execution
performed. Actual-code review must cover concurrency and real net.Conn
behavior when the caller exists; no new isolated-model review request.

Second author pass: corrected expiry during legacy deadline restoration;
post-check both latest requested deadlines as well as old phase cap.
Added directed sources for expiry during restoration and promotion.
The token callback must be nonblocking/nonreentrant. No tests run.

Frame codec candidate (frame.go): server-side masked input, canonical
lengths, fixed caller-owned message buffer, bounded control scratch,
fragment/control/data counters, UTF-8 and close-code checks, terminal
read/write errors, canonical unmasked server output. Initial ticket and
ACK consume data frame counts; only opaque bytes after barrier count
against the 640KiB stream budget. Control text uses the R1/R3 2048-byte,
512KiB, 256/16-frame profile. beginOpaque is a private transition
called only by the future pair owner after both ACKs and live checks;
no authorization or routing implemented by the codec. Borrowed slices
must be consumed before the next read. No extra message queues.
The owner must enforce fixed operation deadlines, shared directional
budget conservation, retirement and real memory bounds. No auto-pong
or echo; the sole writer explicitly sends validated service responses.
Existing v1/Gorilla path unchanged; no wire change. Directed test
sources only; no compilation, formatting or execution performed.

Second static pass of frame codec: corrected close-status test (1008
is valid), rejected outbound client-only 1010 per RFC6455 section 7.4.1,
added zero-value profile denial, constrained borrowed slice capacity and
added directed writer budget and partial payload-write tests. A valid
received 1010 must not be echoed as 1010 by the server; pair owner closes
or uses an allowed independently selected close status. No tests run.

Upgrade candidate (upgrade.go): exact v2 paths/profiles, canonical key,
strict HTTP/1.1 TLS request, real TLS/raw identity from ConnContext and
Hijack, no prefetched reader or writer bytes, one-shot fixed <=512-byte
101 response using RFC6455 accept transform, direct TLS write without
flush, 500ms immutable write cap and post-check. Data retains original
U; control promotes only after complete 101. No routing/authorization
or registered handler; legacy untouched. Strict v2 headers are a narrow
profile (only upgrade fields, optional User-Agent and zero Content-Length);
document this compatibility choice before wiring. Added guard checks
for ticket expiry during setter/promotion and one-shot upgrade.
Directed tests use fake raw connections and HTTP requests, not actual
TLS handshakes, sockets or certificates. Real net/http/TLS path remains
to be tested by owner after source completion. No build/tests run.

Second static pass: keep the 101 operation write cap through deadline
clears, commit control upgrade completion only after the new phase cap
is installed and checked, reject duplicate optional User-Agent and
noncanonical keys even at response construction. Added regressions.
The empty hijack buffers predicate concerns net/http bufio only; it
does not assert that TLS has no internal prefetched ciphertext or
plaintext. No probe payload is consumed during upgrade; the subsequent
protocol owner must enforce first-message and ACK barrier semantics.
No compilation or execution performed.

Pair ownership candidate (pair.go): exact current consent.Connection
handles, single pair, hashed one-use tickets, fixed two data slots,
rolling 12-attempt window, absolute U/T/P and ACK limits, monotonic
generation and slot IDs, two-ACK forwarding barrier, terminal close
work and retirement. Caller must use existing consent owner lock,
derive current snapshot from actual authenticated v2 controls and
Accepted engine state, validate command/sequence, and perform socket
operations outside that lock. No independent trust registry or
Authority grant. No active caller, pump or route registration yet.
The finite run retains all 32 request IDs and up to 64 ticket digests
until process end rather than reclaiming uncertain prohibitions.
This is a deliberately conservative availability restriction for the
diagnostic profile, not public-product capacity. Both control ACK
write completions are required before data ACKs; an early attachment
can be retained while waiting, within original U/T/P, never forwarded.
This extra local prerequisite does not change the wire bytes.
Directed tests use real consent handle instances with synthetic routing
snapshots; guard callbacks in these tests are simulated, not measured
network evidence. Next: concrete dispatcher and bounded forwarding
workers, including verified close/exit, clock and guard completion
evidence, shared control slots, proof and sequence checks. No build
or execution performed.

Author recheck: guard now publishes immutable actual data phase evidence
only after 101/promotion and clears it on terminal close. Pair callbacks
require matching evidence and absolute caps; an asserted success alone
cannot advance a slot. Slot exit additionally requires recorded raw
close. Retained requests preserve original handle identity. Tests now
exercise the guard on recording connections; no real network or execution.

Forwarding candidate (forward.go): one-shot transfer after bilateral
ACK; two bounded directional workers, borrowed message buffers, serialized
per-socket writers including local pong, immutable 500ms operation cap
including contention, fresh same-owner route checks, close both raw
owners and join both workers before pump retirement. No queued payload,
no parsing/decryption of inner TLS bytes. Direct TLS endpoint handoff
checks exact guard identity. The dispatcher still must supply actual
current snapshots, prompt close on control invalidation, actual ACK and
socket-owner exit evidence, and the original run timer. No live caller.
Tests are in-memory directed source, not measured socket behavior.

Second forwarding static pass: require claimed/not-exited pump generation
at each permit; recheck actual TLS identity and codec phases at handoff;
post-check original write deadline after completion-side routing lookup;
explicit WaitGroup join before pump retirement. Added negative unclaimed
pump test. In addition to one absolute pair timer, at most two bounded
per-write context deadline timers may exist for writer contention. No
per-frame worker, no queued application payload. The actual dispatcher
must allocate independent reader buffers and perform sole ownership
handoff; no measured memory or runtime claim. No tests executed.

ADR-0036 timing change: authority participant/challenge freshness and
max lease 10 s; candidate preclassification/control upgrade 10 s and
control proof 20 s absolute from accept. No live listener changes.
Previous synthetic owner fixture intentionally remains historical with
5000-ms observations. Pair/ticket/ACK deadlines remain unchanged.

Control wire candidate (control.go): one-use OS-random challenge, strict
existing consent proof parser and prime-order Ed25519 key validation,
exact v2 PoP domain, canonical base64url, no legacy domain fallback.
Verified key is only proof of possession; active registration, perimeter,
presence, guard phase and real consent handle admission still belong to
the existing dispatcher. Existing commands delegate to consent.DecodeCommand;
new attach requires exact three fields and next sequence. Response carries
only the specified five fields, one pending response per socket and terminal
write failure. Caller must correlate the successfully written ACK with
pairOwner.ticketDeliveredLocked; command parsing does not refresh routing
freshness or grant access. No handler registered, no code executed.

Author recheck: challenge issuance and complete write are distinct;
failed write irreversibly consumes the nonce before any proof. Added
regressions for this edge and the revised Authority limit (success at
9 s, expiry at equality and original participant anchoring). No runs.

Control routing bridge: tagged consent.Engine.AcceptedPair requires the
exact current original requester/target handle pair. Tagged publicapi
probeRouting uses the existing consentPilot lock, engine, registration
lookup and live/known maps. It rechecks both registrations outside the
routing lock then revalidates original handles/key bytes before issue;
attach does not refresh presence. Normal commands reuse pilot.tick;
End/disconnect/lookup failure reconcile the same pair. A signal-only
closer permits legacy invalidation without v2 socket I/O under the lock.
The common consentPeer closer is generalized and openLocked factored
in ordinary source, preserving legacy concrete socket checks and call
flow. Actual PoP-to-admission and socket owners, shared pre-upgrade
admission, timers, data handler and listener still need wiring; this
bridge has no network caller. No compilation or tests executed.

Author recheck: one routing instance per existing pilot, nonrenewable
<=120 s constructor limit; reconcile/drain close work on admission,
reject stale controls before and after the shared ordinary-command DB
lookup without changing legacy nil-predicate behavior. Attach rechecks
current exact handles after lookup and refuses on expiry/End. Added
single-owner, stale-control and lookup/End race sources. Normal control
commands intentionally retain existing server-side freshness semantics;
actual socket owner must enforce successful response and retire on
failure. No network caller, no tests executed.

Final routing slice recheck: drain previously terminal owners before
ordinary DB work and suppress a response if final reconciliation has
removed or expired the exact actor. Added expired-run regression source.
The original bounded DB lock in ordinary consent commands remains; the
actual timer/worker integration must enforce cancellation independently
of that lock. No executions.

Control socket candidate: strict upgrade -> challenge complete write ->
Ed25519 PoP -> actual registration/consent/presence callbacks -> authenticated
reply -> serial ordinary/attach commands. Actual frame writes report
completion; attach consumes the same presence sequence without refreshing
heartbeat. Original ticket deadline caps the attach ACK. One cancellation
watcher closes the raw guard independently of routing lock and joins on
return. Tagged publicapi bridge has no mounted caller; the shared slot
reservation, raw listener, data handler and timer integration remain
required. No builds or executions.

Control owner static recheck: pending attach generation and both routing
freshness bounds checked before setter, immediately before frame submission
and after completion; original ticket deadline never extended. Cancellation
and the original write cap rechecked after the last lookup. Added a negative
source test for retirement between admission and submission. Existing
control/legacy five-second ordinary write cap is distinct from the new
10-second establishment cap. No compilation or execution.

Data socket candidate: reserve before upgrade, exact first token under U,
actual guard promotion, role-ordered endpoint handoff, one coordinator
among the two socket owners, both 02 ACKs before forwarding. Same routing
lock, original U/T/P and per-write caps, no application queue. Closing
wakes waiting owners; after a coordinator claim both slots remain charged
until its actual completion (including pump join) and raw close. No new
per-data watcher; unattached read is bounded by U, attached wait by P;
external disable/End reconciliation must close guards promptly. Directed
handoff sources only. No mounted route, listener or test execution.

Data handoff self-check: readiness now requires both actual endpoint
publications in addition to paired state. Coordinator completion cannot
precede pump exit. Cancellation is checked under the owner lock before
reservation, upgrade confirmation, token consumption and promotion;
ACK completion rechecks the original bound and current routing expiry.
Added a publication/join regression. Context cancellation during an
unattached blocking read still relies on the original U deadline (currently <=3 s)
or independent external guard closure. This is not an instantaneous
cancellation guarantee. Shared listener/dispatcher and run timer still
unmounted; actual I/O and memory behavior untested.

Shared dispatcher candidate: exact TLS/raw identity and sticky route
classification, preserves GET/HEAD hello and GET-only discovery,
legacy link delegated to existing Gorilla parser. Both control profiles
share original two-slot/fixed-window admission by factoring common
link handler; probe-only data uses existing two-slot owner. Tagged
perimeter dispatcher has bounded four-entry raw-cancellation registry,
explicit finite-run context, sticky disable, one maintenance loop.
Legacy hooks nil in ordinary constructors. Candidate legacy slots
are retained on uncertain raw close and cancellation watcher joined.
No actual listener/startup wiring: raw listener accept cap 8, startup
signal and deployment admission still must be integrated before use.
Candidate constructor is not a public listener authorization. No tests run.

Dispatcher recheck adds guarded listener wrapper around an already
bound external listener (no bind/serve), eight fixed raw reservations,
confirmed-close accounting and shutdown of upgraded raw owners. Legacy
classification accepts original header token lists and exact GET/HEAD
hello; malformed/mixed upgrades deny. Added directed listener and
initial deadline regressions. Probe-only disable distinct from complete
listener close. No startup signal wiring or test execution. Actual
opt-in compatibility and OS/TLS memory/worker limits remain unmeasured.

Current owner timing revision: P=6 s and T/U=3 s. Earlier review
and test records describe prior revisions. No runtime or execution
admission, and no change to original deadline anchors.

Author forwarding recheck: enforce the original admitted read cap after
frame completion even for buffered bytes and after fresh routing check;
write completion refuses a newly shortened route cap. No extension from
heartbeat or buffered I/O, no new timing parameter. Directed source test
models a buffered message returning at the old cap while freshness moves
forward. Not executed; no listener or deployment change.

Relay composition slice: Linux/tagged ServeStage7Relay takes an already
bound exact private listener and owner-supplied certificate/configuration,
connects guard listener, TLS 1.3 HTTP/1.1, ConnContext, shared dispatcher,
maintenance and HTTP drain. Complete shutdown closes raw owners before
waiting for maintenance and admitted handlers; v2 expiry alone leaves
legacy semantics in place. No executable caller, bind, key load, signals
or operational admission. Two directed no-network source tests, unrun.

Owner execution on c1c0b51 (2026-11-29): three directed adapter tests
failed because their T/U expectations still used the historical 1 s
values. The actual code uses T=3 s and U=3 s with unchanged anchors.
Correct those three expectations, keep equality denial and the 500 ms
101-write cap, and check that a later ticket lookup cannot refresh T.
No runtime logic changes. Owner retest pending; Authority tests were
not reached by the failed set -e command. No author execution.
