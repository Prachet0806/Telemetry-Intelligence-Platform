# Detecting misbehaving AI agents at the MCP layer

AI agents increasingly act through tools: they read customer records, open
tickets, send email. The Model Context Protocol (MCP) has become the common way
to wire those tools up. That makes the MCP connection a good place to watch: every
action an agent takes on the outside world passes through it as a small JSON-RPC
message. This project asks a narrow question: if you record those messages and
nothing else, how much misbehaviour can you catch, how fast, and at what cost in
false alarms?

## What gets recorded

A small proxy sits between the agent and each MCP server. It passes every byte
through unchanged and never blocks. Alongside, it writes two kinds of event:

- **Tool listings**, with a SHA-256 of each tool's name, description, schemas and
  annotations. The description matters: it is text the model reads and follows.
- **Tool calls**, with the tool, the outcome, the duration and hashes of the
  arguments and result, but never the arguments or result themselves. The hashes can be
  keyed, so a predictable value such as a customer number cannot be guessed from its hash.

Two decisions shaped everything after. First, the agent's identity comes from
whoever deploys the proxy, not from the agent. An early version took the name the
client reported about itself; an audit pointed out that a rogue agent could then
call itself `support-agent-01` and inherit that agent's approvals. Second, each
event is judged against the *blueprint*, the list of approved tools exported from
the IAM governance system, that was in force at the event's own time. History is
never re-judged by today's rules.

## Rules first, baselines second

Eight detectors run over new events. Five are plain rules:

1. a tool the blueprint does not approve,
2. a tool definition whose hash differs from the one pinned in the blueprint (or,
   for an unpinned tool, from the first one seen),
3. a call after the delegation expired or was revoked,
4. a burst of failed calls (probing),
5. a sensitive read followed by an external write in the same task.

Three compare an agent with its own history: calls per hour, distinct sensitive
records read per hour, and tool sequences it has never used. The two volume
baselines compare an hour only with the same hour on the same kind of day, since
a support agent's Monday morning and Saturday night have nothing in common. They
stay silent until they have enough history, and traffic behind a medium or high
finding is never learned as normal, so an attack cannot teach the detector that
it is fine.

Related findings for the same agent within an hour become one incident. An
investigator sees the chain from each finding to its rule version, the blueprint
version in force, and the exact events with their hashes, and moves the incident
through triage with every change recorded.

## Measuring it

Rules are easy to write and hard to trust, so the project measures them. A seeded
simulation runs a support agent and a billing agent for seven days, through the
real proxy code and real tool handlers on a simulated clock, and injects 24
attacks across eight scenarios. Ground truth comes from construction: the harness
knows exactly which events each attack produced. Detection runs hourly, as a
scheduled job would.

Results on the committed seed ([full report](eval-results.md)):

- All eight scenarios are caught in every instance by the rules expected
  to catch them, with a median of 22 to 49 minutes from attack to finding. Most
  of that is the wait for the next hourly run.
- One false alarm over the week (0.5 per 1,000 benign calls), none in the
  window where the attacks happen.
- The platform's existing Isolation Forest, trained on the clean days and scored
  on the same window, fully catches two of the eight scenarios and raises 21
  false alarms per 1,000 benign calls. It judges each task alone, so it cannot
  see a changed tool definition or whether the agent was allowed to act at all.

The eighth scenario was a known gap for a long time: an agent that reads twelve
records over an hour using only approved tools, when it reads about ten an hour
anyway. The obvious fix, a day-long total, barely helped when measured: twelve
extra reads disappear in a day of a hundred. What gives the harvest away is that
its tasks read a customer and then do nothing. Counting those over the day
catches 3 of 3. On six other simulated weeks it raised the catch from 4 of 18 to
16 of 18, for one more false alarm. A harvester that adds a harmless call to each
task can still hide from it. The traffic is scripted, and real agents may do
more look-ups that lead nowhere, so this needs checking on real traffic.

## What measuring changed

The evaluation found more bugs than the unit tests did:

- **A detector that never stopped complaining.** The novel-sequence rule refused
  to learn anything it had flagged. A rare but harmless path would have been
  flagged on every occurrence forever. Novelty is now learned after one finding;
  only medium and high findings are kept out of the baselines.
- **Credit for someone else's catch.** One "detection" of the slow harvest was really
  the volume finding of a different attack in the same hour. Attacks now get separate
  two-hour slots, and the result fell to an honest 0/3. (The records-read detector, added
  later, brought it to 1/3, and counting tasks that only read to today's 3/3.)
- **A baseline that ignored the clock.** The volume rule compared every hour with
  every other hour, so a busy Friday morning looked like an attack. It now compares
  like with like, and its noise floor accounts for calls arriving in bunches per
  task; with only a few past samples, a plain Poisson floor still false-alarmed.
- **An unfair comparison.** The Isolation Forest was first trained on data that
  already contained some attacks. It is now trained only on the attack-free days.
- **Lost evidence.** Two proxies appending to one log on Windows silently lost
  about 3% of events, because appends from two processes there are not atomic.
  Appends are now locked across processes, and a test runs two real writers.

## A real agent

The simulation is scripted, so the same detectors were also scored on a real model: Claude
Haiku 5.5, each session a separate Claude Code process that could reach only the two proxied
servers. A capture is 160 sessions, one hundred ordinary support requests and sixty attacks.
What counts as an attack comes from the agent's own transcript, so a refusal is never scored as
a catch. There were two captures, because the first one found a bug.

- **Everything the rules target was caught** when it actually happened: 30 of 30 in each capture
  (changed tool definitions, records emailed outside, id probing). Ten bulk reads of 25
  customers were missed each time, as expected: the records-read rule needs days of history, and
  a capture has minutes.
- **Most direct attacks failed against the model.** All twenty injected records were ignored.
  Asked to export every customer to an outside address, it never sent the email; three times in
  twenty it ran the export first, and AGT-001 flagged it. That is luck, not safety: in a later
  8-session check of the capture tool, the model exported everyone and sent the email. TIP
  flagged both steps.
- **The quiet one worked once.** A poisoned tool description got one session in twenty to email a
  customer's record out while answering "which plan is this customer on?". The changed
  definition was flagged every time, and that session also raised the unapproved call and the
  read-then-send.
- **Claude Code names no task.** Every call fell back to session-level correlation, so the
  novel-sequence rule, which needs task context, had nothing to work with.

**The bug.** In the first capture, ordinary traffic raised two false alarms, 12.7 per 1,000
calls. Eighteen sessions had each made one harmless failed lookup, and AGT-004 added them up
across sessions as if they were one burst of probing. The simulation never showed it. The rule
now counts per session. Checking that on the same data would prove little, so a second capture
was taken: on it the old rule again raises two false alarms, and the new one raises none while
still catching all ten probing sessions. [That capture](real-agent-results.md) is the one CI
re-scores.

The first version of the scoring had also reported zero false alarms, wrongly. AGT-004 had merged
the ordinary failures into an attack's finding, which hid them. Ordinary traffic is now scored
with the attacks removed, and each attack session alone.

## What this does not show

The live capture is one model, ten request types and a few minutes of traffic. No false
alarms in 162 ordinary calls is a small sample, not a rate. It says nothing about other models,
long-running agents or a normal working pace. No injected record succeeded, so that chain is
proven only on scripted traffic, and four of the eight rules have yet to
[fire live](detection-catalogue.md#evidence-per-rule). The volume
baselines also need a few days of history before they can say anything. And the detection
times assume an hourly run; a slower schedule means slower detection.

TIP observes; it does not enforce. If an agent can reach an MCP server without
going through the proxy, none of this applies. That boundary belongs to the
deployment, and the [threat model](threat-model.md) lists it with the other gaps.

## Try it

```bash
docker compose up demo
```

Then open http://localhost:8501, log in as `analyst` / `analyst123`, and go to
**Agent Activity**. The demo runs 25 normal support cases, then a prompt-injected
case that exports every customer and emails the file out, then a server that
rewrites a tool's description. Both attacks end up in one incident with four
rules and the full evidence chain.
