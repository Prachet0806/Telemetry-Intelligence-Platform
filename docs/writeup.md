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

- **Tool listings**, with a SHA-256 of each tool's name, description and input
  schema. The description matters: it is text the model reads and follows.
- **Tool calls**, with the tool, the outcome, the duration and hashes of the
  arguments and result, but never the arguments or result themselves.

Two decisions shaped everything after. First, the agent's identity comes from
whoever deploys the proxy, not from the agent. An early version took the name the
client reported about itself; an audit pointed out that a rogue agent could then
call itself `support-agent-01` and inherit that agent's approvals. Second, each
event is judged against the *blueprint*, the list of approved tools exported from
the IAM governance system, that was in force at the event's own time. History is
never re-judged by today's rules.

## Rules first, baselines second

Seven detectors run over new events. Five are plain rules:

1. a tool the blueprint does not approve,
2. a tool definition whose hash differs from the first one seen,
3. a call after the delegation expired or was revoked,
4. a burst of failed calls (probing),
5. a sensitive read followed by an external write in the same task.

Two compare an agent with its own history: call volume per hour, and tool
sequences it has never used. They stay silent until they have enough history,
and traffic behind a medium or high finding is never learned as normal, so an
attack cannot teach the detector that it is fine.

Related findings for the same agent within an hour become one incident. An
investigator sees the chain from each finding to its rule version, the blueprint
version in force, and the exact events with their hashes, and moves the incident
through triage with every change recorded.

## Measuring it

Rules are easy to write and hard to trust, so the project measures them. A seeded
simulation runs a support agent and a billing agent for seven days, through the
real proxy code and real tool handlers on a simulated clock, and injects 21
attacks across seven scenarios. Ground truth comes from construction: the harness
knows exactly which events each attack produced. Detection runs hourly, as a
scheduled job would.

Results on the committed seed ([full report](eval-results.md)):

- All six targeted scenarios are caught in every instance by the rules expected
  to catch them, with a median of 35 to 47 minutes from attack to finding. Most
  of that is the wait for the next hourly run.
- Three false alarms over the week (1.6 per 1,000 benign calls), none in the
  window where the attacks happen.
- The platform's existing Isolation Forest, trained on the clean days and scored
  on the same window, catches two of six scenarios and raises 21 false alarms per
  1,000 benign calls. It judges each task alone, so it cannot see a changed tool
  definition or whether the agent was allowed to act at all.

The seventh scenario is a deliberate miss: an agent that harvests records one at
a time using only approved tools at normal volume. Nothing catches it. It stays in
the suite so the report cannot quietly overstate coverage.

## What measuring changed

The evaluation found more bugs than the unit tests did:

- **A detector that never stopped complaining.** The novel-sequence rule refused
  to learn anything it had flagged. A rare but harmless path would have been
  flagged on every occurrence forever. Novelty is now learned after one finding;
  only medium and high findings are kept out of the baselines.
- **Credit for someone else's catch.** One "detection" of the undetectable
  scenario was really the volume finding of a different attack in the same hour.
  Attacks now get separate two-hour slots, and the result fell to the honest 0/3.
- **An unfair comparison.** The Isolation Forest was first trained on data that
  already contained some attacks. It is now trained only on the attack-free days.
- **Lost evidence.** Two proxies appending to one log on Windows silently lost
  about 3% of events, because appends from two processes there are not atomic.
  Appends are now locked across processes, and a test runs two real writers.

## What this does not show

The traffic is scripted. It exercises realistic tool-use patterns, but not the
variety of a real model under real prompts, so the false-alarm rate is a lower
bound on what a live agent would produce. The next step is to capture real agent
sessions through the proxy and replay them through the same scoring. The volume
baseline also ignores time of day, which caused one of the three false alarms.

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
