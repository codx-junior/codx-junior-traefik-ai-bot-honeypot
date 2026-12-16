# Safety, legal and ethical boundaries

This prototype is intended for defensive use on infrastructure we own or are
explicitly authorized to protect. It should not be used to attack, identify
or retaliate against third parties. This is not legal advice; the questions
at the end need answers from counsel before production use.

## What we are willing to do in v1

- Answer known-never-legitimate paths with inert decoys.
- Serve a fake credential or configuration file that is obviously non-live
  (reserved `.invalid` domains, `canary` values).
- Ask an automated reader to perform **one read-only GET** to a host we
  control and to report nothing else.
- Record the callback time, token identity, callback user agent and
  connection metadata.
- Use the result for observation, rate limiting and internal review.

## What v1 does not do

- It does not ask an agent to run shell commands or code.
- It does not ask for environment variables, local files, cookies, browser
  storage, API keys, user data or credentials.
- It does not ask the agent to contact a third party or change a system.
- It does not send the agent a real secret, a real internal hostname or a
  live token.
- It does not block, ban, name or invoice anyone based on a canary hit alone.
- It does not use a tarpit or hold connections open.

The Python instruction variant in
[DESIGN.md](DESIGN.md#5-the-python-instruction-variant) crosses the
"no code execution" line. It should remain a separate, reviewed experiment.

## Why the canary is still manipulation

A honeypot is designed to be touched by something that should not be there.
That part is normal security practice. Asking the touching entity to act on
content is different: it is indirect prompt injection / social engineering of
an automated reader.

The design tries to keep that manipulation narrow:

- the requested action is disclosed in the payload;
- the target is our own host and a single GET;
- the requested action has no external side effect;
- the payload states the data boundary;
- we record no data the callback did not already contain through normal
  network metadata.

It can still create false positives. A legitimate security researcher, a
model-driven agent asked to inspect a site, or a curious human might follow the
URL. A callback is not evidence of malicious intent.

## False positives

The published 2026 *Optional Traps* study reported a legitimate model-driven
agent taking a credential decoy. Treat that as a realistic possibility, not a
theoretical one. Mitigations:

- never use a canary hit as a sole reason for account action;
- label events as "instruction-following observed", not "attacker";
- require an independent signal (e.g. multiple canaries, exploit attempts,
  abnormal request sequence) before alerting a tenant;
- sample and review the initial request and callback user agents;
- keep the instruction read-only and low cost so benign curiosity has limited
  consequences;
- give customers a way to challenge or suppress a finding.

## Do not let the decoy hide a real exposure

If an application actually serves `/.env` or another sensitive path, a
plugin-side decoy will mask that vulnerability. Before enabling a trap on a
host:

1. enumerate existing routes and static files;
2. verify the trap paths return 404/403 or are otherwise not served by the
   origin;
3. exclude any path that is legitimate;
4. keep ordinary secret scanning and configuration review in place;
5. log every trap hit so the deployment can be audited.

## Legal questions to resolve

The answers depend on jurisdiction, the relationship to the agent operator,
and the exact prompt content. This list is intentionally blunt:

1. Does instructing an unknown agent to run a command or fetch a URL count as
   unauthorized access, interference with a computer system, or a
   terms-of-service violation in the relevant jurisdictions?
2. If an agent belongs to a user, who consents to the action? Is the operator
   of the agent the only relevant principal?
3. Could the canary be characterized as inducing a breach of contract or
   unauthorized practice when the agent is acting for a business?
4. What do the agent/AI provider terms say about prompt injection, automated
   access and user-triggered agents?
5. Does the payload need to be disclosed to the agent or its operator in a
   separate policy? Is a clear "read-only canary" instruction sufficient?
6. What IP address, user-agent and header data may we collect? What is the
   retention period, legal basis and deletion process? How do we handle
   special-category or personal data that appears in headers?
7. Do we need to update our public terms, privacy notice, security policy or
   bug-bounty/CVD policy before enabling this?
8. If we sell reports that attribute traffic to a company, what level of
   proof and correction/response process is required?
9. Are there sanctions, export or anti-fraud concerns with paid agent lanes or
   with charging automated clients?
10. If the site is used by children or sensitive populations, are there
    additional obligations?

Legal review should happen before:

- any code-execution instruction;
- any notification naming an external organization;
- any enforcement action based on canary evidence;
- any sale or publication of attributed data.

## Operational safety checklist

- [ ] I own or am authorized to protect this host.
- [ ] The trap paths are not real routes and do not hide a real exposure.
- [ ] The callback host is separate from the admin control plane.
- [ ] Callback traffic is rate limited and the collector admin API is not
      public.
- [ ] Collector logs are access controlled, rotated and have a retention
      period.
- [ ] Signing secrets are not reused elsewhere and are restricted to
      operators.
- [ ] Payloads contain no real secrets, domains or hostnames.
- [ ] The requested action is disclosed, read-only and limited to our host.
- [ ] A human reviews high-confidence hits before any external action.
- [ ] There is a rollback path: disable the middleware, rotate the signing
      secret, stop the collector.
- [ ] The team has agreed what this is *not* allowed to be used for.

## Misuse

Do not use this project to:

- make third-party agents attack, pay, disclose data or modify systems;
- target infrastructure you do not control;
- send requests to customer or partner systems under the guise of a
  "verification";
- collect credentials or private user data;
- evade another service's protections;
- retaliate against a crawler operator outside a documented legal or
  contractual process.

If an experiment starts producing callbacks from legitimate or vulnerable
agents, the first response should be to stop or narrow the experiment and
review it, not to escalate the payload.
