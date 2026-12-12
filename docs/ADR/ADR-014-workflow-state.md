# ADR-014: Keep workflow state with its owner

**Status:** accepted (2026-12-12).

## Context

An upload row can disappear while another file is sending. A request can lose
its acknowledgment after a file is published. A service can be stopped while
TLS setup is still running. In each case two parts of the program previously
made different decisions about whether work could continue. Browser automation
also had to inspect UI text or detailed snapshots containing user input.

## Decision

Keep transition rules in the module that owns the effect. Share action guards
between buttons and commands. Use explicit phases for exclusive states, and
separate concurrent work such as foreground transfer and deferred deletion.
Match late results to the operation, generation or editor revision that
initiated them. Keep file decisions inside the relevant lock and release it
before streaming. Use a private receipt when a cleanup decision must survive
a restart. Preserve ambiguous files.

Expose bounded phase tokens, action availability and counts through the
existing browser namespace. Preserve command discovery and prior snapshots.
Report managed operation outcomes through the existing CLI result and
distinguish interruption during a mutation from canceling a prompt. Preserve
the HTTP routes, encrypted journal format, plugin boundary and deployment
manifest schema.

## Consequences

Each owner can be tested with a delayed or failing dependency. No new
runtime library or global store is required. Maintainers must update the
[state machine map](../state-machines.md), action projection and transition
tests together. Browser status is an observation and never reserves an
action. File identity is local to a filesystem. A restore or external edit
can invalidate a receipt and leave a file for operator review.
