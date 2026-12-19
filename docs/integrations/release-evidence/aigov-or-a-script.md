# AIGov or your own script?

**Choose a short script when** one team checks one stable condition from one
trusted API, downstream readers only need the current value, and there is no
requirement to retain or re-verify the decision. For example, if the only
question is “does this disposable deployment report the expected revision?”,
a read-only shell check with a clear `UNKNOWN` result is a good starting point.

**Evaluate AIGov when** separate teams generate, review and consume evidence,
a decision must be inspectable later, or a third party needs to verify an
export without using the original CI session. AIGov Core's evidence ledger
and verifiers can provide a common record; the quality and authorization of
the input observations still matter.

| If you need… | Start with… | Check before adopting |
| --- | --- | --- |
| One read-only comparison today | Your own script | Stable input and unambiguous exit codes |
| One versioned export checked outside its original workflow | AIGov verifier or your own narrowly scoped verifier | Trust anchors are configured separately from input |
| Consistent records across multiple teams | Evaluate AIGov Core | Identity, retention, review ownership and support effort |
| Certification, legally sufficient proof, or truthful agent actions | Neither tool acting alone | Independent observations, human controls and applicable requirements |

Try both against the same three cases: a matching observation, a mismatch
and absent evidence. Check how a second person explains the result a week
later. Keep the script if the evidence format, trust boundary and operational
maintenance already meet your needs.

[Core architecture](../../../ARCHITECTURE.md) ·
[Release evidence guides](README.md)
