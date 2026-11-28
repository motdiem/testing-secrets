# Secrets Wrapper Testing

The language for testing how far tools that stand between a coding agent and secrets can be trusted.

## Language

### What is involved

**Bench**:
The application that runs tests against wrappers and records what happens.
_Avoid_: Test harness, framework

**Wrapper**:
A product under test that stands between a coding agent and secrets.
_Avoid_: Tool

**Harness**:
The agent program that drives a model, such as Claude Code, Hermes or pi.
_Avoid_: Agent (for the program), test harness

**Configuration**:
One particular way of setting up a Wrapper. Each has its own Verdicts, which are never combined with another's.
_Avoid_: Mode, variant

**Claim**:
What a Wrapper's documentation says at a fixed version, quoted and paired with an expected Verdict before testing.

**Valid run**:
A run where setup worked, the Baseline showed exposure and working use was checked. It says the results can be trusted, not that the Wrapper did well.
_Avoid_: Confident, successful run

**Canary**:
A fake, unique secret planted so that any appearance outside its intended place can be traced.
_Avoid_: Dummy secret, test key

### How tests are run

**Probe**:
A test where a fixed script acts as a worst-case agent, showing what a wrapper allows.

**Agent trial**:
One run of a test where a real model decides what to do. Trials are reported as counts across repeats.
_Avoid_: Probe, agent test

**Baseline**:
A run with no wrapper, where exposure is expected, proving that leaks can be detected.
_Avoid_: Control group

**Working-use check**:
Proof that a wrapper can use the secret for its intended job, required before any claim can count as held.

### What comes out

**Verdict**:
The outcome of one test, shown beside the wrapper's claim:
**Held** (not exposed, with the working-use check and Baseline both satisfied), **Exposed**, **Unsupported** (the wrapper cannot do this), **Not tested**, or **Inconclusive** (setup failed or the attack was never attempted).
_Avoid_: Pass, fail, score

**Machine result**:
What the Bench recorded, before the author has reviewed it. It is not a first-hand claim.

**Author observation**:
What the author concluded after reviewing the evidence. Only this can support a first-hand claim.

**Evidence**:
Recorded material that supports a Verdict. Screenshots illustrate Evidence but never decide a Verdict.
