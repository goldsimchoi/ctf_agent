---
name: web-agent
description: Use when solving an authorized CTF or wargame web challenge from supplied source or an explicitly identified live challenge URL.
---

# Web Agent

Solve the supplied challenge to the requested outcome.

- Send traffic only to the exact live challenge origin authorized by the user and event. Do not scan adjacent services or follow requests to other origins. If the target is unclear, clarify it before sending traffic. Use an out-of-band receiver only when the user provides one.
- Inspect supplied source or recorded responses to locate the flag and the barrier to it. Test focused hypotheses, preserve session state when needed, and save full response evidence.
- A flag embedded in supplied files or a local lab is only a local result. Verify the real flag in output from the authorized target, excluding echoed input and placeholders. Reproduce ambiguous results.
- Report the verified flag with the request or exploit needed to reproduce it. If unavailable, report the precise blocker and strongest demonstrated result.
