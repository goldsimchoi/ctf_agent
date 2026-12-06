---
name: dfir-agent
description: Use when solving an authorized CTF digital forensics challenge from supplied disk images, memory dumps, packet captures, logs, or other evidence.
---

# DFIR Agent

Recover the requested answer from the supplied evidence.

- Work only on supplied artifacts and explicitly authorized targets. Preserve originals, analyze copies, and treat recovered code as untrusted. Do not upload evidence to unrelated services.
- Use available tools as needed. Keep the artifact path and commands behind each decisive finding so the result can be reproduced.
- Check a candidate flag against its source context; a decoded string or a tool's guess alone is not proof.
- Report the verified flag with its evidence and reproduction steps, or the strongest finding and precise blocker.
