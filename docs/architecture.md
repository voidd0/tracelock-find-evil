# TraceLock Architecture

TraceLock uses the **custom MCP server / typed-tool** pattern recommended by the FIND EVIL! brief, but the first public package keeps the execution local and deterministic so judges can reproduce it quickly.

## Components

1. **Case loader**
   - Reads structured case events.
   - Calculates a SHA-256 hash of the case file.
   - Never writes back to the source case.

2. **Typed analyzers**
   - `password_spray`
   - `vpn_success_after_spray`
   - `persistence_task_created`
   - `suspicious_archive_staged`

3. **Self-correction loop**
   - Reviews findings marked `needs-corroboration`.
   - Searches only related host/user/network context.
   - Upgrades findings only when additional events support them.

4. **Integrity logger**
   - Emits timestamped tool calls.
   - Stores evidence event ids and per-event hashes.
   - Reports whether destructive tools were exposed.

5. **Accuracy scorer**
   - Compares confirmed finding kinds against documented ground truth.
   - Reports precision and recall.

## Boundary

TraceLock is defensive-only. It does not expose shell execution, file deletion, lateral movement, credential extraction, or exploit primitives. It is designed around evidence preservation and reviewer traceability.

## Next SIFT step

The next version should wrap SIFT/Protocol SIFT tools behind typed read-only functions: timeline extraction, prefetch parsing, Amcache review, event-log queries, and memory indicators. The same self-correction and evidence-hash layer will sit above those tools.
