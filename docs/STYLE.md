# Weir engineering conventions

Follow [dvui-md3 style](https://github.com/cloudlest/dvui-md3/blob/main/docs/STYLE.md). Use Zig 0.17.1 or later and run `zig fmt` on changed files.

## Boundaries

- Keep `src/core` independent of operating systems, clocks, files, network handles and global allocators. Inject samples and timestamps. Express rates in bytes per second internally, decimal Mbps on input and whole bytes in counters. Use Unix seconds in UTC for persisted time and monotonic nanoseconds for buckets.
- The daemon owns the probe, SQLite, credentials and every policy decision. Clients treat the telemetry mapping as immutable. Version layouts and wire schemas explicitly. Bound untrusted lengths before allocating or slicing. Reject invalid values at the daemon boundary even when the client validates them too.
- Protect local management services in every enforcement path. Match the local TCP service port in both directions. Keep this exemption outside editable profiles. Fail visibly when a probe cannot enforce a policy.
- Keep MD3 widget setup, event handling and drawing distinct. Establish stable IDs for repeated controls. End every control and slot in its own scope. Give interactive charts keyboard access, an accessible label and a focus indicator. Retain no pointers into a frame arena across frames.

## Zig

Use PascalCase for types, camelCase for functions and snake_case for values and files. Use short, named steps with blank lines between them. Prefer `const`. Break up nested branches and complex literals. Favor typed errors, `try`, `defer` and `errdefer`. Catch errors where recovery or useful context is possible. Never silently claim an operation succeeded after an error. Keep secrets out of logs.

Default to no comment. Explain only non-obvious constraints, ownership, numeric stability and non-local effects. Keep accurate comments. Avoid narration, dead code, change history, measurements without dates and time hedges. Use plain sentences without em dashes or semicolons. Let long comments run to roughly 140 characters before wrapping.

## Verification

Before every commit run `zig fmt --check build.zig build.zig.zon src tools tests` and `zig build test`. Run `zig build snapshots` for visual changes and inspect every PNG for contrast, clipping, focus rings and state layers. Keep commits buildable, focused and titled with a Conventional Commit such as `feat(core): evaluate rolling budgets`.

## Network probes

Match executable identity with the image that owns a socket. Use the initiator for firewall direction and packet direction for rates. Treat traffic from unknown processes explicitly. Resolve policy keys before publication, switch all rules atomically and keep the previous generation for database rollback. Publish actual capability and loss counters. Keep packet payloads limited to ephemeral DNS and TLS attribution. Verify privileged enforcement in a disposable guest without a network adapter.
