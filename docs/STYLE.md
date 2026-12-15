# Weir Style Guide

Engineering conventions for `weir` (Zig `>= 0.17.1`, C, and eBPF). Run `zig fmt` on every changed `.zig` file.

## Zig structure and readability

- **Naming:** `PascalCase` for types, `camelCase` for functions, and `snake_case` for variables, fields, and files.
- **Short named steps:** Separate logical steps with blank lines. Prefer `const` for fixed values and `var` only for values that mutate.
- **Shallow control flow:** Split nested `if`, `orelse`, and `catch` chains into explicit early returns or helper functions.
- **Formatting literals:** Spread complex struct literals across lines, while keeping short pairs (such as coordinates or sizes) on one line.
- **Errors and cleanup:** Use typed error sets with `try`, `defer`, and `errdefer`. Catch errors where you can recover or add context. Never swallow errors, report success after a failure, or log keys and secrets.

```zig
const dir = try a.dupeSentinel(u8, options.run_dir, 0);
try net.prepareRunDir(dir);

const sock_path = try a.printSentinel("{s}/control.sock", .{options.run_dir}, 0);
var local = try net.Listener.local(sock_path);
defer local.close();
```

## Module boundaries

- **`src/core`:** Pure logic only. Do not import OS, filesystem, clock, network, or global allocator APIs. Pass `Allocator` and timestamps (`u64`) explicitly.
- **`src/transport`:** Owns sockets, shared memory, TLS, and OS permission checks (`platform.c`, `tls.c`, `root.zig`). Validate and bound untrusted frame lengths before allocating or slicing.
- **`src/daemon`:** Owns probes, SQLite, credentials, and all policy decisions. Re-validate untrusted inputs at the daemon boundary even when the CLI or GUI already checked them.
- **`src/gui`:** Treats mapped telemetry memory as read-only. Never retain pointers into the per-frame arena across frames.

## Units and time

- **Rates:** Store bytes/sec internally, accept decimal Mbps on user input, and count whole bytes in counters.
- **Timestamps:** Use UTC Unix seconds for persisted records (`weir.db`) and monotonic nanoseconds for rate and bucket math.

## GUI

- Keep widget setup, event handling, and custom drawing in separate steps.
- Give repeated controls stable, unique tags/IDs (for example `ui.fmt("options-{s}", .{row.app})`).
- Close every container and slot in its own scope (`defer slot.deinit()`).
- Give interactive charts and custom controls keyboard navigation, an accessible label, and a visible focus indicator.

## Probes, C, and SQLite

- **Identity and direction:** Match executable identity with the image that owns the socket. Use the initiator for firewall direction and packet direction for byte and rate counters. Handle unknown processes explicitly.
- **Policy updates:** Resolve policy keys before publication, swap rule generations atomically, and keep the previous generation for rollback on database failure. Publish real capability and loss counters.
- **Safety:** Always exempt the local management TCP port in both directions outside editable profiles. Fail visibly when a probe cannot enforce a policy.
- **C and syscalls:** Check return values, reject symlinks (`O_NOFOLLOW`, `lstat`), and limit packet payload inspection to ephemeral DNS and TLS attribution.
- **SQLite:** Always bind parameters (`Query.bind`). Never interpolate strings into SQL.

## Comments

Default to no comment. Ask **what would a future reader miss if this comment disappeared?** If the code already answers that, omit the comment. If the code is hard to follow, pick a clearer name, a smaller function, or a tighter type first.

- **Explain why, not what:** Keep comments for non-obvious invariants, ownership or lifetime obligations, syscall or eBPF verifier constraints, numeric stability, and non-local side effects.
- **Doc comments (`///`):** Use `///` only for caller obligations (ownership, thread safety, lifetime). Omit `///` that just restates a function name or signature.
- **Keep comments durable:** No line-by-line narration, commented-out code, prompts, or bug/commit history. Avoid time hedges ("currently", "today") and undated counts or timings.
- **Line length and punctuation:** Let longer comments run to roughly 140 characters before wrapping, and start a new line earlier for a distinct point or paragraph. Avoid hard wrapping at 72 or 80 columns. Write plain sentences without em dashes or semicolons, using separate sentences or words like "because" and "while".

```zig
// Bad: narrates what the code already says
// Set directory permissions to 0750
try net.prepareRunDir(dir);

// Good: explains the non-obvious constraint and consequence
// Service startup sets umask 0077 to protect weir.db, so run_dir must be widened to 0750 root:weir for GUI and CLI clients to connect.
try net.prepareRunDir(dir);
```

## Verification

Before every commit, run:

```bash
zig fmt --check build.zig build.zig.zon src tools tests
zig build test
```

For GUI or visual changes, also run `zig build snapshots` and inspect every generated PNG for contrast, clipping, focus rings, and state layers across themes. Keep commits focused and titled with a Conventional Commit such as `feat(core): evaluate rolling budgets`.
