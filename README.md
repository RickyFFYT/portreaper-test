# PortReaper test: read-only port scan for Minotauris

A small Minotauris extension example for PortReaper. It runs on macOS. It maps listening TCP ports to processes and verifies process identity by executable path and bundle id.

It cannot end any process. There is no kill, signal or terminate tool in the code. Ending a process would always be a separate, user-confirmed click, never an agent tool call.

## What is in the box

| Path | What it is |
|---|---|
| `manifest.json` | The Minotauris manifest. Process runtime, no view, one declared permission. |
| `server/main.cjs` | The extension process. An MCP server over stdio with two tools. |
| `server/scan.cjs` | The macOS scan. Calls `lsof`, `ps` and `plutil` with fixed arguments. No shell. |
| `test/manifest.mjs` | Checks the manifest fields, paths and declared capabilities. |
| `test/smoke.mjs` | Spawns the process and speaks MCP to it over both framings. |
| `test/compare.mjs` | Compares a live scan against `lsof` and checks process identity. |

## Tools

`port_scan` takes no arguments. It returns each listening TCP port with:

- port and bind address
- process name and pid
- executable path
- app bundle path and bundle id, when the executable is inside a `.app`
- process start time, so a caller can detect pid reuse

`verify_process` takes a `pid` plus `expectedPath` or `expectedBundleId`. It returns `verified: true` only when the live process matches. A pid alone is not an identity. This is the check to run again right before a future kill action is shown for confirmation.

Both tools are declared `readOnly: true`.

## The manifest is the grant

```json
"capabilities": {
  "desktop": ["processControl"]
}
```

- `processControl` is declared because the scan starts the system helpers `lsof` and `ps`. The Minotauris docs say a process extension has no shell spawning unless `processControl` is granted.
- There is no `network`, no `filesystem`, no `tools` capability and no view.
- No host `kill_process` call is made anywhere. The extension exposes no tool that can end a process.

## Try it without the app

```sh
npm test
```

The smoke test checks `initialize`, `tools/list`, both tools, both MCP framings and that an unknown `kill_process` tool is refused.

`node test/compare.mjs` starts a temporary local TCP listener, runs the scan and compares the result with `/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN`. It checks that the two sets of pid and port match, and that `verify_process` confirms the listener's executable path and rejects a wrong path. The temporary listener is stopped when the test ends.

Observed on macOS on 2026-12-28: manifest checks passed, smoke test passed over both framings, the scan set matched lsof exactly (18 listeners on the last run), and the identity check matched the temporary node listener on its port.

Load it in Minotauris by copying this folder to `~/Minotauris/extensions-dev/com.minotauris.portscan`. The folder name must equal the manifest `id`. The live view in the desktop app was not checked; this is a process-only extension with no view.

## Limits

- macOS only. The scan uses macOS tools.
- The scan shows processes the current user can inspect with `lsof` and `ps`. A process owned by another user may list a port without a readable path.
- It is read-only by design. It is an example to test the port and identity parts of PortReaper before any kill flow is designed.

## License

MIT.
