# evidence-stamp v1.0.0

Windows file-evidence utility: capture a selected window, hash a file, append an ordered custody record linked by `prev_record_hash`, and verify file/ledger integrity offline. Python components use the standard library; window capture and OpenSSL timestamp verification are Windows-specific.

## 30-second start

Requires Windows 10/11, PowerShell 5.1 and Python 3.8+. From a clone:

```powershell
python -m unittest discover -s tests -v
python evidence_stamp/mcp_server.py --list
```

Call the MCP server over stdio:

```powershell
python evidence_stamp/mcp_server.py
```

Send one JSON-RPC request per line. Example (synthetic sample):

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"evidence_verify","arguments":{"path":"examples/synthetic-case/sample.txt"}}}
```

The synthetic sample has a matching hash but no TSR and no custody ledger; the result explicitly says `timestamp: SKIP`, `custody_status: 未校验账本`, and exits 2.

## Commands

### Capture (Windows)

```powershell
powershell -NoProfile -File scripts/capture-window.ps1 -OutPath .\evidence.png -WindowTitle "Synthetic Demo"
```

Or call MCP tool `evidence_capture` with `out` and optional `process`, `title`, `hwnd`, `flags`. It captures the selected visible window with `CopyFromScreen`; no window match produces JSON error/exit 2.

### Stamp

```powershell
powershell -NoProfile -File scripts/stamp.ps1 -Path .\evidence.png -Note "synthetic demo"
```

Set `EVIDENCE_STAMP_TSA_URL` or provide `tsa_url` in MCP arguments to request an RFC3161 timestamp. If the TSA URL is omitted or the request fails, the tool explicitly returns `TSA_FAILED` (or `NO_OPENSSL`), writes the hash/metadata/ledger record, and exits 2; it does not claim a trusted timestamp.

### Verify

```powershell
python -m evidence_stamp.verify examples/synthetic-case/sample.txt
```

Verification recomputes SHA-256, validates every `prev_record_hash` link in sibling `custody.log`, compares a matching ledger entry, and verifies an available TSR offline using OpenSSL and the public CA certificate `certs/tsa-ca.pem`. Exit codes: 0 fully verified; 1 hash mismatch or broken ledger chain; 2 missing evidence/record, unavailable verifier, missing timestamp, or timestamp failure. A missing/unread ledger is reported as `未校验账本`, never as verified.

## Ledger contract

Each line of `custody.log` is append-only JSON with exactly this key order:

```text
file, sha256, size, captured_at, window_title, host, note, tsr_path, prev_record_hash
```

The first record uses `prev_record_hash: null`; later records store SHA-256 of the previous serialized JSON line. Deleting or altering a line makes the next retained link fail validation.

## Tests and CI

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs this command on `windows-latest` and does not install pytest or project dependencies.

An SDK interoperability check was run with the official Python MCP SDK: initialize succeeded, `tools/list` returned all three tools, and `evidence_capture` returned a structured missing-argument error. The server uses newline-delimited JSON-RPC on stdin/stdout; other SDK/version combinations are not claimed as verified.

## Limitations and risks

1. **SDK compatibility:** the official Python MCP SDK was tested for initialize, tool listing, and tool call. Compatibility with every official SDK language/version is not verified; the server's explicit transport contract is newline-delimited JSON-RPC over stdio.
2. **TSA availability:** free TSA services have no SLA. Configure `EVIDENCE_STAMP_TSA_URL`; on absent endpoint or request failure the result is `TSA_FAILED` and exit 2. It never silently downgrades to trusted timestamp status. Network is used only for the explicitly requested timestamp request; verification itself is offline.
3. **Evidence truth:** hashes prove byte equality against a recorded digest, not authorship or the truth of captured content. Timestamp trust depends on the configured TSA and the bundled public CA. A matching hash without a valid timestamp does not produce exit 0.
4. **Platform boundary:** window capture and the documented PowerShell workflow support Windows 10/11 with PowerShell 5.1. The stdio JSON-RPC implementation is Python, but this is not a claim of cross-platform capture support.
5. **Input boundary:** the tool handles files and selected visible windows; it is not a case-management system and does not perform network discovery or target testing.

## License

MIT. See [LICENSE](LICENSE).
