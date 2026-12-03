#!/usr/bin/env python3
# MCP stdio server for evidence-stamp (M1 · verify only)
# Protocol: line-delimited JSON-RPC 2.0

import sys
import json
import subprocess
import os
from pathlib import Path

# Allow both `python -m evidence_stamp.mcp_server` and direct script execution.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Tool list
TOOLS = [
    {
        "name": "evidence_capture",
        "description": "Capture a selected Windows application window to PNG and record metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "process": {"type": "string", "description": "Process name"},
                "title": {"type": "string", "description": "Window title"},
                "hwnd": {"type": "integer", "description": "Window handle"},
                "out": {"type": "string", "description": "Output path (required)"},
                "flags": {"type": "integer", "description": "Capture flags (default: 2)"}
            },
            "required": ["out"]
        }
    },
    {
        "name": "evidence_stamp",
        "description": "Hash evidence, request an RFC3161 timestamp, and append the custody chain.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File path (required)"},
                "note": {"type": "string", "description": "Note"},
                "tsa_url": {"type": "string", "description": "TSA URL"},
                "recurse": {"type": "boolean", "description": "Recursive (default: false)"}
            },
            "required": ["path"]
        }
    },
    {
        "name": "evidence_verify",
        "description": "Verify evidence hash and timestamp offline",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Evidence file path (required)"}
            },
            "required": ["path"]
        }
    }
]

class MCPServer:
    def __init__(self):
        self.initialized = False
    
    def handle_initialize(self, params):
        self.initialized = True
        requested = params.get("protocolVersion", "2024-11-05")
        return {
            "protocolVersion": requested,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "evidence-stamp", "version": "1.0.0"},
        }
    
    def handle_tools_list(self):
        return {"tools": TOOLS}
    
    def handle_tools_call(self, name, arguments):
        if name == "evidence_verify":
            return self._tool_verify(arguments)
        if name == "evidence_capture":
            return self._tool_capture(arguments)
        if name == "evidence_stamp":
            return self._tool_stamp(arguments)
        return {"ok": False, "error": "Unknown tool", "exit_code": 2}

    def _tool_capture(self, args):
        try:
            from datetime import datetime, timezone
            import hashlib
            import socket
            from evidence_stamp.capture import capture_window

            out = args.get("out")
            if not out:
                return {"ok": False, "error": "out is required", "exit_code": 2}
            metadata = capture_window(
                out_path=out, process=args.get("process", ""),
                title=args.get("title", ""), hwnd=args.get("hwnd"),
                flags=args.get("flags", 2),
            )
            output = Path(metadata["file"])
            digest = hashlib.sha256(output.read_bytes()).hexdigest()
            captured_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            record = {
                "file": output.name,
                "sha256": digest,
                "size": output.stat().st_size,
                "captured_at": captured_at,
                "window_title": metadata.get("window_title", ""),
                "host": socket.gethostname(),
                "note": "",
                "tsr_path": None,
                "prev_record_hash": None,
            }
            sidecar = output.with_name(output.name + ".forensic.json")
            sidecar.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return {"ok": True, "data": {"file": str(output), "record_path": str(sidecar),
                                              "sha256": digest, "captured_at": captured_at,
                                              "window_title": record["window_title"]}, "exit_code": 0}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "exit_code": 2}

    def _tool_stamp(self, args):
        try:
            from evidence_stamp.stamp import stamp_file
            path = args.get("path")
            if not path:
                return {"ok": False, "error": "path is required", "exit_code": 2}
            result = stamp_file(path, note=args.get("note", ""), tsa_url=args.get("tsa_url"))
            return {"ok": result["exit_code"] == 0, "data": result,
                    "exit_code": result["exit_code"]}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "exit_code": 2}

    def _tool_verify(self, args):
        """Verify file hash, local timestamp and custody chain."""
        try:
            path = args.get("path")
            if not path:
                return {"ok": False, "error": "path is required", "exit_code": 2}
            from evidence_stamp.verify import verify_evidence
            result, exit_code = verify_evidence(path)
            return {"ok": exit_code == 0, "data": result, "exit_code": exit_code}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "exit_code": 2}
    
    def run(self):
        """Run stdio NDJSON-RPC server"""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            
            msg = {}
            try:
                msg = json.loads(line)
                response = self.dispatch(msg)
                if response is not None:
                    print(json.dumps(response, ensure_ascii=False))
                    sys.stdout.flush()
            except Exception as e:
                error_response = {
                    "jsonrpc": "2.0",
                    "error": {"code": -32603, "message": str(e)},
                    "id": msg.get("id") if isinstance(msg, dict) else None
                }
                print(json.dumps(error_response, ensure_ascii=False))
                sys.stdout.flush()
    
    def dispatch(self, msg):
        """Dispatch JSON-RPC message"""
        method = msg.get("method", "")
        params = msg.get("params", {})
        msg_id = msg.get("id")
        
        result = None
        if method == "initialize":
            result = self.handle_initialize(params)
        elif method == "tools/list":
            result = self.handle_tools_list()
        elif method == "tools/call":
            payload = self.handle_tools_call(params.get("name"), params.get("arguments", {}))
            result = {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "isError": "error" in payload,
            }
        elif method == "notifications/initialized":
            return None
        else:
            return {
                "jsonrpc": "2.0",
                "error": {"code": -32601, "message": "Method not found: %s" % method},
                "id": msg_id
            }

        return {"jsonrpc": "2.0", "result": result, "id": msg_id}

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--list":
        for tool in TOOLS:
            print("- %s: %s" % (tool["name"], tool["description"]))
        return 0
    MCPServer().run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
