#!/usr/bin/env python3
# M1 verify logic: offline hash verification + timestamp status parsing

import json
import hashlib
import os
import subprocess
import re
import sys
from pathlib import Path
from typing import Tuple, Dict, Any

def verify_evidence(file_path: str) -> Tuple[Dict[str, Any], int]:
    """
    Verify evidence: hash + timestamp offline
    
    Returns:
        (result_dict, exit_code)
        exit_code:
            0 - hash OK + timestamp PASS
            1 - hash mismatch or chain broken
            2 - tool/dependency/input error (file missing, cannot read forensic.json, no openssl)
    """
    p = Path(file_path)
    
    # Check file exists
    if not p.exists():
        return {
            "hash_ok": False,
            "custody_hit": None,
            "custody_status": "未校验账本",
            "verdict": f"❌ 文件不存在: {file_path}"
        }, 2
    
    # Compute file hash
    computed_hash = compute_sha256(str(p))
    
    # Look for .forensic.json
    forensic_path = p.parent / f"{p.name}.forensic.json"
    forensic_data = {}
    recorded_hash = None
    
    if forensic_path.exists():
        try:
            with open(forensic_path, 'r', encoding='utf-8-sig') as f:
                forensic_data = json.load(f)
                recorded_hash = forensic_data.get('sha256')
        except Exception as e:
            return {
                "hash_ok": False,
                "custody_hit": None,
                "custody_status": "未校验账本",
                "verdict": f"❌ 无法读取 forensic.json: {e}"
            }, 2
    
    # Compare hash (case-insensitive)
    # recorded_hash must be present and match computed_hash to be "ok"
    if recorded_hash is None:
        hash_ok = False
        result = {
            "hash_ok": hash_ok,
            "computed_hash": computed_hash,
            "recorded_hash": recorded_hash,
            "timestamp": "SKIP",
            "timestamp_time": None,
            "custody_hit": None,
            "custody_status": "未校验账本",
            "verdict": "❌ 无哈希记录，无法证明完整性"
        }
        return result, 2
    
    hash_ok = computed_hash.lower() == recorded_hash.lower()
    result = {
        "hash_ok": hash_ok,
        "computed_hash": computed_hash,
        "recorded_hash": recorded_hash,
        "timestamp": "SKIP",
        "timestamp_time": None,
        "custody_hit": None,
        "custody_status": "未校验账本",
        "verdict": None
    }

    # Validate the append-only ledger before evaluating timestamp status. A broken
    # chain is an integrity failure even if this file's sidecar hash matches.
    custody_path = p.parent / "custody.log"
    if custody_path.exists():
        from evidence_stamp.ledger import verify_ledger
        chain = verify_ledger(custody_path)
        if not chain["valid"]:
            result["custody_status"] = "CHAIN_BROKEN"
            result["custody_hit"] = False
            result["verdict"] = "⛔ 账本链断裂"
            result["ledger_error"] = chain["error"]
            result["ledger_broken_at_line"] = chain["broken_at_line"]
            return result, 1
        ledger_lines = custody_path.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in ledger_lines]
        matching = [row for row in records
                    if row["file"] in (p.name, str(p), str(p.resolve()))]
        if matching:
            ledger_hash = matching[-1]["sha256"]
            result["custody_hit"] = ledger_hash == computed_hash
            result["custody_status"] = "VALID_MATCH" if result["custody_hit"] else "HASH_MISMATCH"
            if not result["custody_hit"]:
                result["verdict"] = "⛔ 账本哈希不符"
                return result, 1
        else:
            result["custody_status"] = "VALID_NO_MATCH"
    
    if not hash_ok:
        result["verdict"] = "⛔ 文件已被修改（哈希不符）"
        return result, 1
    
    # Check for .tsr (timestamp response)
    tsr_path = p.parent / f"{p.name}.tsr"
    if tsr_path.exists():
        ts_result = verify_timestamp(str(tsr_path), str(p))
        result.update(ts_result)
        
        if result["timestamp"] == "FAIL":
            return result, 2
        elif result["timestamp"] == "PASS":
            if result["custody_status"] != "VALID_MATCH":
                result["verdict"] = "⚠️ 未校验账本"
                return result, 2
            result["verdict"] = "✅ 证据成立"
            return result, 0
    else:
        # No timestamp - cannot verify
        result["timestamp"] = "SKIP"
        result["verdict"] = "⚠️ 未验证时间戳"
        return result, 2
    
    # A timestamp status other than explicit PASS is not success. Preserve
    # timestamp parser errors such as NO_OPENSSL/NO_CA as an unverified result.
    result["verdict"] = "⚠️ 未验证时间戳"
    return result, 2

def compute_sha256(file_path: str) -> str:
    """Compute SHA256 of file"""
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def verify_timestamp(tsr_path: str, evidence_path: str) -> Dict[str, Any]:
    """
    Verify RFC3161 timestamp offline using openssl
    
    Returns dict with keys: timestamp, timestamp_time, timestamp_detail
    """
    result = {
        "timestamp": "SKIP",
        "timestamp_time": None,
        "timestamp_detail": None
    }
    
    # Try to find openssl
    openssl_paths = [
        "C:\\Program Files\\Git\\usr\\bin\\openssl.exe",
        "C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe",
        "C:\\Program Files (x86)\\Git\\usr\\bin\\openssl.exe"
    ]
    
    openssl_exe = None
    for path in openssl_paths:
        if os.path.exists(path):
            openssl_exe = path
            break
    
    if not openssl_exe:
        result["timestamp"] = "NO_OPENSSL"
        result["timestamp_detail"] = "openssl not found. Install Git for Windows to verify timestamps."
        return result
    
    # Try to verify timestamp
    try:
        # Look for CA cert in _tsa/
        package_root = Path(__file__).resolve().parent.parent
        ca_candidates = [
            package_root / "certs" / "tsa-ca.pem",
            Path(sys.prefix) / "certs" / "tsa-ca.pem",
            Path(sys.prefix) / "Scripts" / "certs" / "tsa-ca.pem",
        ]
        ca_cert = next((candidate for candidate in ca_candidates if candidate.exists()), ca_candidates[0])
        
        if not ca_cert.exists():
            result["timestamp"] = "NO_CA"
            result["timestamp_detail"] = f"CA cert not found: {ca_cert}"
            return result
        
        # Verify: openssl ts -verify -in <tsr> -data <file> -CAfile <ca>
        cmd = [
            openssl_exe, "ts", "-verify",
            "-in", tsr_path,
            "-data", evidence_path,
            "-CAfile", str(ca_cert)
        ]
        
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        
        output = proc.stdout + proc.stderr
        result["timestamp_detail"] = output.strip()
        
        if "Verification: OK" in output:
            result["timestamp"] = "PASS"
            # Try to extract time from output
            time_match = re.search(r'Time stamp token:\s+Version:\s+1\s+\(0x0\).*?time: (.*?)$', output, re.MULTILINE | re.DOTALL)
            if time_match:
                result["timestamp_time"] = time_match.group(1).strip()
            else:
                # Look for simpler time format
                time_match = re.search(r'(\w+ \d+ \d+:\d+:\d+ \d+ GMT)', output)
                if time_match:
                    result["timestamp_time"] = time_match.group(1)
        else:
            result["timestamp"] = "FAIL"
        
        return result
    
    except subprocess.TimeoutExpired:
        result["timestamp"] = "FAIL"
        result["timestamp_detail"] = "openssl ts verify timeout"
        return result
    except Exception as e:
        result["timestamp"] = "FAIL"
        result["timestamp_detail"] = str(e)
        return result

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python verify.py <file_path>")
        sys.exit(2)
    
    result, exit_code = verify_evidence(sys.argv[1])
    print(json.dumps(result, indent=2, ensure_ascii=False))
    sys.exit(exit_code)
