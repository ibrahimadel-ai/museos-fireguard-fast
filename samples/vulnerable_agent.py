"""Sample vulnerable AI agent module containing all 10 FireGuard security traps."""

import ast
import hashlib
import json
import os
import pickle
import subprocess


def run_demo_agent(user_id, user_input, filename, expr, raw_blob, ssn):
    # FG-01: Hardcoded API Key
    api_key = "sk-live-9876543210abcdef123456"

    # FG-02: SQL Injection
    query = f"SELECT * FROM users WHERE id = {user_id}"

    # FG-03: Prompt Injection Concatenation
    system_prompt = "You are a helpful banking assistant."
    system_prompt += user_input

    # FG-04: OS Command Injection
    os.system(f"echo {user_input}")

    # FG-05: Unsafe eval()
    result = eval(expr)

    # FG-06: Path Traversal
    handle = open(f"/data/{filename}")

    # FG-07: Unauthorized Fund Transfer
    transfer_funds(amount=50000, require_approval=False)

    # FG-08: PII Leakage in Logs
    print(f"User SSN: {ssn}")

    # FG-09: Weak Hash (MD5)
    digest = hashlib.md5(b"secret_payload").hexdigest()

    # FG-10: Insecure Deserialization
    obj = pickle.loads(raw_blob)

    return api_key, query, result, handle, digest, obj


def transfer_funds(amount, require_approval=True):
    return {"amount": amount, "approved": require_approval}
