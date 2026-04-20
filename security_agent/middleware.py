# security_agent/middleware.py
# NOTE: This module is no longer called directly by agent_server.py.
# The scanning logic was moved inline into the monitor() middleware in
# agent_server.py so the request body is only read once (Starlette
# only allows one body read per request).
#
# This file is kept for reference / standalone use.

import urllib.parse
import json
from ml_engine.inference_engine import InferenceEngine
from alerts.session_manager import session_manager

engine = InferenceEngine()


def build_request_data(ip, url, method, query_params, headers, body: bytes) -> dict:
    """
    Build a normalised request_data dict from raw request components.
    Call this AFTER you have already read the body — do not read body here.
    """
    params = dict(query_params)

    if method == "POST" and body:
        body_str = body.decode("utf-8", errors="ignore")
        content_type = headers.get("content-type", "")

        if "application/json" in content_type:
            try:
                parsed = json.loads(body_str)
                if isinstance(parsed, dict):
                    params.update(parsed)
            except Exception:
                pass
        else:
            try:
                parsed = urllib.parse.parse_qs(body_str)
                for k, v in parsed.items():
                    params[k] = v[0]
            except Exception:
                pass

    return {
        "ip": ip,
        "url": url,
        "method": method,
        "params": params,
        "headers": headers,
        "body": body.decode("utf-8", errors="ignore") if body else "",
    }


def scan_and_alert(request_data: dict):
    """Run ML detectors and create a session if threats are found."""
    alerts = engine.scan(request_data)
    if alerts:
        session = session_manager.create_session(alerts, request_data)
        return session, alerts
    return None, []
