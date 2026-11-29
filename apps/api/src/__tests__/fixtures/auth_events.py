"""Prints the events the agent would send for a sample auth.log / fail2ban.log.

Used by the API tests to run the agent's own parser output through event
normalization and the detection rules (no system access, no network).
Usage: auth_events.py <agent.py> <auth.log> <fail2ban.log> <now epoch seconds>
"""
import importlib.util
import json
import sys

spec = importlib.util.spec_from_file_location("agent", sys.argv[1])
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

events, _ = a.collect_auth_events({}, "web1", auth_logs=(sys.argv[2],), fail2ban_log=sys.argv[3],
                                  now=float(sys.argv[4]))
print(json.dumps({"events": events}))
