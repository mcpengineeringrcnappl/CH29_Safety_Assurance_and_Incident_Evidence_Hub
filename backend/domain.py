"""Chapter 29 domain computation; owned by this backend."""
import hashlib
import ipaddress
import json
import re
import statistics
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

def result(summary, facts, allowed=True, patch=None):
    return {'allowed': bool(allowed), 'summary': summary, 'facts': facts, 'proposed_patch': patch or {}}

def evaluate(record, parameters):
    data = record['data']
    complete = all((item['present'] and item['owner'] for item in data['controls']))
    return result('Control evidence and incident timeline checked for coverage and ownership.', {'controls': data['controls'], 'timeline': sorted(data['timeline'], key=lambda item: item['minute']), 'coverage': sum((item['present'] for item in data['controls'])) / len(data['controls']), 'evidence_storage': 'Hash-linked database evidence, not immutable certified storage', 'certification': False}, complete, {'corrective_action': 'reviewed'})
