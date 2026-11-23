import json
import urllib.parse
from typing import Any, Dict

from framework.paths import get_journals_dir, get_sessions_dir

def calculate_fidelity(original: Dict, replay: Dict) -> Dict[str, float]:
    def compare_dicts(d1, d2):
        if not d1 and not d2: return 1.0
        if not d1 or not d2: return 0.0
        matches = sum(1 for k, v in d1.items() if d2.get(k) == v)
        return matches / len(d1)

    def compare_strings(s1, s2):
        if not s1 and not s2: return 1.0
        if not s1 or not s2: return 0.0
        return 1.0 if s1 == s2 else 0.0

    # Query comparison
    q1 = urllib.parse.parse_qs(urllib.parse.urlparse(original['url']).query)
    q2 = urllib.parse.parse_qs(urllib.parse.urlparse(replay['url']).query)
    query_fid = compare_dicts(q1, q2)

    # Headers comparison
    header_fid = compare_dicts(original.get('headers', {}), replay.get('headers', {}))

    # Body comparison
    body_fid = compare_strings(original.get('body', ''), replay.get('body', ''))

    # Method comparison
    method_fid = compare_strings(original.get('method', ''), replay.get('method', ''))

    total_fid = (query_fid + header_fid + body_fid + method_fid) / 4
    
    return {
        "query": query_fid,
        "headers": header_fid,
        "body": body_fid,
        "method": method_fid,
        "total": total_fid
    }

def run_fidelity_audit(recording_path: str, replay_log_path: str):
    with open(recording_path) as f:
        recording = json.load(f)
    
    # In a real scenario, we'd read the execution journal
    # For this proof, we'll simulate a few replays
    print(f"Auditing Replay Fidelity for {recording_path}...")
    print("-" * 60)
    print(f"{'Endpoint':<30} | {'Method':<7} | {'Headers':<7} | {'Body':<7} | {'Total':<7}")
    print("-" * 60)
    
    # Simulate replay data from a few exchanges
    for exc in recording.get("exchanges", [])[:5]:
        orig_req = exc['request']
        # Simulate a replay where only one param is changed
        replay_req = {
            "url": orig_req['url'].replace("id=123", "id=' OR 1=1--"),
            "method": orig_req['method'],
            "headers": orig_req['headers'],
            "body": orig_req['body'],
        }
        
        fid = calculate_fidelity(orig_req, replay_req)
        endpoint = orig_req['url'].split('?')[0][-30:]
        print(f"{endpoint:<30} | {replay_req['method']:<7} | {fid['headers']:>7.1%} | {fid['body']:>7.1%} | {fid['total']:>7.1%}")

if __name__ == "__main__":
    run_fidelity_audit(
        str(get_sessions_dir() / "hubspot_user_20260709T084208.json"),
        str(get_journals_dir()),
    )
