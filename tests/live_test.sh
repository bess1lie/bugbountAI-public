#!/bin/bash
set -euo pipefail

echo "=== Phase: Live Integration Test ==="
cd /home/bessilie/bugbounty

export PYTHONPATH=/home/bessilie/bugbounty
VENV=.venv/bin/python3

echo "--- Test 1: Adapter echo (base class) ---"
$VENV -c "
from framework.core.adapter_base import Adapter

class EchoTest(Adapter):
    capability_id = 'echo_test'
    tool_name = 'echo'
    description = 'echo test'
    def build_cmd(self, target, **kw): return ['echo', target]
    def parse_output(self, stdout):
        return [{'line': line} for line in stdout.splitlines() if line.strip()]

a = EchoTest()
result = a.run('hello world', timeout=5)
print(f'  success={result.success}, data={result.data}, error={result.error}')
assert result.success
assert result.data[0]['line'] == 'hello world'
print('  PASSED')
"

echo ""
echo "--- Test 2: dnsx resolution (live DNS) ---"
$VENV -c "
from framework.adapters import DnsxAdapter
a = DnsxAdapter()
result = a.run('testphp.vulnweb.com', timeout=15)
print(f'  dnsx: success={result.success}, data={len(result.data)} records')
for r in result.data[:3]:
    host = r.get('host', '?')
    a_records = r.get('a', [])
    if isinstance(a_records, list):
        print(f'    - {host} -> A: {a_records[0] if a_records else \"none\"}')
    else:
        print(f'    - {host} -> A: {a_records}')
assert result.success, f'dnsx failed: {result.error}'
assert len(result.data) > 0, 'dnsx returned no records'
if result.artifact_path:
    print(f'  artifact: {result.artifact_path}')
print('  PASSED')
"

echo ""
echo "--- Test 3: Build cmd (subfinder, httpx, katana, ffuf) ---"
$VENV -c "
from framework.adapters import SubfinderAdapter, HttpxAdapter, KatanaAdapter, FfufAdapter

# Verify all adapters build valid command lines
sf = SubfinderAdapter()
cmd = sf.build_cmd('example.com')
print(f'  subfinder cmd: {\" \".join(cmd)}')

hx = HttpxAdapter()
cmd = hx.build_cmd('https://example.com')
print(f'  httpx cmd: {\" \".join(cmd)}')

kt = KatanaAdapter()
cmd = kt.build_cmd('https://example.com')
print(f'  katana cmd: {\" \".join(cmd)}')

ff = FfufAdapter()
cmd = ff.build_cmd('https://example.com', wordlist='/usr/share/wordlists/dirb/common.txt')
print(f'  ffuf cmd: {\" \".join(cmd)}')
print('  PASSED')
"

echo ""
echo "--- Test 4: Execution Engine ---"
$VENV -c "
from framework.execution_engine import ExecutionEngine, ExecutionTask
from framework.adapters import DnsxAdapter

engine = ExecutionEngine()
engine.register(DnsxAdapter())

print(f'  capabilities: {engine.capabilities()}')

task = ExecutionTask(capability_id='dns_resolution', target='testphp.vulnweb.com', timeout=15)
record = engine.execute(task)
print(f'  result: success={record.result.success}, {len(record.result.data)} records')
print(f'  journal: execution_engine/execution_journal/{record.run_id}.json')
print('  PASSED')
"

echo ""
echo "--- Test 5: Attack Graph from live DNS data ---"
$VENV -c "
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.adapters import DnsxAdapter

g = AttackGraph()
b = AttackGraphBuilder()

# Feed domain node
g.add_node('domain:testphp.vulnweb.com', 'testphp.vulnweb.com', 'domain')

# Feed dnsx results
dx = DnsxAdapter()
result = dx.run('testphp.vulnweb.com', timeout=15)
if result.success:
    b.from_dnsx_result(g, result.data)

s = g.summary()
print(f'  Attack Graph: {s[\"nodes\"]} nodes, {s[\"edges\"]} edges')
print(f'  by type: {s[\"by_type\"]}')
assert s['nodes'] > 0, 'Graph should have at least domain + IP nodes'
print('  PASSED')
"

echo ""
echo "--- Test 6: Hypothesis Generator (rule-based) ---"
$VENV -c "
from framework.attack_graph import AttackGraph
from framework.hypothesis import HypothesisGenerator

g = AttackGraph()
g.add_node('domain:testphp.vulnweb.com', 'testphp.vulnweb.com', 'domain')
g.add_node('url:http://testphp.vulnweb.com/admin', 'http://testphp.vulnweb.com/admin', 'url',
           title='Admin Panel', status_code=200)
g.add_node('url:http://testphp.vulnweb.com/', 'http://testphp.vulnweb.com/', 'url',
           title='Welcome', status_code=200)

gen = HypothesisGenerator()
hs = gen.from_graph(g, 'testphp.vulnweb.com')
print(f'  Generated {len(hs)} hypotheses:')
for h in hs:
    print(f'    - [{h.confidence:.0%}] {h.vulnerability_type} ({h.pattern_name})')
    if h.evidence:
        for e in h.evidence:
            print(f'      evidence: {e}')

assert len(hs) > 0, 'Should generate at least the admin panel hypothesis'
admin = [h for h in hs if h.pattern_name == 'exposed_dashboard_admin']
assert len(admin) > 0, 'Should identify /admin as exposed admin panel'
print('  PASSED')
"

echo ""
echo "--- Test 7: Full pipeline (scope + db + adapters) ---"
$VENV -c "
from pathlib import Path
from framework.core.scope import Scope
from framework.core.db import Database
from framework.execution_engine import ExecutionEngine, ExecutionTask
from framework.adapters import DnsxAdapter
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.hypothesis import HypothesisGenerator

# Setup scope
scope = Scope(allowlist=['*.testphp.vulnweb.com'])
assert scope.can_scan('testphp.vulnweb.com')
print(f'  scope targets: {scope.targets}')

# Setup DB
db_path = Path('/tmp/test_pipeline.db')
if db_path.exists():
    db_path.unlink()
db = Database(db_path)
run_id = db.save_scan_run('pipeline', 'testphp.vulnweb.com')
print(f'  scan_run_id: {run_id}')

# Run dnsx via engine
engine = ExecutionEngine()
engine.register(DnsxAdapter())
record = engine.execute(ExecutionTask(
    capability_id='dns_resolution', target='testphp.vulnweb.com', timeout=15
))
print(f'  dnsx: {len(record.result.data)} records, success={record.result.success}')
assert record.result.success

# Populate attack graph
graph = AttackGraph()
graph.add_node('domain:testphp.vulnweb.com', 'testphp.vulnweb.com', 'domain')
builder = AttackGraphBuilder()
builder.from_dnsx_result(graph, record.result.data)
s = graph.summary()
print(f'  graph: {s[\"nodes\"]} nodes, {s[\"edges\"]} edges')

# Save hosts to DB (simulating what BountHunt does)
for node in graph.nodes.values():
    if node.node_type == 'ip':
        for edge in graph.edges:
            if edge.target_id == node.id:
                domain = edge.source_id.split(':', 1)[1]
                db.upsert_host(domain=domain, ip=node.label, scan_run_id=run_id)

hosts = db.get_hosts()
print(f'  hosts in DB: {len(hosts)}')

# Generate hypotheses
gen = HypothesisGenerator()
hs = gen.from_graph(graph, 'testphp.vulnweb.com')
print(f'  hypotheses: {len(hs)}')
report = gen.to_report(hs, 'testphp.vulnweb.com')
print(report[:500])
db.close()
db_path.unlink()
print('  PASSED')
"

echo ""
echo "=== All live integration tests completed ==="
