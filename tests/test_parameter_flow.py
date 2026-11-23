import pytest
from pathlib import Path
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.intelligence.parameter_discovery import ParameterDiscovery
from framework.auth.parameter_extractor import ParameterExtractor
from framework.execution_engine import ExecutionEngine, ExecutionTask
from framework.adapters.sqli import SQLiAdapter

def test_full_parameter_flow(tmp_path: Path):
    # 1. Setup
    graph = AttackGraph()
    builder = AttackGraphBuilder()
    pd = ParameterDiscovery()
    
    target_url = "https://example.com/api/user"
    
    # Mock JS discovery
    # Create a mock JS file
    js_file = tmp_path / "workspace" / "test_flow.js"
    js_file.parent.mkdir(parents=True, exist_ok=True)
    js_file.write_text("axios.post('/api/user', { userId: '123', token: 'abc' })")
    
    # JS -> ParameterDiscovery
    pd.discover_from_js(js_file)
    assert target_url not in pd.endpoint_map # It's a relative path in the mock JS
    # Let's adjust the mock JS to use full URL for simplicity in this test
    js_file.write_text(f"axios.post('{target_url}', {{ userId: '123', token: 'abc' }})")
    pd.endpoint_map.clear()
    pd.discover_from_js(js_file)
    
    assert target_url in pd.endpoint_map
    assert "userId" in pd.endpoint_map[target_url].parameters
    
    # ParameterDiscovery -> AttackGraph
    endpoint_id = f"endpoint:{target_url}"
    graph.add_node(endpoint_id, label=target_url, node_type="endpoint")
    for p_name, p_model in pd.endpoint_map[target_url].parameters.items():
        builder.add_parameter(graph, endpoint_id, p_name, p_model.type, p_model.location, "js_discovery")
    
    # Check graph nodes
    params_nodes = [n for n in graph.nodes.values() if n.node_type == "parameter"]
    assert len(params_nodes) > 0
    
    # AttackGraph -> ParameterExtractor
    extractor = ParameterExtractor()
    extracted = extractor.extract_from_attack_graph(graph)
    assert target_url in extracted
    assert any(p.name == "userId" for p in extracted[target_url].params)
    
    # ParameterExtractor -> Adapter (via ExecutionEngine)
    ee = ExecutionEngine()
    sqli = SQLiAdapter()
    ee.register(sqli)
    
    real_params = [p.to_dict() for p in extracted[target_url].params]
    task = ExecutionTask(
        capability_id="sqli_detection",
        target=target_url,
        params={"real_params": real_params}
    )
    
    # Mock the network call inside the adapter to avoid real HTTP
    import unittest.mock as mock
    with mock.patch('requests.request') as mock_req:
        mock_req.return_value.status_code = 200
        mock_req.return_value.text = "Normal response"
        mock_req.return_value.headers = {}
        
        # This should trigger the Adapter.run and its internals
        result = ee.execute(task)
        
        # Verify if real_params were passed to the adapter
        # We check the laest run of sqli
        # The adapter's internal state _real_params should be set
        assert sqli._real_params == real_params
        assert len(sqli._real_params) > 0
        
    js_file.unlink()

if __name__ == "__main__":
    pytest.main([__file__])
