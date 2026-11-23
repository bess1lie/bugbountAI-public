import logging
from framework.paths import get_javascript_dir
from framework.intelligence.parameter_discovery import ParameterDiscovery, ParameterModel
from framework.attack_graph import AttackGraph, AttackGraphBuilder

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def validate_js_discovery():
    pd = ParameterDiscovery()
    js_dir = get_javascript_dir()
    js_files = list(js_dir.glob("*.js"))
    
    logger.info(f"--- JS Discovery Validation ---")
    logger.info(f"Files processed: {len(js_files)}")
    
    for f in js_files:
        pd.discover_from_js(f)
    
    endpoints = pd.endpoint_map
    total_endpoints = len(endpoints)
    total_params = sum(len(ep.parameters) for ep in endpoints.values())
    
    logger.info(f"Endpoints found: {total_endpoints}")
    logger.info(f"Total parameters found: {total_params}")
    
    # Examples
    logger.info("\nExample Parameters:")
    count = 0
    for ep_url, ep_data in endpoints.items():
        for p_name, p_model in ep_data.parameters.items():
            if count < 10:
                logger.info(f"EP: {ep_url} | Param: {p_name} | Type: {p_model.type} | Loc: {p_model.location} | Conf: {p_model.confidence}")
                count += 1
    
    return pd, total_endpoints, total_params

def validate_attack_graph(pd):
    graph = AttackGraph()
    builder = AttackGraphBuilder()
    
    # Simulate integrating discovered params into graph
    for endpoint, ep_params in pd.endpoint_map.items():
        endpoint_id = f"endpoint:{endpoint}"
        graph.add_node(endpoint_id, label=endpoint, node_type="endpoint")
        for p_name, p_model in ep_params.parameters.items():
            builder.add_parameter(
                graph=graph,
                endpoint_id=endpoint_id,
                param_name=p_name,
                param_type=p_model.type,
                param_location=p_model.location,
                source="js_discovery",
                confidence=p_model.confidence
            )
    
    logger.info(f"\n--- AttackGraph Validation ---")
    eps = [n for n in graph.nodes.values() if n.node_type == "endpoint"]
    params = [n for n in graph.nodes.values() if n.node_type == "parameter"]
    edges = [e for e in graph.edges if e.edge_type == "has_parameter"]
    
    logger.info(f"Endpoint nodes: {len(eps)}")
    logger.info(f"Parameter nodes: {len(params)}")
    logger.info(f"has_parameter edges: {len(edges)}")
    
    if eps:
        sample_ep = eps[0]
        logger.info(f"\nGraph example for endpoint {sample_ep.label}:")
        for edge in graph.edges:
            if edge.source_id == sample_ep.id and edge.edge_type == "has_parameter":
                p_node = graph.nodes.get(edge.target_id)
                logger.info(f"  -> Parameter: {p_node.label} (type={p_node.properties.get('type')})")

if __name__ == "__main__":
    pd, te, tp = validate_js_discovery()
    validate_attack_graph(pd)
