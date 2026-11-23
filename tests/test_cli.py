from __future__ import annotations


from framework.cli.main import create_parser


def test_parser_created():
    parser = create_parser()
    assert parser.prog == "bountyai"


def test_scan_command():
    parser = create_parser()
    args = parser.parse_args(["scan", "--domain", "test.example.com"])
    assert args.command == "scan"
    assert args.domain == "test.example.com"


def test_status_command():
    parser = create_parser()
    args = parser.parse_args(["status"])
    assert args.command == "status"


def test_recover_command():
    parser = create_parser()
    args = parser.parse_args(["recover"])
    assert args.command == "recover"


def test_resume_command():
    parser = create_parser()
    args = parser.parse_args(["resume"])
    assert args.command == "resume"


def test_validate_command():
    parser = create_parser()
    args = parser.parse_args(["validate", "--target", "test.com", "--action", "passive_recon"])
    assert args.command == "validate"
    assert args.target == "test.com"


def test_doctor_command():
    parser = create_parser()
    args = parser.parse_args(["doctor"])
    assert args.command == "doctor"


def test_health_command():
    parser = create_parser()
    args = parser.parse_args(["health"])
    assert args.command == "health"


def test_benchmark_command():
    parser = create_parser()
    args = parser.parse_args(["benchmark"])
    assert args.command == "benchmark"


def test_capabilities_command():
    parser = create_parser()
    args = parser.parse_args(["capabilities"])
    assert args.command == "capabilities"


def test_adapters_command():
    parser = create_parser()
    args = parser.parse_args(["adapters"])
    assert args.command == "adapters"


def test_checkpoint_command():
    parser = create_parser()
    args = parser.parse_args(["checkpoint", "--create"])
    assert args.command == "checkpoint"


def test_metrics_command():
    parser = create_parser()
    args = parser.parse_args(["metrics"])
    assert args.command == "metrics"


def test_graph_command():
    parser = create_parser()
    args = parser.parse_args(["graph", "--summary"])
    assert args.command == "graph"


def test_hypothesis_command():
    parser = create_parser()
    args = parser.parse_args(["hypothesis", "--list"])
    assert args.command == "hypothesis"


def test_report_command():
    parser = create_parser()
    args = parser.parse_args(["report"])
    assert args.command == "report"


def test_providers_command():
    parser = create_parser()
    args = parser.parse_args(["providers", "--list"])
    assert args.command == "providers"


def test_version():
    parser = create_parser()
    try:
        parser.parse_args(["--version"])
    except SystemExit:
        pass


def test_no_command_shows_help():
    parser = create_parser()
    try:
        parser.parse_args([])
    except SystemExit:
        pass


def test_debug_flag():
    parser = create_parser()
    args = parser.parse_args(["--debug", "status"])
    assert hasattr(args, "debug")
    assert args.debug is True


def test_scan_defaults():
    parser = create_parser()
    args = parser.parse_args(["scan"])
    assert args.domain == ""
    assert args.cycles == 1
    assert args.continuous is False


def test_continuous_flag():
    parser = create_parser()
    args = parser.parse_args(["scan", "--continuous", "--cycles", "5"])
    assert args.continuous is True
    assert args.cycles == 5
