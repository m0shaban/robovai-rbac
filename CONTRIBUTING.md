# Contributing to `robovai-rbac`

Contributions, security reports, and PRs are welcome!

## Development Setup

```bash
git clone https://github.com/m0shaban/robovai-rbac.git
cd robovai-rbac
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Verification Before Opening a PR

```bash
pytest -v
ruff check src tests examples benchmarks
mypy src
python examples/quickstart_rbac.py
python benchmarks/run_benchmark.py
```

## Reporting Security Issues

Please avoid opening public issues with live exploit details against production deployments; reach out directly via `msalatmani@gmail.com`.
