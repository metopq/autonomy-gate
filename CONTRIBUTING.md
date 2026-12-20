# Contributing

1. Fork the repository and create a feature branch from `main`.
2. Maintain **zero external runtime dependencies** (Python 3.10+ standard library only).
3. Add deterministic unit tests under `tests/` covering both adversarial failure modes and benign false-positive edge cases.
4. Run `python3 -m unittest discover -s tests -v` before opening a pull request.
