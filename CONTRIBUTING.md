# Contributing to arpspoofdetection

Thank you for your interest. This document covers the development setup, conventions,
and step-by-step guides for adding detection rules and alert sinks.

---

## Development Setup

```bash
git clone https://github.com/dannyj1202/ARP-Spoof-Detector-Ethical-Hacking-Project.git
cd ARP-Spoof-Detector-Ethical-Hacking-Project

# Create a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate

# Install in editable mode with dev dependencies
pip install -e ".[dev]"

# Install pre-commit hooks (runs ruff, black, mypy on every commit)
pre-commit install
```

## Running Tests

```bash
# All tests
pytest tests/ -v

# Attack simulation only
pytest tests/simulation/ -v

# Unit tests only (faster)
pytest tests/ -v --ignore=tests/simulation/

# With coverage report
pytest tests/ --cov=arpspoofdetection --cov-report=term-missing
```

All tests are **network-free** — no root, no real interface, no hardware required.

## Code Style

| Tool | Command | Purpose |
|---|---|---|
| `ruff` | `ruff check src/ tests/` | Lint + import sort |
| `black` | `black src/ tests/` | Format |
| `mypy` | `mypy --strict src/arpspoofdetection/` | Type check |

Pre-commit runs all three automatically on `git commit`. To run manually:
```bash
pre-commit run --all-files
```

---

## How to Add a New Detection Rule

Rules live in `src/arpspoofdetection/engine/rules.py`. Each rule is a class that
satisfies the `Rule` Protocol.

### Step 1: Define the rule class

```python
class MyNewRule:
    rule_id = "RULE-007"
    rule_name = "MY_NEW_RULE"

    def evaluate(
        self, event: ArpEvent, baseline: BaselineStore
    ) -> Alert | None:
        # Return Alert if the event matches this rule, else None
        if not <your_condition>:
            return None

        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=Severity.MEDIUM,
            title="My Rule Fired",
            description="Explain what happened in plain English...",
            remediation="Tell the analyst what to do...",
            event=event,
            mitre_technique_id="T1557.002",
            mitre_technique_name="ARP Cache Poisoning",
            mitre_url="https://attack.mitre.org/techniques/T1557/002/",
        )
```

### Step 2: Register it in `build_default_rules()`

```python
def build_default_rules(...) -> list[Rule]:
    return [
        MacMismatchRule(),
        GatewayImpersonationRule(gateway_ip=gateway_ip),
        # ... existing rules ...
        MyNewRule(),   # Add here
    ]
```

### Step 3: Add a test in `tests/test_rules.py`

```python
class TestMyNewRule:
    def test_fires_on_matching_event(self, empty_baseline: BaselineStore) -> None:
        rule = MyNewRule()
        event = make_arp_reply(...)
        alert = rule.evaluate(event, empty_baseline)
        assert alert is not None
        assert alert.rule_id == "RULE-007"

    def test_no_fire_on_non_matching_event(self, empty_baseline: BaselineStore) -> None:
        rule = MyNewRule()
        event = make_arp_reply(...)
        assert rule.evaluate(event, empty_baseline) is None
```

### Step 4: Add a simulation scenario in `tests/simulation/`

Add a sequence factory in `attack_harness.py` and a scenario class in
`test_attack_simulation.py` to prove end-to-end detection.

---

## How to Add a New Alert Sink

Sinks live in `src/arpspoofdetection/alerts/`. Each sink implements the `AlertSink`
Protocol — just two methods.

### Step 1: Create the sink file

```python
# src/arpspoofdetection/alerts/pagerduty.py

from arpspoofdetection.domain import Alert

class PagerDutyAlertSink:
    """Sends alerts to PagerDuty via Events API v2."""

    def __init__(self, routing_key: str) -> None:
        self._routing_key = routing_key

    def emit(self, alert: Alert) -> None:
        # Call PagerDuty API here
        # Handle exceptions internally — never propagate to the analyzer
        pass

    def close(self) -> None:
        pass  # Clean up connections, flush buffers
```

### Step 2: Wire it into `cli.py`'s `_build_sinks()`

```python
if config.alerts.pagerduty_routing_key:
    sinks.append(PagerDutyAlertSink(config.alerts.pagerduty_routing_key))
```

### Step 3: Add TOML config field

In `config.py`'s `AlertConfig`:
```python
pagerduty_routing_key: str = ""
```

---

## PR Checklist

Before opening a pull request:

- [ ] `ruff check src/ tests/` passes with no errors
- [ ] `black --check src/ tests/` passes
- [ ] `mypy --strict src/arpspoofdetection/` passes
- [ ] All existing tests pass (`pytest tests/ -v`)
- [ ] New functionality has unit tests
- [ ] If adding a detection rule: simulation test scenario added
- [ ] CHANGELOG.md updated under `Unreleased`
- [ ] No sensitive data (credentials, real IP/MAC addresses) committed

---

## Project Conventions

- **Commit style:** Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `refactor:`)
- **Type hints:** Required everywhere; `mypy --strict` must pass
- **Docstrings:** Required on all public classes and functions; explain *why*, not just *what*
- **No silent failures:** Security tools must not swallow errors. Log with `logger.exception()`.
- **Tests first:** New rules should have tests before (or alongside) implementation

---

## Legal

By contributing, you agree that your contributions are submitted under the MIT License.
All contributors must follow the authorized-use-only policy stated in the README.
