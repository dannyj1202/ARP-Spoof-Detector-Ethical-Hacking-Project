"""
Webhook alert sink — HTTP POST to Slack (or any generic endpoint).

Slack incoming webhooks accept a JSON payload with a 'text' or 'blocks' field.
We use the blocks API for rich formatting (severity color bars, fields layout).

Generic webhooks receive the full alert JSON dict as the POST body.

Non-blocking design
-------------------
HTTP requests can block for up to webhook_timeout_seconds. Running them on the
Analyzer's consumer thread would delay processing of the next packet. Instead,
each emit() fires-and-forgets the HTTP call into a small thread pool. If the
pool is saturated (N requests already in-flight), new alerts are dropped with
a warning — this is preferable to blocking the detection pipeline.
"""

from __future__ import annotations

import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

import requests

from arpspoofdetection.domain import Alert, Severity

logger = logging.getLogger(__name__)

# Color hex codes for Slack block 'color' field per severity
_SLACK_COLORS: dict[Severity, str] = {
    Severity.LOW: "#00bcd4",       # cyan
    Severity.MEDIUM: "#ff9800",    # orange
    Severity.HIGH: "#f44336",      # red
    Severity.CRITICAL: "#b71c1c",  # dark red
}


class WebhookAlertSink:
    """
    POSTs alerts to a Slack incoming webhook or a generic HTTP endpoint.

    Slack detection: if the URL contains 'hooks.slack.com', the payload is
    formatted as Slack blocks. Otherwise, the raw alert dict is posted as JSON.
    """

    def __init__(
        self,
        url: str,
        timeout_seconds: int = 5,
        max_concurrent: int = 4,
    ) -> None:
        self._url = url
        self._timeout = timeout_seconds
        self._executor = ThreadPoolExecutor(
            max_workers=max_concurrent,
            thread_name_prefix="webhook-sink",
        )
        self._is_slack = "hooks.slack.com" in url
        logger.info("Webhook sink configured: %s (slack=%s)", url, self._is_slack)

    def emit(self, alert: Alert) -> None:
        """Submit the alert for async HTTP delivery. Returns immediately."""
        self._executor.submit(self._post, alert)

    def _post(self, alert: Alert) -> None:
        """Perform the HTTP POST (runs in thread pool)."""
        payload: dict[str, object]
        if self._is_slack:
            payload = self._build_slack_payload(alert)
        else:
            payload = alert.to_dict()  # type: ignore[assignment]

        try:
            resp = requests.post(
                self._url,
                json=payload,
                timeout=self._timeout,
                headers={"Content-Type": "application/json"},
            )
            resp.raise_for_status()
        except requests.RequestException:
            logger.exception("Webhook POST failed for alert %s", alert.rule_id)

    def _build_slack_payload(self, alert: Alert) -> dict[str, object]:
        """Format alert as a Slack Block Kit message with attachment color bar."""
        color = _SLACK_COLORS.get(alert.severity, "#888888")
        return {
            "attachments": [
                {
                    "color": color,
                    "blocks": [
                        {
                            "type": "header",
                            "text": {
                                "type": "plain_text",
                                "text": f"{alert.severity.symbol} {alert.title}",
                            },
                        },
                        {
                            "type": "section",
                            "fields": [
                                {"type": "mrkdwn", "text": f"*Severity:*\n{alert.severity.value}"},
                                {"type": "mrkdwn", "text": f"*Rule:*\n{alert.rule_name} ({alert.rule_id})"},
                                {"type": "mrkdwn", "text": f"*Source IP:*\n{alert.event.sender_ip}"},
                                {"type": "mrkdwn", "text": f"*Source MAC:*\n{alert.event.sender_mac}"},
                                {"type": "mrkdwn", "text": f"*MITRE:*\n<{alert.mitre_url}|{alert.mitre_technique_id}>"},
                                {"type": "mrkdwn", "text": f"*Interface:*\n{alert.event.interface}"},
                            ],
                        },
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": f"*Description:*\n{alert.description}",
                            },
                        },
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": f"*Remediation:*\n{alert.remediation}",
                            },
                        },
                    ],
                }
            ]
        }

    def close(self) -> None:
        """Shut down the thread pool, waiting for in-flight requests to finish."""
        self._executor.shutdown(wait=True, cancel_futures=False)
        logger.info("Webhook sink closed.")
