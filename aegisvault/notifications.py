"""Zero-dependency notification dispatcher (Discord, Slack, ntfy, Gotify, Telegram, Webhook, SMTP)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import smtplib
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Iterable

from .models import AuditReport, NotificationConfig, Severity, isoformat_utc
from .reporters.html_reporter import render_html


@dataclass
class NotificationResult:
    channel_id: str
    channel_type: str
    triggered: bool
    sent: bool
    dry_run: bool
    status_code: int | None
    message: str
    payload: dict[str, Any] | str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "channel_type": self.channel_type,
            "triggered": self.triggered,
            "sent": self.sent,
            "dry_run": self.dry_run,
            "status_code": self.status_code,
            "message": self.message,
            "payload": self.payload,
        }


def _resolve_option(options: dict[str, Any], value_key: str, env_key: str, *, required: bool = False) -> str:
    env_name = str(options.get(env_key, "")).strip()
    if env_name:
        env_val = os.environ.get(env_name, "").strip()
        if env_val:
            return env_val
    direct = str(options.get(value_key, "")).strip()
    if direct:
        return direct
    if required:
        if env_name:
            raise ValueError(f"Environment variable '{env_name}' (for '{value_key}') is not set.")
        raise ValueError(f"Missing required notification option '{value_key}' or '{env_key}'.")
    return ""


def _max_report_severity(report: AuditReport) -> Severity | None:
    severities = [f.severity for f in report.findings]
    if report.correlation:
        severities.extend(cr.risk_level for cr in report.correlation.compound_risks)
    if not severities:
        return None
    return max(severities, key=lambda s: s.rank)


def should_notify(channel: NotificationConfig, report: AuditReport, *, force: bool = False) -> tuple[bool, str]:
    """Determine whether a notification channel should fire for this report."""
    if not channel.enabled and not force:
        return False, "Channel is disabled."
    if force:
        return True, "Forced test notification."

    max_sev = _max_report_severity(report)
    meets_sev = max_sev is not None and max_sev.rank >= channel.min_severity.rank
    trigger = channel.on.lower()

    if trigger == "always":
        return True, "Trigger policy is 'always'."
    if trigger == "failure":
        if meets_sev:
            return True, f"Detected finding at or above {channel.min_severity.value}."
        return False, f"No findings >= {channel.min_severity.value}."
    if trigger == "regression":
        if report.drift and report.drift.regressed:
            return True, "Audit drift regression detected."
        return False, "No audit regression detected."
    if trigger == "resolved":
        if meets_sev:
            return True, f"Detected finding at or above {channel.min_severity.value}."
        if report.drift and report.drift.resolved_findings:
            return True, f"{len(report.drift.resolved_findings)} finding(s) resolved."
        return False, "Neither failure nor resolved drift detected."
    return False, f"Unknown trigger policy '{channel.on}'."


def _summary_lines(report: AuditReport) -> tuple[str, str]:
    sev = report.severity_counts
    title = f"AegisVault Resilience Score: {report.resilience_score}/100 (Grade {report.grade})"
    lines = [
        f"Targets: {report.targets_audited} | Critical: {sev.get('critical', 0)} | "
        f"High: {sev.get('high', 0)} | Medium: {sev.get('medium', 0)}",
    ]
    if report.drift:
        sign = "+" if report.drift.score_delta >= 0 else ""
        lines.append(
            f"Drift: {sign}{report.drift.score_delta} pts "
            f"(+{len(report.drift.new_findings)} new, -{len(report.drift.resolved_findings)} resolved, "
            f"{len(report.drift.worsened_findings)} escalated)"
        )
    if report.correlation and report.correlation.compound_risks:
        lines.append(
            f"AegisInfra Compound Risks: {len(report.correlation.compound_risks)} "
            f"(matched targets: {report.correlation.matched_targets})"
        )
    top_findings = report.findings[:5]
    if top_findings:
        lines.append("Top findings:")
        for f in top_findings:
            lines.append(f"- [{f.severity.value.upper()}] {f.rule_id} on {f.target_id}: {f.title}")
    return title, "\n".join(lines)


def _discord_color(report: AuditReport) -> int:
    if report.severity_counts.get("critical", 0) > 0:
        return 0xEF4444
    if report.severity_counts.get("high", 0) > 0:
        return 0xF97316
    if report.severity_counts.get("medium", 0) > 0:
        return 0xEAB308
    return 0x22C55E


def _build_payload(channel: NotificationConfig, report: AuditReport) -> tuple[str, dict[str, Any] | str, dict[str, str]]:
    """Build (target_descriptor, body, headers) for HTTP channels."""
    ctype = channel.type.lower()
    opts = channel.options
    title, body_text = _summary_lines(report)

    if ctype == "discord":
        url = _resolve_option(opts, "url", "url_env", required=True)
        payload = {
            "username": str(opts.get("username", "AegisVault")),
            "embeds": [
                {
                    "title": title,
                    "description": body_text[:4000],
                    "color": _discord_color(report),
                    "timestamp": isoformat_utc(report.generated_at),
                }
            ],
        }
        return url, payload, {"Content-Type": "application/json"}

    if ctype == "slack":
        url = _resolve_option(opts, "url", "url_env", required=True)
        payload = {
            "text": f"*{title}*\n{body_text}",
        }
        return url, payload, {"Content-Type": "application/json"}

    if ctype == "ntfy":
        server = str(opts.get("server", "https://ntfy.sh")).rstrip("/")
        topic = _resolve_option(opts, "topic", "topic_env", required=True)
        url = f"{server}/{topic.lstrip('/')}"
        headers = {
            "Title": title,
            "Priority": "high" if report.severity_counts.get("critical", 0) > 0 else "default",
            "Tags": "shield,warning" if report.findings else "shield,white_check_mark",
        }
        token = _resolve_option(opts, "token", "token_env", required=False)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return url, body_text, headers

    if ctype == "gotify":
        server = str(opts.get("server", "")).rstrip("/")
        if not server:
            raise ValueError("Gotify channel requires 'server' option (e.g. https://gotify.example.com).")
        token = _resolve_option(opts, "token", "token_env", required=True)
        url = f"{server}/message"
        payload = {
            "title": title,
            "message": body_text,
            "priority": 8 if report.severity_counts.get("critical", 0) > 0 else 5,
        }
        return url, payload, {"Content-Type": "application/json", "X-Gotify-Key": token}

    if ctype == "telegram":
        token = _resolve_option(opts, "token", "token_env", required=True)
        chat_id = _resolve_option(opts, "chat_id", "chat_id_env", required=True)
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": f"{title}\n\n{body_text}",
        }
        return url, payload, {"Content-Type": "application/json"}

    if ctype == "webhook":
        url = _resolve_option(opts, "url", "url_env", required=True)
        payload = {
            "event": "aegisvault.audit",
            "title": title,
            "summary": body_text,
            "report": report.to_dict(),
        }
        headers = {"Content-Type": "application/json"}
        secret = _resolve_option(opts, "secret", "secret_env", required=False)
        if secret:
            raw_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
            sig = hmac.new(secret.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
            headers["X-AegisVault-Signature"] = f"sha256={sig}"
        return url, payload, headers

    raise ValueError(f"Unsupported HTTP notification type: {ctype}")


def _send_http(url: str, payload: dict[str, Any] | str, headers: dict[str, str], timeout: int = 15) -> tuple[int, str]:
    if isinstance(payload, dict):
        data = json.dumps(payload).encode("utf-8")
    else:
        data = payload.encode("utf-8")
    req_headers = {"User-Agent": "AegisVault/0.2.0", **headers}
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    ctx = ssl.create_default_context() if url.lower().startswith("https://") else None
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return int(resp.status), resp.read().decode("utf-8", errors="replace")


def _send_smtp(channel: NotificationConfig, report: AuditReport, *, dry_run: bool) -> NotificationResult:
    opts = channel.options
    host = str(opts.get("host", "")).strip()
    if not host:
        raise ValueError("SMTP channel requires 'host' option.")
    port = int(opts.get("port", 587))
    use_ssl = bool(opts.get("use_ssl", False))
    use_starttls = bool(opts.get("starttls", not use_ssl))
    sender = str(opts.get("from_addr", "")).strip()
    to_raw = opts.get("to_addrs", [])
    if isinstance(to_raw, str):
        recipients = [x.strip() for x in to_raw.split(",") if x.strip()]
    else:
        recipients = [str(x).strip() for x in to_raw if str(x).strip()]
    if not sender or not recipients:
        raise ValueError("SMTP channel requires 'from_addr' and 'to_addrs' options.")

    title, body_text = _summary_lines(report)
    msg = EmailMessage()
    msg["Subject"] = f"[AegisVault] {title}"
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(body_text)
    msg.add_alternative(render_html(report), subtype="html")

    payload_preview = {
        "host": host,
        "port": port,
        "from": sender,
        "to": recipients,
        "subject": msg["Subject"],
        "text": body_text,
    }
    if dry_run:
        return NotificationResult(
            channel_id=channel.id,
            channel_type="smtp",
            triggered=True,
            sent=False,
            dry_run=True,
            status_code=None,
            message=f"Dry-run SMTP email prepared for {', '.join(recipients)}.",
            payload=payload_preview,
        )

    username = _resolve_option(opts, "username", "username_env", required=False)
    password = _resolve_option(opts, "password", "password_env", required=False)
    timeout = int(opts.get("timeout_seconds", 20))

    if use_ssl:
        ctx = ssl.create_default_context()
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx) as client:
            if username and password:
                client.login(username, password)
            client.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as client:
            if use_starttls:
                client.starttls(context=ssl.create_default_context())
            if username and password:
                client.login(username, password)
            client.send_message(msg)

    return NotificationResult(
        channel_id=channel.id,
        channel_type="smtp",
        triggered=True,
        sent=True,
        dry_run=False,
        status_code=250,
        message=f"SMTP email delivered to {', '.join(recipients)}.",
        payload=payload_preview,
    )


def dispatch_notifications(
    channels: Iterable[NotificationConfig],
    report: AuditReport,
    *,
    dry_run: bool = False,
    force: bool = False,
    channel_ids: Iterable[str] | None = None,
) -> list[NotificationResult]:
    """Evaluate and dispatch notifications for an AuditReport."""
    selected = set(channel_ids) if channel_ids else None
    results: list[NotificationResult] = []

    for channel in channels:
        if selected is not None and channel.id not in selected:
            continue

        triggered, reason = should_notify(channel, report, force=force)
        if not triggered:
            results.append(
                NotificationResult(
                    channel_id=channel.id,
                    channel_type=channel.type,
                    triggered=False,
                    sent=False,
                    dry_run=dry_run,
                    status_code=None,
                    message=f"Skipped: {reason}",
                )
            )
            continue

        try:
            if channel.type.lower() == "smtp":
                results.append(_send_smtp(channel, report, dry_run=dry_run))
                continue

            url, payload, headers = _build_payload(channel, report)
            if dry_run:
                results.append(
                    NotificationResult(
                        channel_id=channel.id,
                        channel_type=channel.type,
                        triggered=True,
                        sent=False,
                        dry_run=True,
                        status_code=None,
                        message=f"Dry-run payload built ({reason}).",
                        payload=payload,
                    )
                )
            else:
                timeout = int(channel.options.get("timeout_seconds", 15))
                code, _ = _send_http(url, payload, headers, timeout=timeout)
                results.append(
                    NotificationResult(
                        channel_id=channel.id,
                        channel_type=channel.type,
                        triggered=True,
                        sent=True,
                        dry_run=False,
                        status_code=code,
                        message=f"Delivered via {channel.type} (HTTP {code}).",
                        payload=payload,
                    )
                )
        except (ValueError, urllib.error.URLError, smtplib.SMTPException, ssl.SSLError, OSError) as exc:
            results.append(
                NotificationResult(
                    channel_id=channel.id,
                    channel_type=channel.type,
                    triggered=True,
                    sent=False,
                    dry_run=dry_run,
                    status_code=None,
                    message=f"Failed: {exc}",
                )
            )

    return results
