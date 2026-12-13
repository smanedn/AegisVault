"""Encryption, transport security, and credential hygiene rules (AV-ENC-*)."""

from __future__ import annotations

from ..models import BackupEvidence, EncryptionStatus, Finding, RuleCategory, Severity
from .base import BaseRule, RuleContext, RuleDescriptor


class EncryptionRule(BaseRule):
    descriptors = (
        RuleDescriptor(
            rule_id="AV-ENC-001",
            title="Backup repository is not encrypted at rest",
            category=RuleCategory.ENCRYPTION,
            default_severity=Severity.CRITICAL,
            description="Backup data is stored without confidentiality encryption (e.g. Borg none/authenticated, PBS none/sign-only, plaintext rsync).",
        ),
        RuleDescriptor(
            rule_id="AV-ENC-002",
            title="Backup uses an unencrypted transport protocol",
            category=RuleCategory.ENCRYPTION,
            default_severity=Severity.HIGH,
            description="Backup traffic is transmitted in plaintext (e.g. rsync:// daemon or HTTP without TLS).",
        ),
        RuleDescriptor(
            rule_id="AV-ENC-003",
            title="Insecure backup credential or TLS configuration",
            category=RuleCategory.ENCRYPTION,
            default_severity=Severity.MEDIUM,
            description="Hardcoded passphrases, overly permissive key files, unbacked keyfiles, or disabled TLS verification.",
        ),
    )

    def evaluate(self, evidence: BackupEvidence, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []

        if evidence.encryption_status in (
            EncryptionStatus.UNENCRYPTED,
            EncryptionStatus.AUTHENTICATED_ONLY,
        ):
            remediation_by_backend = {
                "borg": (
                    "Initialize a new Borg repository with '--encryption=repokey-blake2' (or 'repokey') "
                    "and export a paper/off-host copy of the key via 'borg key export'."
                ),
                "pbs": (
                    "Enable client-side encryption on the Proxmox VE PBS storage definition "
                    "('pvesm set <storage> --encryption-key autogen') and back up the encryption key safely."
                ),
                "rsync": (
                    "Place the rsync destination on an encrypted storage layer (LUKS/dm-crypt, native ZFS "
                    "encryption, or gocryptfs) or migrate the backup job to restic/borg with client-side encryption."
                ),
            }
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-ENC-001",
                    title="Backup repository is not encrypted at rest",
                    category=RuleCategory.ENCRYPTION,
                    severity=Severity.CRITICAL,
                    message=evidence.encryption_details
                    or f"Repository encryption status is '{evidence.encryption_status.value}'.",
                    remediation=remediation_by_backend.get(
                        evidence.target.backend.value,
                        "Enable strong authenticated client-side encryption for this backup repository.",
                    ),
                    details={
                        "encryption_status": evidence.encryption_status.value,
                        "encryption_mode": evidence.encryption_mode,
                    },
                )
            )

        if evidence.transport_encrypted is False:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-ENC-002",
                    title="Backup uses an unencrypted transport protocol",
                    category=RuleCategory.ENCRYPTION,
                    severity=Severity.HIGH,
                    message=(
                        f"Backup traffic uses unencrypted protocol '{evidence.transport_protocol}' "
                        f"to '{evidence.target_host or evidence.target.repository}'."
                    ),
                    remediation=(
                        "Switch transport to SSH ('-e ssh' / 'ssh://') or HTTPS/TLS with valid certificates."
                    ),
                    details={
                        "transport_protocol": evidence.transport_protocol,
                        "repository": evidence.target.repository,
                    },
                )
            )

        if evidence.credential_issues:
            has_hardcoded = any(
                "hardcoded" in issue.lower() or "inline" in issue.lower()
                for issue in evidence.credential_issues
            )
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-ENC-003",
                    title="Insecure backup credential or TLS configuration",
                    category=RuleCategory.ENCRYPTION,
                    severity=Severity.HIGH if has_hardcoded else Severity.MEDIUM,
                    message="; ".join(evidence.credential_issues),
                    remediation=(
                        "Move secrets out of scripts and config files into root-only 0600 credential files "
                        "or secret managers, export keyfiles off-host, and enforce TLS certificate verification."
                    ),
                    details={"issues": list(evidence.credential_issues)},
                )
            )

        return findings
