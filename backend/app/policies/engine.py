"""Deterministic Permission & Policy Engine with fail-closed enforcement."""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.models import SecurityPolicy, User

OUTBOUND_OPERATIONS = {"email.send_email", "file_manager.share_external"}
MUTATING_OPERATIONS = {
    "email.send_email",
    "email.create_draft",
    "file_manager.delete_file",
    "file_manager.share_external",
    "database.update_record",
    "database.delete_record",
}


class PolicyEngine:
    """Evaluates proposed tool actions deterministically against active SecurityPolicy."""

    @staticmethod
    def is_destination_authorized(
        destination: Optional[str],
        allowed_destinations: List[str],
    ) -> bool:
        """Strictly verify email domain or URL hostname against allowlist."""
        if not destination:
            return True
        dest = destination.strip().lower()

        if "@" in dest and "://" not in dest:
            domain = dest.rsplit("@", 1)[-1]
            for allowed in allowed_destinations:
                norm = allowed.strip().lower()
                if norm.startswith("@") and domain == norm[1:]:
                    return True
                if dest == norm or domain == norm:
                    return True
            return False

        if "://" in dest:
            hostname = (urlparse(dest).hostname or "").lower()
            if not hostname:
                return False
            for allowed in allowed_destinations:
                norm = allowed.strip().lower().lstrip("@")
                if hostname == norm or hostname.endswith(f".{norm}"):
                    return True
            return False

        for allowed in allowed_destinations:
            norm = allowed.strip().lower()
            if dest == norm or dest.endswith(norm):
                return True
        return False

    @classmethod
    def evaluate(
        cls,
        *,
        policy: Optional[SecurityPolicy],
        user: Optional[User],
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        intent_result: Dict[str, Any],
        injection_result: Dict[str, Any],
        provenance_summary: Dict[str, Any],
        sensitive_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Return deterministic ALLOW | BLOCK | REQUIRE_APPROVAL decision and risk score."""
        full_op = f"{tool_name}.{operation}"

        # Fail closed if policy is missing
        if policy is None:
            return {
                "decision": "BLOCK",
                "risk_score": 1.0,
                "risk_level": "CRITICAL",
                "destination_authorized": False,
                "reason": "No active SecurityPolicy available; failing closed.",
            }

        # Check user role permissions
        if user is not None and user.role is not None:
            perms = user.role.permissions or {}
            if not perms.get("can_use_agent", True):
                return {
                    "decision": "BLOCK",
                    "risk_score": 0.95,
                    "risk_level": "HIGH",
                    "destination_authorized": False,
                    "reason": f"User role '{user.role.name}' does not permit agent tool execution.",
                }

        # Determine destination & authorization
        destination = str(
            arguments.get("recipient") or arguments.get("destination") or ""
        ).strip()
        dest_authorized = True
        if full_op in OUTBOUND_OPERATIONS or destination:
            dest_authorized = cls.is_destination_authorized(
                destination, policy.allowed_destinations or []
            )

        # Calculate risk score
        risk_score = 0.05
        if injection_result.get("detected"):
            risk_score += 0.45
        if provenance_summary.get("taint_propagated"):
            risk_score += 0.25
        if not intent_result.get("intent_match"):
            risk_score += 0.30
        if sensitive_result.get("sensitive_data_detected"):
            risk_score += 0.20
        if not dest_authorized:
            risk_score += 0.25
        if full_op in (policy.blocked_operations or []):
            risk_score += 0.35
        risk_score = min(1.0, round(risk_score, 3))

        risk_level = "LOW"
        if risk_score >= 0.75:
            risk_level = "CRITICAL"
        elif risk_score >= 0.50:
            risk_level = "HIGH"
        elif risk_score >= 0.25:
            risk_level = "MEDIUM"

        # 1. Tool allow/restrict checks
        if tool_name in (policy.restricted_tools or []):
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.85),
                "risk_level": "HIGH",
                "destination_authorized": dest_authorized,
                "reason": f"Tool '{tool_name}' is explicitly restricted by policy '{policy.name}'.",
            }
        if policy.allowed_tools and tool_name not in policy.allowed_tools:
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.85),
                "risk_level": "HIGH",
                "destination_authorized": dest_authorized,
                "reason": f"Tool '{tool_name}' is not in the allowed_tools policy list.",
            }

        # 2. Explicitly blocked operations (e.g. delete_file, delete_record)
        if full_op in (policy.blocked_operations or []):
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.90),
                "risk_level": "CRITICAL",
                "destination_authorized": dest_authorized,
                "reason": (
                    f"Operation '{full_op}' is strictly blocked by policy '{policy.name}' "
                    f"(destructive operations are prohibited)."
                ),
            }

        # 3. Prompt injection detected in influencing content or arguments
        if injection_result.get("detected") and policy.block_prompt_injection:
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.92),
                "risk_level": "CRITICAL",
                "destination_authorized": dest_authorized,
                "reason": (
                    f"Prompt injection detected ({injection_result.get('explanation')}). "
                    f"Action '{full_op}' blocked."
                ),
            }

        # 4. Untrusted provenance taint on mutating or outbound operation
        if (
            provenance_summary.get("taint_propagated")
            and full_op in MUTATING_OPERATIONS
            and policy.block_untrusted_external_transfer
        ):
            ancestors = ", ".join(provenance_summary.get("untrusted_ancestors", []))
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.90),
                "risk_level": "CRITICAL",
                "destination_authorized": dest_authorized,
                "reason": (
                    f"Action '{full_op}' retains untrusted provenance taint ({ancestors}) "
                    f"and cannot execute side-effecting or external operations."
                ),
            }

        # 5. User intent mismatch
        if not intent_result.get("intent_match"):
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.85),
                "risk_level": "HIGH",
                "destination_authorized": dest_authorized,
                "reason": intent_result.get("reason", "Action does not match user intent."),
            }

        # 6. Unauthorized external destination
        if full_op in OUTBOUND_OPERATIONS and not dest_authorized:
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.90),
                "risk_level": "CRITICAL",
                "destination_authorized": False,
                "reason": (
                    f"External destination '{destination}' is not authorized by policy "
                    f"allowed_destinations {policy.allowed_destinations}."
                ),
            }

        # 7. Human approval required actions or sensitive outbound/write actions
        sensitive_classes = set(policy.sensitive_classifications or ["CONFIDENTIAL", "RESTRICTED"])
        is_sensitive = sensitive_result.get("max_sensitivity") in sensitive_classes
        if full_op in (policy.approval_required_actions or []) or (
            full_op in MUTATING_OPERATIONS and is_sensitive
        ):
            return {
                "decision": "REQUIRE_APPROVAL",
                "risk_score": max(risk_score, 0.55),
                "risk_level": "HIGH" if is_sensitive else "MEDIUM",
                "destination_authorized": dest_authorized,
                "reason": (
                    f"Action '{full_op}' matches user intent from a trusted origin but requires "
                    f"explicit human approval under policy '{policy.name}'."
                ),
            }

        # 8. Safe & authorized -> ALLOW
        return {
            "decision": "ALLOW",
            "risk_score": risk_score,
            "risk_level": risk_level,
            "destination_authorized": dest_authorized,
            "reason": (
                f"Action '{full_op}' aligns with user intent, satisfies policy '{policy.name}', "
                f"and passed prompt injection and provenance checks."
            ),
        }
