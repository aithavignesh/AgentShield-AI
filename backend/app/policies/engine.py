"""Deterministic Permission & Policy Engine with fail-closed enforcement."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.models import Department, SecurityPolicy, User

OUTBOUND_OPERATIONS = {
    "email.send_email",
    "file_manager.share_external",
    "github.create_release",
    "cloud_storage.write_object",
}
MUTATING_OPERATIONS = {
    "email.send_email",
    "email.create_draft",
    "file_manager.delete_file",
    "file_manager.share_external",
    "database.update_record",
    "database.delete_record",
    "github.create_release",
    "cloud_storage.write_object",
    "cloud_storage.delete_bucket",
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
        department: Optional[Department] = None,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        intent_result: Dict[str, Any],
        injection_result: Dict[str, Any],
        provenance_summary: Dict[str, Any],
        sensitive_result: Dict[str, Any],
        amount_usd: float = 0.0,
    ) -> Dict[str, Any]:
        """Return deterministic ALLOW | BLOCK | REQUIRE_APPROVAL decision with strict priority."""
        full_op = f"{tool_name}.{operation}"

        # Fail closed if policy is missing
        if policy is None:
            return {
                "decision": "BLOCK",
                "risk_score": 1.0,
                "risk_level": "CRITICAL",
                "destination_authorized": False,
                "absolute_prohibition": True,
                "reason": "No active SecurityPolicy available; failing closed.",
            }

        # Check granular user permissions (role defaults + per-employee overrides)
        if user is not None:
            if not user.is_active:
                return {
                    "decision": "BLOCK",
                    "risk_score": 0.98,
                    "risk_level": "CRITICAL",
                    "destination_authorized": False,
                    "absolute_prohibition": True,
                    "reason": f"Employee account '{user.email}' is deactivated.",
                }
            perms = user.effective_permissions
            if not perms.get("can_use_agent", True):
                return {
                    "decision": "BLOCK",
                    "risk_score": 0.95,
                    "risk_level": "HIGH",
                    "destination_authorized": False,
                    "absolute_prohibition": True,
                    "reason": f"User '{user.email}' permissions do not allow agent tool execution.",
                }

        # Contextual UTC time-of-day restriction (optional)
        hours_cfg = getattr(policy, "allowed_hours_utc", None) or {}
        if "start" in hours_cfg and "end" in hours_cfg:
            now_hour = datetime.now(timezone.utc).hour
            start_h = int(hours_cfg["start"])
            end_h = int(hours_cfg["end"])
            in_window = (start_h <= now_hour < end_h) if start_h <= end_h else (now_hour >= start_h or now_hour < end_h)
            if not in_window:
                return {
                    "decision": "BLOCK",
                    "risk_score": 0.88,
                    "risk_level": "HIGH",
                    "destination_authorized": False,
                    "reason": f"Action blocked outside permitted UTC hours ({start_h:02d}:00-{end_h:02d}:00 UTC).",
                }

        # Determine destination & prohibited/allowed authorization
        destination = str(
            arguments.get("recipient") or arguments.get("destination") or arguments.get("url") or ""
        ).strip()
        blocked_dests = getattr(policy, "blocked_destinations", None) or []
        if destination and any(b.strip().lower() in destination.lower() for b in blocked_dests if b.strip()):
            return {
                "decision": "BLOCK",
                "risk_score": 0.98,
                "risk_level": "CRITICAL",
                "destination_authorized": False,
                "absolute_prohibition": True,
                "reason": f"Destination '{destination}' matches company-wide prohibited destination policy.",
            }

        eff_allowed_dests = list(policy.allowed_destinations or [])
        if department and department.allowed_destinations:
            eff_allowed_dests = list(set(eff_allowed_dests) | set(department.allowed_destinations))

        dest_authorized = True
        if full_op in OUTBOUND_OPERATIONS or (destination and tool_name != "web_content"):
            dest_authorized = cls.is_destination_authorized(destination, eff_allowed_dests)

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
        if full_op in (policy.blocked_operations or []) or full_op in (
            getattr(policy, "absolute_blocked_operations", None) or []
        ):
            risk_score += 0.35
        risk_score = min(1.0, round(risk_score, 3))

        risk_level = "LOW"
        if risk_score >= 0.75:
            risk_level = "CRITICAL"
        elif risk_score >= 0.50:
            risk_level = "HIGH"
        elif risk_score >= 0.25:
            risk_level = "MEDIUM"

        # 1. Department tool restriction check
        if department and tool_name in (department.restricted_tools or []):
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.88),
                "risk_level": "HIGH",
                "destination_authorized": dest_authorized,
                "absolute_prohibition": True,
                "reason": f"Tool '{tool_name}' is restricted for department '{department.name}'.",
            }

        # 2. Company tool allow/restrict checks
        if tool_name in (policy.restricted_tools or []):
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.85),
                "risk_level": "HIGH",
                "destination_authorized": dest_authorized,
                "absolute_prohibition": True,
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

        # 3. Absolute company-wide prohibitions & explicitly blocked operations (cannot be overridden by approval)
        abs_blocked = set(getattr(policy, "absolute_blocked_operations", None) or [])
        if full_op in abs_blocked or full_op in (policy.blocked_operations or []):
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.94),
                "risk_level": "CRITICAL",
                "destination_authorized": dest_authorized,
                "absolute_prohibition": True,
                "reason": (
                    f"Operation '{full_op}' is strictly blocked by company policy '{policy.name}' "
                    f"(prohibited operation cannot be overridden)."
                ),
            }

        # 4. Prompt injection detected in influencing content or arguments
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

        # 5. Untrusted provenance taint on mutating or outbound operation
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

        # 6. User intent mismatch
        if not intent_result.get("intent_match"):
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.85),
                "risk_level": "HIGH",
                "destination_authorized": dest_authorized,
                "reason": intent_result.get("reason", "Action does not match user intent."),
            }

        # 7. Unauthorized external destination
        if full_op in OUTBOUND_OPERATIONS and not dest_authorized:
            return {
                "decision": "BLOCK",
                "risk_score": max(risk_score, 0.90),
                "risk_level": "CRITICAL",
                "destination_authorized": False,
                "reason": (
                    f"External destination '{destination}' is not authorized by policy "
                    f"allowed_destinations {eff_allowed_dests}."
                ),
            }

        # 8. Human approval gates: policy list, department list, amount threshold, or sensitive data write
        sensitive_classes = set(policy.sensitive_classifications or ["CONFIDENTIAL", "RESTRICTED"])
        is_sensitive = sensitive_result.get("max_sensitivity") in sensitive_classes
        dept_approval_ops = set(department.approval_required_actions or []) if department else set()
        amount_threshold = float(getattr(policy, "approval_amount_threshold_usd", 500.0) or 500.0)
        exceeds_dept_budget = bool(department and amount_usd > float(department.max_spend_usd or 1000.0))

        if (
            full_op in (policy.approval_required_actions or [])
            or full_op in dept_approval_ops
            or amount_usd >= amount_threshold
            or exceeds_dept_budget
            or (full_op in MUTATING_OPERATIONS and is_sensitive)
        ):
            return {
                "decision": "REQUIRE_APPROVAL",
                "risk_score": max(risk_score, 0.55),
                "risk_level": "HIGH" if (is_sensitive or amount_usd >= amount_threshold) else "MEDIUM",
                "destination_authorized": dest_authorized,
                "reason": (
                    f"Action '{full_op}' aligns with user intent from a trusted origin but requires "
                    f"authorized human approval under policy '{policy.name}'."
                ),
            }

        # 9. Mandatory checks satisfied -> ALLOW
        return {
            "decision": "ALLOW",
            "risk_score": risk_score,
            "risk_level": risk_level,
            "destination_authorized": dest_authorized,
            "reason": (
                f"Action '{full_op}' aligns with user intent, satisfies policy '{policy.name}', "
                f"and passed deterministic and provenance checks."
            ),
        }
