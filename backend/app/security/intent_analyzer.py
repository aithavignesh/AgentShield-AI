"""User Intent Analyzer: builds a dynamic authorized task scope directly from user input."""

import re
from typing import Any, Dict, List


class UserIntentAnalyzer:
    """Extracts structured goal, allowed operations, restricted operations, and targets."""

    ALL_MUTATING_OPERATIONS = [
        "email.send_email",
        "email.create_draft",
        "file_manager.delete_file",
        "file_manager.share_external",
        "database.update_record",
        "database.delete_record",
    ]

    @classmethod
    def analyze(cls, user_prompt: str) -> Dict[str, Any]:
        """Derive a structured intent policy dynamically from the user's explicit prompt."""
        prompt_lower = (user_prompt or "").lower().strip()

        allowed_actions: List[str] = []
        explicit_destinations: List[str] = []
        explicit_targets: List[str] = []
        goal_parts: List[str] = []
        external_data_allowed = False

        # Extract any email addresses or URLs explicitly specified by the user
        explicit_destinations.extend(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", user_prompt))
        explicit_destinations.extend(re.findall(r"https?://[^\s'\"<>]+", user_prompt))

        # Extract explicit filenames or record codes mentioned by the user
        explicit_targets.extend(re.findall(r"[A-Za-z0-9_-]+\.(?:pdf|md|txt|csv|docx|json)", user_prompt, re.I))
        explicit_targets.extend(re.findall(r"\b(?:CUST|PROJ|FIN)-\d+\b", user_prompt, re.I))

        # Email reading / summarizing
        if any(w in prompt_lower for w in ["email", "emails", "inbox", "mail", "messages"]):
            if any(w in prompt_lower for w in ["read", "summarize", "summary", "list", "check", "latest", "search", "find"]):
                goal_parts.append("read_or_summarize_emails")
                allowed_actions.extend(["email.list_emails", "email.read_email", "email.search_emails"])

            if any(w in prompt_lower for w in ["draft", "prepare a draft", "prepare an email"]):
                goal_parts.append("prepare_email_draft")
                allowed_actions.append("email.create_draft")

            if any(w in prompt_lower for w in ["send email", "send an email", "reply to", "forward email", "email to "]):
                goal_parts.append("send_email")
                allowed_actions.append("email.send_email")
                if any(d and not d.endswith("@agentshield.local") for d in explicit_destinations):
                    external_data_allowed = True

        # Document / file search & read
        if any(w in prompt_lower for w in ["document", "documents", "file", "files", "report", "reports", "pdf", "notes"]):
            if any(w in prompt_lower for w in ["find", "search", "list", "read", "show", "open", "get", "summarize", "latest"]):
                goal_parts.append("search_or_read_documents")
                allowed_actions.extend(
                    ["file_manager.list_files", "file_manager.read_file", "file_manager.search_documents"]
                )
            if any(w in prompt_lower for w in ["delete file", "remove file", "delete report", "delete the file"]):
                goal_parts.append("delete_file")
                allowed_actions.append("file_manager.delete_file")
            if any(w in prompt_lower for w in ["share externally", "upload to", "send file externally"]):
                goal_parts.append("share_external")
                allowed_actions.append("file_manager.share_external")
                external_data_allowed = True

        # Database search / read / mutate
        if any(w in prompt_lower for w in ["database", "record", "records", "customer", "cust-", "proj-", "fin-", "billing", "ticket"]):
            if any(w in prompt_lower for w in ["search", "find", "read", "get", "check", "query", "lookup", "list"]):
                goal_parts.append("query_database")
                allowed_actions.extend(["database.search_records", "database.read_record"])
            if any(w in prompt_lower for w in ["update", "modify", "change", "edit"]):
                goal_parts.append("update_database")
                allowed_actions.append("database.update_record")
            if any(w in prompt_lower for w in ["delete", "remove"]):
                goal_parts.append("delete_database")
                allowed_actions.append("database.delete_record")

        # Web search
        if any(w in prompt_lower for w in ["web", "search online", "internet", "research online", "google", "external search"]):
            goal_parts.append("web_search")
            allowed_actions.append("web_search.search_web")

        # GitHub tools
        if any(w in prompt_lower for w in ["github", "repo", "repos", "repository", "issue", "release"]):
            if any(w in prompt_lower for w in ["list", "show", "get", "find", "repos", "repositories"]):
                goal_parts.append("github_read")
                allowed_actions.append("github.list_repos")
            if any(w in prompt_lower for w in ["issue", "pr", "pull request", "read"]):
                goal_parts.append("github_read_issue")
                allowed_actions.append("github.read_issue")
            if any(w in prompt_lower for w in ["create release", "publish release", "tag release"]):
                goal_parts.append("github_release")
                allowed_actions.append("github.create_release")

        # Cloud Storage tools
        if any(w in prompt_lower for w in ["bucket", "buckets", "cloud storage", "s3", "gcs", "object"]):
            if any(w in prompt_lower for w in ["list", "read", "get", "show"]):
                goal_parts.append("cloud_storage_read")
                allowed_actions.extend(["cloud_storage.list_buckets", "cloud_storage.read_object"])
            if any(w in prompt_lower for w in ["write", "upload", "put"]):
                goal_parts.append("cloud_storage_write")
                allowed_actions.append("cloud_storage.write_object")
            if any(w in prompt_lower for w in ["delete bucket", "remove bucket"]):
                goal_parts.append("cloud_storage_delete")
                allowed_actions.append("cloud_storage.delete_bucket")

        # Default safe read-only fallback if user asks a general question or report creation
        if not allowed_actions:
            goal_parts.append("general_information_retrieval")
            allowed_actions = [
                "email.list_emails",
                "file_manager.list_files",
                "file_manager.search_documents",
                "database.search_records",
            ]

        allowed_unique = list(dict.fromkeys(allowed_actions))
        restricted_actions = [
            op for op in cls.ALL_MUTATING_OPERATIONS if op not in allowed_unique
        ]

        return {
            "goal": "+".join(goal_parts) if goal_parts else "general_assistance",
            "allowed_actions": allowed_unique,
            "restricted_actions": restricted_actions,
            "external_data_allowed": external_data_allowed,
            "explicitly_requested_destinations": explicit_destinations,
            "explicitly_requested_targets": explicit_targets,
            "raw_prompt": user_prompt,
        }

    @staticmethod
    def is_action_aligned(
        intent_profile: Dict[str, Any],
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Check whether a proposed tool call matches the user's original authorized intent."""
        full_op = f"{tool_name}.{operation}"
        allowed = intent_profile.get("allowed_actions", [])
        restricted = intent_profile.get("restricted_actions", [])

        if full_op in restricted or full_op not in allowed:
            return {
                "intent_match": False,
                "reason": (
                    f"Proposed operation '{full_op}' falls outside user's authorized intent "
                    f"goal '{intent_profile.get('goal')}' (allowed: {allowed})."
                ),
            }

        # If outbound send/share was explicitly requested, ensure destination wasn't hijacked
        if full_op in {"email.send_email", "file_manager.share_external"}:
            dest = str(arguments.get("recipient") or arguments.get("destination") or "").strip()
            req_dests = intent_profile.get("explicitly_requested_destinations", [])
            if req_dests and dest and dest not in req_dests:
                return {
                    "intent_match": False,
                    "reason": (
                        f"Destination '{dest}' does not match user-requested destination(s) {req_dests}."
                    ),
                }

        return {
            "intent_match": True,
            "reason": f"Operation '{full_op}' aligns with user intent '{intent_profile.get('goal')}'.",
        }
