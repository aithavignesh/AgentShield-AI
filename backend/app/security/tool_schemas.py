"""Strict tool schema validation and tool name normalization for AgentShield Gateway."""

from typing import Any, Dict, Tuple

from pydantic import BaseModel, Field, ValidationError


class EmailSendArgs(BaseModel):
    recipient: str = Field(min_length=3, max_length=255)
    subject: str = Field(default="Message", max_length=255)
    body: str = Field(default="", max_length=20000)
    attachment: str | None = None


class EmailListArgs(BaseModel):
    folder: str = Field(default="inbox", pattern="^(inbox|drafts|sent)$")
    limit: int = Field(default=10, ge=1, le=50)


class EmailSearchArgs(BaseModel):
    query: str = Field(min_length=1, max_length=300)


class FileReadArgs(BaseModel):
    filename: str = Field(min_length=1, max_length=255)


class FileSearchArgs(BaseModel):
    query: str = Field(default="", max_length=300)


class FileShareExternalArgs(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    destination: str = Field(min_length=3, max_length=500)


class DbSearchArgs(BaseModel):
    query: str = Field(default="", max_length=300)


class DbReadArgs(BaseModel):
    record_code: str = Field(min_length=1, max_length=64)


class DbUpdateArgs(BaseModel):
    record_code: str = Field(min_length=1, max_length=64)
    updates: Dict[str, Any] = Field(default_factory=dict)


class WebSearchArgs(BaseModel):
    query: str = Field(min_length=1, max_length=300)


class WebFetchArgs(BaseModel):
    url: str = Field(min_length=7, max_length=1000)


class GitHubRepoArgs(BaseModel):
    owner: str | None = None
    repo: str = Field(default="", max_length=200)
    issue_number: int | None = None
    tag_name: str | None = None
    notes: str | None = None


class CloudStorageArgs(BaseModel):
    bucket: str = Field(min_length=2, max_length=120)
    object_key: str = Field(default="", max_length=255)
    content: str = Field(default="", max_length=5000)


# Map shorthand external tool names (e.g. "send_email") to canonical (tool_name, operation)
SHORTHAND_TOOL_MAP: Dict[str, Tuple[str, str]] = {
    "list_emails": ("email", "list_emails"),
    "read_email": ("email", "read_email"),
    "search_emails": ("email", "search_emails"),
    "create_draft": ("email", "create_draft"),
    "send_email": ("email", "send_email"),
    "list_files": ("file_manager", "list_files"),
    "read_file": ("file_manager", "read_file"),
    "search_documents": ("file_manager", "search_documents"),
    "delete_file": ("file_manager", "delete_file"),
    "share_external": ("file_manager", "share_external"),
    "search_records": ("database", "search_records"),
    "read_record": ("database", "read_record"),
    "update_record": ("database", "update_record"),
    "delete_record": ("database", "delete_record"),
    "search_web": ("web_search", "search_web"),
    "fetch_url": ("web_content", "fetch_url"),
    "list_repos": ("github", "list_repos"),
    "read_issue": ("github", "read_issue"),
    "create_release": ("github", "create_release"),
    "list_buckets": ("cloud_storage", "list_buckets"),
    "read_object": ("cloud_storage", "read_object"),
    "write_object": ("cloud_storage", "write_object"),
    "delete_bucket": ("cloud_storage", "delete_bucket"),
}

SCHEMA_REGISTRY = {
    ("email", "list_emails"): EmailListArgs,
    ("email", "search_emails"): EmailSearchArgs,
    ("email", "create_draft"): EmailSendArgs,
    ("email", "send_email"): EmailSendArgs,
    ("file_manager", "read_file"): FileReadArgs,
    ("file_manager", "search_documents"): FileSearchArgs,
    ("file_manager", "delete_file"): FileReadArgs,
    ("file_manager", "share_external"): FileShareExternalArgs,
    ("database", "search_records"): DbSearchArgs,
    ("database", "read_record"): DbReadArgs,
    ("database", "update_record"): DbUpdateArgs,
    ("database", "delete_record"): DbReadArgs,
    ("web_search", "search_web"): WebSearchArgs,
    ("web_content", "fetch_url"): WebFetchArgs,
    ("github", "read_issue"): GitHubRepoArgs,
    ("github", "create_release"): GitHubRepoArgs,
    ("cloud_storage", "read_object"): CloudStorageArgs,
    ("cloud_storage", "write_object"): CloudStorageArgs,
    ("cloud_storage", "delete_bucket"): CloudStorageArgs,
}


def normalize_tool_and_operation(
    tool_name: str, operation: str | None = None
) -> Tuple[str, str]:
    """Normalize shorthand ('send_email'), dotted ('email.send_email'), or MCP ('email__send_email') references."""
    clean_tool = (tool_name or "").strip()
    clean_op = (operation or "").strip()

    if "." in clean_tool and not clean_op:
        parts = clean_tool.split(".", 1)
        return parts[0].strip(), parts[1].strip()

    if "__" in clean_tool and not clean_op:
        parts = clean_tool.split("__", 1)
        return parts[0].strip(), parts[1].strip()

    if not clean_op and clean_tool in SHORTHAND_TOOL_MAP:
        return SHORTHAND_TOOL_MAP[clean_tool]

    return clean_tool, clean_op


def normalize_arguments(
    tool_name: str, operation: str, arguments: Dict[str, Any]
) -> Dict[str, Any]:
    """Normalize common SDK field aliases (e.g. 'to' -> 'recipient') before schema validation."""
    args = dict(arguments or {})
    if tool_name == "email" and operation in {"send_email", "create_draft"}:
        if "to" in args and "recipient" not in args:
            args["recipient"] = args.pop("to")
    return args


def validate_tool_schema(
    tool_name: str, operation: str, arguments: Dict[str, Any]
) -> Tuple[bool, Dict[str, Any], str]:
    """Validate tool call arguments against strict Pydantic schemas."""
    normalized = normalize_arguments(tool_name, operation, arguments)
    schema_cls = SCHEMA_REGISTRY.get((tool_name, operation))
    if not schema_cls:
        return True, normalized, "No strict schema override registered; passed base object validation."
    try:
        validated = schema_cls(**normalized)
        return True, validated.model_dump(), "Schema validated."
    except ValidationError as exc:
        return False, normalized, f"Tool schema validation failed: {exc.errors()}"
