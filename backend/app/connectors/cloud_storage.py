"""Cloud Storage Connector boundary adapter."""

from typing import Any, Dict

from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.models import User
from app.provenance.tracker import ProvenanceTracker


class CloudStorageConnector(BaseConnector):
    """Enforces read/write/delete boundaries for cloud object storage tools."""

    provider = "cloud_storage"

    def is_configured(self, db: Session, user: User) -> bool:
        return False

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Cloud Storage (S3 / GCS Adapter)",
            default_scopes=["storage.objects.read"],
            default_status="CREDENTIALS_REQUIRED",
        )
        return {
            "provider": self.provider,
            "display_name": conn.display_name,
            "status": "SIMULATED_ONLY",
            "oauth_required": False,
            "configured": False,
            "scopes": conn.scopes,
            "read_operations": ["cloud_storage.list_buckets", "cloud_storage.read_object"],
            "write_operations": ["cloud_storage.write_object", "cloud_storage.delete_bucket"],
            "protection_boundary": (
                "Gateway enforces policy & approval before invoking simulated adapter. "
                "Live cloud SDK credentials are not connected in this deployment; delete_bucket is blocked by policy."
            ),
            "setup_instructions": "Configure cloud bucket IAM role & gateway endpoint for production storage binding.",
        }

    def ingest_and_monitor(self, db: Session, user: User, **kwargs: Any) -> Dict[str, Any]:
        bucket = str(kwargs.get("bucket", "corp-reports-bucket"))
        key = str(kwargs.get("key", "summary.txt"))
        prov = ProvenanceTracker.record_item(
            db,
            content=f"s3://{bucket}/{key}",
            source_type="CLOUD_OBJECT",
            source_label=f"cloud_storage:{bucket}/{key}",
            trust_classification="UNTRUSTED",
            sensitivity_classification="CONFIDENTIAL",
            processing_step="CLOUD_STORAGE_READ",
        )
        db.commit()
        return {"bucket": bucket, "key": key, "provenance_id": prov.id, "simulated": True}
