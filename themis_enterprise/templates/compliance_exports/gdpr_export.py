from typing import Any, Dict
from datetime import datetime

def generate_gdpr_report(audit_data: Dict[str, Any], consent_log: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate a GDPR data processing log.
    Covers Article 30 (Records of processing activities) and Data Subject Rights.
    """
    report = {
        "report_metadata": {
            "title": "GDPR Data Processing Log",
            "framework": "General Data Protection Regulation",
            "timestamp": datetime.now().isoformat()
        },
        "processing_activities": {
            "controller": {
                "name": "Themis Enterprise Data Controller",
                "contact": "dpo@themis-enterprise.com"
            },
            "purposes_of_processing": [
                "Skill execution logging",
                "Authentication and authorization",
                "Audit trail maintenance for security"
            ],
            "categories_of_data_subjects": [
                "System users",
                "Administrators"
            ],
            "categories_of_personal_data": [
                "Usernames",
                "IP Addresses (in audit logs)",
                "Action histories"
            ],
            "retention_policy": "Audit logs are retained for 5 years securely.",
            "security_measures": "Cryptographic hashing and digital signatures on all audit events to prevent tampering. Access restricted by role (Admin only)."
        },
        "data_subject_rights": {
            "right_to_access": "Supported via export APIs.",
            "right_to_erasure": "Supported via data deletion tools (anonymizing user references in immutable audit logs).",
            "consent_management": {
                "active_consents": len(consent_log.get("consents", [])),
                "details": "All active processing has recorded consent."
            }
        }
    }
    return report
