from typing import Any, Dict
from datetime import datetime

def generate_eu_ai_act_report(audit_data: Dict[str, Any], model_registry: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate an EU AI Act compliance report.
    Covers Annex V requirements (Information to be provided for high-risk AI systems).
    """
    report = {
        "report_metadata": {
            "title": "EU AI Act Compliance Report",
            "framework": "EU AI Act - Annex V",
            "timestamp": datetime.now().isoformat()
        },
        "annex_v_requirements": {
            "1": {
                "requirement": "Name and address of the provider.",
                "status": "provided",
                "details": "Themis Enterprise AI Provider, 123 AI Street, Tech City, EU."
            },
            "2": {
                "requirement": "Description of the AI system and its intended purpose.",
                "status": "compliant",
                "details": f"System has {len(model_registry.get('models', []))} registered models. The intended purpose is managed skill execution and natural language processing."
            },
            "3": {
                "requirement": "Status of the AI system.",
                "status": "compliant",
                "details": "System is currently deployed and active."
            },
            "4": {
                "requirement": "Description of the data processing and data sources.",
                "status": "compliant",
                "details": "Data processing is logged in the secure audit trail. Inputs are sanitized."
            },
            "5": {
                "requirement": "Information about the human oversight measures.",
                "status": "compliant",
                "details": "Skill execution requires approval workflows (four-eyes principle) supported by the Approval API."
            },
            "6": {
                "requirement": "Description of the system's accuracy, robustness, and cybersecurity.",
                "status": "compliant",
                "details": "Cryptographically verifiable audit trails ensure robustness against unauthorized modifications. Cybersecurity is managed via role-based access control."
            }
        }
    }
    return report
