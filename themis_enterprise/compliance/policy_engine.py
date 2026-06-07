import logging
from dataclasses import dataclass
from typing import Any, Dict, List

import yaml
import simpleeval

logger = logging.getLogger(__name__)

class PolicyEvaluationError(Exception):
    """Raised when there is an error evaluating a policy."""
    pass

@dataclass
class PolicyRule:
    id: str
    description: str
    condition: str  # e.g., "event.get('action') == 'delete'"
    action: str     # "deny", "allow", "alert"
    
@dataclass
class Policy:
    id: str
    name: str
    version: str
    rules: List[PolicyRule]

class PolicyEngine:
    """Evaluates policies against events (e.g. audit events)."""
    
    def __init__(self) -> None:
        self.policies: Dict[str, Policy] = {}
        
    def load_policy_from_yaml(self, yaml_content: str) -> None:
        """Load policy from YAML string template."""
        try:
            data = yaml.safe_load(yaml_content)
            
            if not isinstance(data, dict):
                raise ValueError("YAML root must be an object")
                
            rules = []
            for r in data.get("rules", []):
                rules.append(PolicyRule(
                    id=r.get("id", ""),
                    description=r.get("description", ""),
                    condition=r.get("condition", ""),
                    action=r.get("action", "alert")
                ))
                
            policy = Policy(
                id=data.get("id", "unknown"),
                name=data.get("name", "Unnamed Policy"),
                version=data.get("version", "1.0"),
                rules=rules
            )
            
            self.policies[policy.id] = policy
            logger.info(f"Loaded policy {policy.id} ({policy.name}) with {len(rules)} rules.")
            
        except Exception as e:
            logger.error(f"Failed to load policy: {e}")
            raise PolicyEvaluationError(f"Failed to load policy: {e}")

    def load_policy_from_file(self, filepath: str) -> None:
        """Load policy from YAML file."""
        with open(filepath, "r", encoding="utf-8") as f:
            self.load_policy_from_yaml(f.read())
            
    def _evaluate_condition(self, condition: str, event: Dict[str, Any]) -> bool:
        """
        Evaluate a simple expression against an event context using simpleeval.
        Supports comparisons, boolean operators, and attribute/item access on `event`.
        Does NOT allow arbitrary Python code execution.
        """
        try:
            result = simpleeval.simple_eval(
                condition,
                names={"event": event},
                functions={},
            )
            return bool(result)
        except simpleeval.InvalidExpression as e:
            logger.warning(f"Invalid policy condition '{condition}': {e}")
            return False
        except Exception as e:
            logger.warning(f"Error evaluating condition '{condition}': {e}")
            return False
            
    def evaluate(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Evaluate all loaded policies against an event.
        Returns a list of triggered rule actions.
        """
        triggered_actions = []
        
        for policy in self.policies.values():
            for rule in policy.rules:
                try:
                    is_match = self._evaluate_condition(rule.condition, event)
                    if is_match:
                        logger.info(f"Event matched rule {rule.id} from policy {policy.id}. Action: {rule.action}")
                        triggered_actions.append({
                            "policy_id": policy.id,
                            "rule_id": rule.id,
                            "action": rule.action,
                            "description": rule.description
                        })
                except Exception as e:
                    logger.error(f"Error executing rule {rule.id}: {e}")
                    
        return triggered_actions
