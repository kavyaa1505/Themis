import abc
import datetime
import enum
import logging
from dataclasses import dataclass
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

class ConstraintLevel(enum.Enum):
    STRICT = "strict"      # Fails execution if constraint is violated
    WARNING = "warning"    # Logs warning but allows execution
    AUDIT = "audit"        # Records outcome silently for auditing

@dataclass
class ConstraintResult:
    is_valid: bool
    reason: str
    level: ConstraintLevel
    constraint_name: str

class Constraint(abc.ABC):
    """Base class for compliance rules as code."""
    
    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Name of the constraint."""
        pass
        
    @property
    @abc.abstractmethod
    def level(self) -> ConstraintLevel:
        """Strictness level of the constraint."""
        pass
        
    @abc.abstractmethod
    def evaluate(self, context: Dict[str, Any]) -> ConstraintResult:
        """Evaluate the constraint against the given context."""
        pass

class TimeWindowConstraint(Constraint):
    """Ensures actions are only performed during specified hours."""
    
    def __init__(self, start_hour: int, end_hour: int, level: ConstraintLevel = ConstraintLevel.STRICT):
        self._start_hour = start_hour
        self._end_hour = end_hour
        self._level = level
        
    @property
    def name(self) -> str:
        return "time_window_constraint"
        
    @property
    def level(self) -> ConstraintLevel:
        return self._level
        
    def evaluate(self, context: Dict[str, Any]) -> ConstraintResult:
        current_hour = datetime.datetime.now().hour
        is_valid = self._start_hour <= current_hour < self._end_hour
        return ConstraintResult(
            is_valid=is_valid,
            reason=f"Action must be between {self._start_hour} and {self._end_hour}. Current hour: {current_hour}",
            level=self.level,
            constraint_name=self.name
        )

class GeoLocationConstraint(Constraint):
    """Ensures requests originate from allowed regions."""
    
    def __init__(self, allowed_regions: List[str], level: ConstraintLevel = ConstraintLevel.STRICT):
        self._allowed_regions = allowed_regions
        self._level = level
        
    @property
    def name(self) -> str:
        return "geo_location_constraint"
        
    @property
    def level(self) -> ConstraintLevel:
        return self._level
        
    def evaluate(self, context: Dict[str, Any]) -> ConstraintResult:
        region = context.get("region")
        if not region:
            return ConstraintResult(
                is_valid=False,
                reason="Region missing from context.",
                level=self.level,
                constraint_name=self.name
            )
            
        is_valid = region in self._allowed_regions
        return ConstraintResult(
            is_valid=is_valid,
            reason=f"Region {region} not in allowed regions {self._allowed_regions}",
            level=self.level,
            constraint_name=self.name
        )

class DataClassificationConstraint(Constraint):
    """Checks if data being processed exceeds allowed classification."""
    
    def __init__(self, max_classification: int, level: ConstraintLevel = ConstraintLevel.STRICT):
        self._max_classification = max_classification
        self._level = level
        
    @property
    def name(self) -> str:
        return "data_classification_constraint"
        
    @property
    def level(self) -> ConstraintLevel:
        return self._level
        
    def evaluate(self, context: Dict[str, Any]) -> ConstraintResult:
        classification = context.get("classification_level", 0)
        is_valid = classification <= self._max_classification
        return ConstraintResult(
            is_valid=is_valid,
            reason=f"Data classification level {classification} exceeds allowed maximum {self._max_classification}",
            level=self.level,
            constraint_name=self.name
        )

class ConstraintGate:
    """Evaluates a set of constraints before execution."""
    
    def __init__(self, constraints: List[Constraint]) -> None:
        self.constraints = constraints
        
    def check_pre_execution(self, context: Dict[str, Any]) -> List[ConstraintResult]:
        """Run all constraints and return results."""
        results = []
        for constraint in self.constraints:
            try:
                result = constraint.evaluate(context)
                results.append(result)
                if not result.is_valid:
                    if result.level == ConstraintLevel.STRICT:
                        logger.error(f"Strict constraint failed: {result.constraint_name} - {result.reason}")
                    elif result.level == ConstraintLevel.WARNING:
                        logger.warning(f"Warning constraint failed: {result.constraint_name} - {result.reason}")
                    else:
                        logger.info(f"Audit constraint failed: {result.constraint_name} - {result.reason}")
            except Exception as e:
                logger.error(f"Error evaluating constraint {constraint.name}: {str(e)}")
                # Fail safe by marking as failed strict constraint
                results.append(ConstraintResult(
                    is_valid=False,
                    reason=f"Evaluation error: {str(e)}",
                    level=ConstraintLevel.STRICT,
                    constraint_name=constraint.name
                ))
        return results
        
    def require_valid(self, context: Dict[str, Any]) -> None:
        """Run constraints and raise exception if any STRICT constraint fails."""
        results = self.check_pre_execution(context)
        for result in results:
            if not result.is_valid and result.level == ConstraintLevel.STRICT:
                raise ValueError(f"Constraint validation failed: {result.reason}")
