"""
Prometheus metrics for Themis Enterprise.
"""

from prometheus_client import Counter, Histogram, Gauge

# Counters
AUDIT_EVENTS_TOTAL = Counter(
    'themis_audit_events_total',
    'Total number of audit events recorded',
    ['category', 'result']
)

SKILL_LOADS_TOTAL = Counter(
    'themis_skill_loads_total',
    'Total number of times skills were loaded',
    ['skill_id', 'version']
)

POLICY_VIOLATIONS_TOTAL = Counter(
    'themis_policy_violations_total',
    'Total number of policy violations detected',
    ['regulation']
)

APPROVALS_TOTAL = Counter(
    'themis_approvals_total',
    'Total number of skill approvals and rejections',
    ['action']  # grant, deny
)

# Histograms
SKILL_EXECUTION_LATENCY = Histogram(
    'themis_skill_execution_latency_seconds',
    'Time spent executing a skill',
    ['skill_id']
)

AUDIT_WRITE_LATENCY = Histogram(
    'themis_audit_write_latency_seconds',
    'Time spent writing and signing an audit event'
)

# Gauges
ACTIVE_USERS = Gauge(
    'themis_active_users',
    'Number of currently active users based on login/logout events'
)

def record_audit_event(category: str, result: str):
    """Record an audit event metric."""
    AUDIT_EVENTS_TOTAL.labels(category=category, result=result).inc()

def record_skill_load(skill_id: str, version: str):
    """Record a skill load metric."""
    SKILL_LOADS_TOTAL.labels(skill_id=skill_id, version=version).inc()

def record_policy_violation(regulation: str):
    """Record a policy violation."""
    POLICY_VIOLATIONS_TOTAL.labels(regulation=regulation).inc()
