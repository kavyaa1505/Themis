"""
OpenTelemetry integration for Themis Enterprise.
"""

from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from typing import Callable, Any
from functools import wraps

def init_tracer_provider(service_name: str = "themis-enterprise") -> None:
    """Initialize OpenTelemetry tracer provider."""
    provider = TracerProvider()
    
    # Configure OTLP Exporter
    # Note: In production, configure endpoint via env vars (OTEL_EXPORTER_OTLP_ENDPOINT)
    exporter = OTLPSpanExporter()
    
    # Configure Span Processor
    processor = BatchSpanProcessor(exporter)
    provider.add_span_processor(processor)
    
    # Set global tracer provider
    trace.set_tracer_provider(provider)

def get_tracer(name: str = "themis_enterprise.core"):
    """Get a tracer instance."""
    return trace.get_tracer(name)

def trace_execution(name: str):
    """Decorator to trace a function execution."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            tracer = trace.get_tracer(__name__)
            with tracer.start_as_current_span(name) as span:
                try:
                    result = func(*args, **kwargs)
                    span.set_status(Status(StatusCode.OK))
                    return result
                except Exception as e:
                    span.set_status(Status(StatusCode.ERROR, str(e)))
                    span.record_exception(e)
                    raise
        return wrapper
    return decorator
