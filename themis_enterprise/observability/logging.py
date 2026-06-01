"""
Structured logging (Elastic Common Schema format) for Themis Enterprise.
"""

import logging
import json
from datetime import datetime
from typing import Any, Dict

class ECSFormatter(logging.Formatter):
    """
    Formatter to output logs in Elastic Common Schema (ECS) JSON format.
    Useful for ingesting into ELK, Splunk, or Datadog.
    """
    
    def format(self, record: logging.LogRecord) -> str:
        """Format the log record as ECS JSON."""
        
        # Base ECS fields
        ecs_dict: Dict[str, Any] = {
            "@timestamp": datetime.utcfromtimestamp(record.created).isoformat() + "Z",
            "log.level": record.levelname,
            "message": record.getMessage(),
            "ecs.version": "1.12.0",
            
            # Source information
            "log.origin": {
                "file.name": record.filename,
                "file.line": record.lineno,
                "function": record.funcName
            },
            
            # Process/Thread
            "process.name": record.processName,
            "process.pid": record.process,
            "process.thread.name": record.threadName,
            "process.thread.id": record.thread
        }
        
        # Include exception info if present
        if record.exc_info:
            ecs_dict["error.type"] = record.exc_info[0].__name__ if record.exc_info[0] else None
            ecs_dict["error.message"] = str(record.exc_info[1])
            ecs_dict["error.stack_trace"] = self.formatException(record.exc_info)
            
        # Include any extra fields passed in via 'extra' dictionary
        # We need to filter out standard LogRecord attributes
        standard_attrs = {
            'name', 'msg', 'args', 'levelname', 'levelno', 'pathname', 'filename',
            'module', 'exc_info', 'exc_text', 'stack_info', 'lineno', 'funcName',
            'created', 'msecs', 'relativeCreated', 'thread', 'threadName',
            'processName', 'process', 'message'
        }
        
        for key, value in record.__dict__.items():
            if key not in standard_attrs:
                # Group custom fields under 'labels' or directly at root if they match ECS namespaces
                if key.startswith(('event.', 'user.', 'organization.', 'http.', 'url.')):
                    parts = key.split('.')
                    current = ecs_dict
                    for part in parts[:-1]:
                        if part not in current:
                            current[part] = {}
                        current = current[part]
                    current[parts[-1]] = value
                else:
                    if 'labels' not in ecs_dict:
                        ecs_dict['labels'] = {}
                    ecs_dict['labels'][key] = value
                    
        return json.dumps(ecs_dict, default=str)

def get_logger(name: str = "themis_enterprise") -> logging.Logger:
    """Get a configured structured logger."""
    logger = logging.getLogger(name)
    
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(ECSFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        
    return logger
