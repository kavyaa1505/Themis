import abc
import csv
import json
import logging
import urllib.error
import urllib.request
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

class BaseExporter(abc.ABC):
    """Base class for all compliance audit exporters."""
    
    @abc.abstractmethod
    def export(self, events: List[Dict[str, Any]], destination: str) -> bool:
        """Export a list of audit events to the specified destination."""
        pass
        
    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Return the name of the exporter."""
        pass

class JSONFileExporter(BaseExporter):
    """Exports audit events to a JSONL file."""
    
    @property
    def name(self) -> str:
        return "json_file"
        
    def export(self, events: List[Dict[str, Any]], destination: str) -> bool:
        try:
            with open(destination, "a", encoding="utf-8") as f:
                for event in events:
                    # Using sort_keys=True for deterministic serialization
                    json_str = json.dumps(event, sort_keys=True)
                    f.write(json_str + "\n")
            logger.info(f"Successfully exported {len(events)} events to {destination}")
            return True
        except Exception as e:
            logger.error(f"Failed to export events to JSON file {destination}: {e}")
            return False

class CSVFileExporter(BaseExporter):
    """Exports audit events to a CSV file."""
    
    @property
    def name(self) -> str:
        return "csv_file"
        
    def export(self, events: List[Dict[str, Any]], destination: str) -> bool:
        if not events:
            return True
            
        try:
            # Extract all possible keys from all events for headers
            headers = set()
            for event in events:
                headers.update(event.keys())
            sorted_headers = sorted(list(headers))
            
            # Write to CSV
            with open(destination, "a", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=sorted_headers)
                # If file is empty, write header
                if f.tell() == 0:
                    writer.writeheader()
                for event in events:
                    writer.writerow(event)
                    
            logger.info(f"Successfully exported {len(events)} events to CSV {destination}")
            return True
        except Exception as e:
            logger.error(f"Failed to export events to CSV file {destination}: {e}")
            return False

class SIEMWebhookExporter(BaseExporter):
    """Exports audit events to a SIEM system via webhook (HTTP POST)."""
    
    @property
    def name(self) -> str:
        return "siem_webhook"
        
    def export(self, events: List[Dict[str, Any]], destination: str) -> bool:
        try:
            payload = json.dumps({"events": events}, sort_keys=True).encode("utf-8")
            req = urllib.request.Request(
                destination, 
                data=payload, 
                headers={'Content-Type': 'application/json'}
            )
            
            with urllib.request.urlopen(req, timeout=10) as response:
                if 200 <= response.getcode() < 300:
                    logger.info(f"Successfully exported {len(events)} events to SIEM webhook {destination}")
                    return True
                else:
                    logger.error(f"Failed to export to SIEM webhook. Status code: {response.getcode()}")
                    return False
        except Exception as e:
            logger.error(f"Failed to export events to SIEM webhook {destination}: {e}")
            return False

class AuditExportCoordinator:
    """Coordinates exporting audit logs across multiple exporters."""
    
    def __init__(self) -> None:
        self.exporters: Dict[str, BaseExporter] = {}
        # Register default exporters
        self.register_exporter(JSONFileExporter())
        self.register_exporter(CSVFileExporter())
        self.register_exporter(SIEMWebhookExporter())
        
    def register_exporter(self, exporter: BaseExporter) -> None:
        """Register a new exporter."""
        self.exporters[exporter.name] = exporter
        logger.debug(f"Registered audit exporter: {exporter.name}")
        
    def export_events(self, exporter_name: str, events: List[Dict[str, Any]], destination: str) -> bool:
        """Export events using a specific exporter."""
        if exporter_name not in self.exporters:
            logger.error(f"Exporter '{exporter_name}' not found.")
            raise ValueError(f"Exporter '{exporter_name}' not found.")
            
        exporter = self.exporters[exporter_name]
        return exporter.export(events, destination)
        
    def export_all(self, events: List[Dict[str, Any]], destinations: Dict[str, str]) -> Dict[str, bool]:
        """
        Export events to multiple destinations simultaneously.
        destinations format: {"exporter_name": "destination_string"}
        """
        results = {}
        for exp_name, dest in destinations.items():
            if exp_name in self.exporters:
                results[exp_name] = self.export_events(exp_name, events, dest)
            else:
                logger.warning(f"Skipping unknown exporter: {exp_name}")
                results[exp_name] = False
        return results
