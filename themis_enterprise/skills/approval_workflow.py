"""
Approval Workflow for Themis Enterprise Skills.
Implements a PR-like review system with segregation of duties using SQLite.
"""

from dataclasses import dataclass, field
from datetime import datetime
import json
import sqlite3
from typing import List, Optional, Dict, Any, Generator
from contextlib import contextmanager

class ApprovalWorkflowError(Exception):
    """Exception raised for errors in the approval workflow."""
    pass

@dataclass
class ReviewComment:
    author: str
    comment: str
    timestamp: str

@dataclass
class ApprovalRequest:
    request_id: str
    skill_id: str
    version: str
    submitter: str
    status: str
    comments: List[ReviewComment]
    approver: Optional[str]
    resolved_at: Optional[str]

class ApprovalWorkflow:
    """Manages the PR-like review system for skills."""

    def __init__(self, db_path: str = "workflow.db"):
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS review_requests (
                    request_id TEXT PRIMARY KEY,
                    skill_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    submitter TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approver TEXT,
                    resolved_at TEXT,
                    comments_json TEXT NOT NULL
                )
            """)
            conn.commit()

    def _row_to_request(self, row: sqlite3.Row) -> ApprovalRequest:
        comments_data = json.loads(row["comments_json"])
        comments = [ReviewComment(**c) for c in comments_data]
        return ApprovalRequest(
            request_id=row["request_id"],
            skill_id=row["skill_id"],
            version=row["version"],
            submitter=row["submitter"],
            status=row["status"],
            comments=comments,
            approver=row["approver"],
            resolved_at=row["resolved_at"]
        )

    def submit_for_review(self, request_id: str, skill_id: str, version: str, submitter: str) -> ApprovalRequest:
        """Submits a skill version for review."""
        try:
            with self._get_connection() as conn:
                conn.execute("""
                    INSERT INTO review_requests (request_id, skill_id, version, submitter, status, comments_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (request_id, skill_id, version, submitter, "PENDING_REVIEW", "[]"))
                conn.commit()
        except sqlite3.IntegrityError:
            raise ApprovalWorkflowError(f"Request {request_id} already exists.")
            
        return self.get_request(request_id)

    def add_comment(self, request_id: str, author: str, comment: str) -> None:
        """Adds a review comment to the request."""
        req = self.get_request(request_id)
        
        new_comment = ReviewComment(
            author=author,
            comment=comment,
            timestamp=datetime.utcnow().isoformat()
        )
        req.comments.append(new_comment)
        
        comments_json = json.dumps([c.__dict__ for c in req.comments], sort_keys=True)
        
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE review_requests SET comments_json = ? WHERE request_id = ?",
                (comments_json, request_id)
            )
            conn.commit()

    def approve(self, request_id: str, approver: str, comment: Optional[str] = None) -> ApprovalRequest:
        """Approves a review request. Enforces segregation of duties."""
        req = self.get_request(request_id)
        
        if req.status != "PENDING_REVIEW":
            raise ApprovalWorkflowError(f"Cannot approve request in state {req.status}")
            
        if req.submitter == approver:
            raise ApprovalWorkflowError(
                "Segregation of duties violation: Submitter cannot approve their own skill."
            )
            
        if comment:
            self.add_comment(request_id, approver, comment)
            req = self.get_request(request_id) # Reload comments
            
        resolved_at = datetime.utcnow().isoformat()
        
        with self._get_connection() as conn:
            conn.execute("""
                UPDATE review_requests 
                SET status = 'APPROVED', approver = ?, resolved_at = ?
                WHERE request_id = ?
            """, (approver, resolved_at, request_id))
            conn.commit()
            
        return self.get_request(request_id)

    def reject(self, request_id: str, reviewer: str, reason: str) -> ApprovalRequest:
        """Rejects a review request."""
        req = self.get_request(request_id)
        
        if req.status != "PENDING_REVIEW":
            raise ApprovalWorkflowError(f"Cannot reject request in state {req.status}")
            
        self.add_comment(request_id, reviewer, f"Rejected: {reason}")
        
        resolved_at = datetime.utcnow().isoformat()
        
        with self._get_connection() as conn:
            conn.execute("""
                UPDATE review_requests 
                SET status = 'REJECTED', approver = ?, resolved_at = ?
                WHERE request_id = ?
            """, (reviewer, resolved_at, request_id))
            conn.commit()
            
        return self.get_request(request_id)

    def get_request(self, request_id: str) -> ApprovalRequest:
        """Retrieves a review request by ID."""
        with self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM review_requests WHERE request_id = ?", (request_id,))
            row = cursor.fetchone()
            if not row:
                raise ApprovalWorkflowError(f"Request {request_id} not found.")
            return self._row_to_request(row)
