"""
Skill signature management for Themis Enterprise.
Uses Ed25519 keys via pynacl for signing and verifying skill content.

Key loading is handled by `themis_enterprise.crypto.key_manager.KeyManager`,
which integrates with HashiCorp Vault and SIGNING_KEY_BASE64 env fallback.
"""

from typing import Optional
import nacl.signing
import nacl.encoding
import nacl.exceptions

class SkillSignatureError(Exception):
    """Base exception for skill signature operations."""
    pass

class SkillSigner:
    """Signs skill content using an Ed25519 signing key."""

    def __init__(self, signing_key: nacl.signing.SigningKey):
        self.signing_key = signing_key

    def sign(self, content_hash: str) -> str:
        """Signs the content hash and returns the signature as a hex string."""
        try:
            signed = self.signing_key.sign(content_hash.encode('utf-8'))
            return signed.signature.hex()
        except Exception as e:
            raise SkillSignatureError(f"Failed to sign content: {e}")

class SkillVerifier:
    """Verifies skill content signatures."""

    def __init__(self, public_key_hex: str):
        try:
            self.verify_key = nacl.signing.VerifyKey(
                public_key_hex.encode('utf-8'),
                encoder=nacl.encoding.HexEncoder
            )
        except Exception as e:
            raise SkillSignatureError(f"Invalid public key: {e}")

    def verify(self, content_hash: str, signature_hex: str) -> bool:
        """Verifies that the signature is valid for the given content hash."""
        try:
            self.verify_key.verify(
                content_hash.encode('utf-8'),
                bytes.fromhex(signature_hex)
            )
            return True
        except nacl.exceptions.BadSignatureError:
            return False
        except Exception as e:
            raise SkillSignatureError(f"Verification failed: {e}")

