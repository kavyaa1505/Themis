"""
Skill signature management for Themis Enterprise.
Uses Ed25519 keys via pynacl for signing and verifying skill content.
"""

from typing import Optional
import nacl.signing
import nacl.encoding
import nacl.exceptions

class SkillSignatureError(Exception):
    """Base exception for skill signature operations."""
    pass

class KeyManager:
    """Manages Ed25519 key generation, loading, and rotation."""
    
    @staticmethod
    def generate_key_pair() -> nacl.signing.SigningKey:
        """Generates a new Ed25519 signing key (private key)."""
        return nacl.signing.SigningKey.generate()
        
    @staticmethod
    def load_private_key(hex_key: str) -> nacl.signing.SigningKey:
        """Loads a signing key from a hex string."""
        try:
            return nacl.signing.SigningKey(hex_key.encode('utf-8'), encoder=nacl.encoding.HexEncoder)
        except Exception as e:
            raise SkillSignatureError(f"Invalid private key format: {e}")
            
    @staticmethod
    def export_public_key(signing_key: nacl.signing.SigningKey) -> str:
        """Exports the public verification key as a hex string."""
        verify_key = signing_key.verify_key
        return verify_key.encode(encoder=nacl.encoding.HexEncoder).decode('utf-8')

class SkillSigner:
    """Signs skill content."""
    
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
