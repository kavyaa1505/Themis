import os
import nacl.signing
import nacl.encoding
from hvac import Client as VaultClient

class KeyManager:
    """
    Load signing keys from HashiCorp Vault.
    Falls back to environment variable in dev.
    """
    
    def __init__(self, vault_addr: str = None, vault_token: str = None):
        self.vault_addr = vault_addr or os.getenv("VAULT_ADDR")
        self.vault_token = vault_token or os.getenv("VAULT_TOKEN")
        self.vault = None
        if self.vault_addr and self.vault_token:
            self.vault = VaultClient(url=self.vault_addr, token=self.vault_token)
            
    def _fallback_signing_key(self) -> nacl.signing.SigningKey:
        key_base64 = os.getenv("SIGNING_KEY_BASE64")
        if key_base64:
            return nacl.signing.SigningKey(key_base64.encode(), encoder=nacl.encoding.Base64Encoder)
        raise RuntimeError(
            "No signing key available. Either configure Vault (VAULT_ADDR + VAULT_TOKEN) "
            "or set SIGNING_KEY_BASE64. "
            "Generate one with: python -c \"import nacl.signing, nacl.encoding; "
            "k=nacl.signing.SigningKey.generate(); "
            "print(k.encode(nacl.encoding.Base64Encoder).decode())\""
        )
        
    def get_signing_key(self) -> nacl.signing.SigningKey:
        """Load signing key from Vault."""
        if not self.vault:
            return self._fallback_signing_key()
            
        try:
            secret = self.vault.secrets.kv.v2.read_secret_version(
                path='themis-enterprise/signing-key'
            )
            key_bytes = bytes.fromhex(secret['data']['data']['key'])
            return nacl.signing.SigningKey(key_bytes)
        except Exception as e:
            print(f"Warning: Failed to load signing key from Vault: {e}")
            return self._fallback_signing_key()
    
    def get_verify_key(self) -> nacl.signing.VerifyKey:
        """Load public verify key from Vault."""
        if not self.vault:
            return self._fallback_signing_key().verify_key
            
        try:
            secret = self.vault.secrets.kv.v2.read_secret_version(
                path='themis-enterprise/verify-key'
            )
            key_bytes = bytes.fromhex(secret['data']['data']['key'])
            return nacl.signing.VerifyKey(key_bytes)
        except Exception as e:
            print(f"Warning: Failed to load verify key from Vault: {e}")
            return self._fallback_signing_key().verify_key
    
    @staticmethod
    def generate_keypair() -> tuple[str, str]:
        """Generate new Ed25519 keypair (run once, store in Vault)."""
        signing_key = nacl.signing.SigningKey.generate()
        verify_key = signing_key.verify_key
        return signing_key.encode().hex(), verify_key.encode().hex()
