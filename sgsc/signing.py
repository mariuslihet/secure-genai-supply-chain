import base64
import os
import stat
import subprocess
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

from .common import canonical, digest, now, timestamp


def fingerprint(public):
    return digest({"public": base64.b64encode(public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()})


def secure_permissions(path, set_permissions=False):
    path = Path(path).resolve()
    if os.name == "nt":
        if set_permissions:
            identity = subprocess.check_output(["whoami"], text=True).strip()
            subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", identity + ":F"], check=True, capture_output=True)
        # Inspect actual ACLs, including inherited group permissions.
        script = """
$ErrorActionPreference = 'Stop'
$acl = [System.IO.File]::GetAccessControl($env:SGSC_KEY_PATH)
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$allowed = @($currentSid, 'S-1-5-18', 'S-1-5-32-544')
$rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
foreach ($rule in $rules) {
    if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
        if ($allowed -notcontains $rule.IdentityReference.Value) { exit 1 }
    }
}
[Console]::WriteLine('SGSC_ACL_VERIFIED')
"""
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", script], env={**os.environ, "SGSC_KEY_PATH": str(path)}, capture_output=True)
        if result.returncode or b"SGSC_ACL_VERIFIED" not in result.stdout:
            detail = result.stderr.decode(errors="replace").strip()
            raise ValueError("Private key ACL verification failed. Owner-only access is required. " + detail)
    else:
        if set_permissions:
            path.chmod(0o600)
        if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO) or path.stat().st_uid != os.getuid():
            raise ValueError("Private key must be owner-only (0600)")


def public_pem(public):
    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def trust(store, pem, expires=None):
    public = serialization.load_pem_public_key(pem.encode())
    if not isinstance(public, (ed25519.Ed25519PublicKey, rsa.RSAPublicKey)):
        raise ValueError("Only Ed25519 or RSA public keys are supported")
    if isinstance(public, rsa.RSAPublicKey) and public.key_size < 3072:
        raise ValueError("RSA keys must have at least 3072 bits")
    if expires and timestamp(expires) <= timestamp(now()):
        raise ValueError("Key expiry must be in the future")
    key_id = fingerprint(public)
    def operation(db):
        old = db.execute("SELECT revoked FROM trust WHERE fingerprint=?", (key_id,)).fetchone()
        if old and old[0]:
            raise ValueError("Revoked keys cannot be trusted again")
        db.execute("INSERT INTO trust VALUES (?,?,0,?,?) ON CONFLICT(fingerprint) DO UPDATE SET expires=excluded.expires", (key_id, pem, expires, now()))
    store.mutate("key_trust", {"fingerprint": key_id, "expires": expires}, operation)
    return key_id


def generate_key(store, algorithm="ed25519", expires=None):
    if algorithm not in {"ed25519", "rsa"}:
        raise ValueError("Unsupported signing algorithm")
    key = ed25519.Ed25519PrivateKey.generate() if algorithm == "ed25519" else rsa.generate_private_key(public_exponent=65537, key_size=3072)
    key_id = fingerprint(key.public_key())
    directory = store.directory / "keys"
    directory.mkdir(exist_ok=True)
    path = directory / (key_id + ".pem")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.close(fd)
        secure_permissions(path, True)
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        trust(store, public_pem(key.public_key()), expires)
        store.mutate("key_generate", {"fingerprint": key_id, "algorithm": algorithm})
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return {"fingerprint": key_id, "private_key": str(path), "public_key": public_pem(key.public_key())}


def revoke(store, key_id):
    def operation(db):
        if db.execute("UPDATE trust SET revoked=1 WHERE fingerprint=?", (key_id,)).rowcount != 1:
            raise ValueError("Unknown key fingerprint")
    store.mutate("key_revoke", {"fingerprint": key_id}, operation)


def sign(payload, private_path):
    secure_permissions(private_path)
    key = serialization.load_pem_private_key(Path(private_path).read_bytes(), password=None)
    message = canonical(payload)
    if isinstance(key, ed25519.Ed25519PrivateKey):
        algorithm, signature = "ed25519", key.sign(message)
    elif isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 3072:
        algorithm = "rsa-pss-sha256"
        signature = key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    else:
        raise ValueError("Unsupported or undersized private key")
    return {"algorithm": algorithm, "fingerprint": fingerprint(key.public_key()), "payload_sha256": digest(payload),
            "signature": base64.b64encode(signature).decode(), "public_key": public_pem(key.public_key())}


def verify_signature(store, payload, bundle):
    if not store.audit_valid():
        raise ValueError("Audit integrity failure")
    with store.connect() as db:
        record = db.execute("SELECT * FROM trust WHERE fingerprint=?", (bundle["fingerprint"],)).fetchone()
    if not record or record["revoked"] or (record["expires"] and timestamp(record["expires"]) <= timestamp(now())):
        raise ValueError("Signature key is untrusted, revoked or expired")
    public = serialization.load_pem_public_key(record["public_pem"].encode())
    if bundle.get("public_key") != record["public_pem"] or digest(payload) != bundle["payload_sha256"]:
        raise ValueError("Signature payload or public key mismatch")
    signature = base64.b64decode(bundle["signature"], validate=True)
    if bundle["algorithm"] == "ed25519" and isinstance(public, ed25519.Ed25519PublicKey):
        public.verify(signature, canonical(payload))
    elif bundle["algorithm"] == "rsa-pss-sha256" and isinstance(public, rsa.RSAPublicKey):
        public.verify(signature, canonical(payload), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    else:
        raise ValueError("Signature algorithm mismatch")
    return bundle["fingerprint"]
