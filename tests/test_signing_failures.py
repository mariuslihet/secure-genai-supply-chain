"""Real cryptographic checks and failure cleanup, beyond happy-path signing."""
import base64
import copy
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from sgsc.common import digest
from sgsc.signing import generate_key, public_pem, revoke, secure_permissions, sign, trust, verify_signature
from sgsc.store import Store


@pytest.fixture(scope='module', params=['ed25519', 'rsa'])
def signed_material(tmp_path_factory, request):
    store = Store(tmp_path_factory.mktemp('signing-' + request.param))
    key = generate_key(store, request.param)
    payload = {'artifacts': [{'path': 'weights.bin', 'sha256': 'a' * 64}], 'version': 1}
    bundle = sign(payload, key['private_key'])
    assert verify_signature(store, payload, bundle) == key['fingerprint']
    return store, payload, bundle, key


def test_changed_payload_with_recomputed_digest_still_fails_crypto(signed_material):
    store, payload, bundle, _ = signed_material
    changed = copy.deepcopy(payload)
    changed['artifacts'][0]['sha256'] = 'b' * 64
    forged = dict(bundle, payload_sha256=digest(changed))
    before = store.audit_events()['total']
    with pytest.raises(InvalidSignature):
        verify_signature(store, changed, forged)
    assert store.audit_events()['total'] == before and store.audit_valid()


@pytest.mark.parametrize('mutation', ['algorithm', 'public_key', 'signature', 'base64', 'digest'])
def test_signature_bundle_tampering_is_rejected(signed_material, mutation):
    store, payload, bundle, _ = signed_material
    changed = dict(bundle)
    if mutation == 'algorithm':
        changed['algorithm'] = 'unsupported'
    elif mutation == 'public_key':
        changed['public_key'] += 'altered'
    elif mutation == 'signature':
        raw = bytearray(base64.b64decode(changed['signature']))
        raw[len(raw) // 2] ^= 1
        changed['signature'] = base64.b64encode(raw).decode()
    elif mutation == 'base64':
        changed['signature'] = 'not-valid-base64!'
    else:
        changed['payload_sha256'] = '0' * 64
    with pytest.raises((ValueError, InvalidSignature)):
        verify_signature(store, payload, changed)
    assert verify_signature(store, payload, bundle) == bundle['fingerprint']


def test_revocation_cannot_be_undone_by_retrusting(signed_material, tmp_path):
    _, payload, bundle, key = signed_material
    store = Store(tmp_path / 'state')
    trust(store, key['public_key'])
    revoke(store, key['fingerprint'])
    before = store.audit_events()['total']
    with pytest.raises(ValueError, match='Revoked'):
        trust(store, key['public_key'])
    with pytest.raises(ValueError, match='revoked'):
        verify_signature(store, payload, bundle)
    assert store.audit_events()['total'] == before and store.audit_valid()


def test_trust_expiry_is_checked_at_verification_time(signed_material, tmp_path, monkeypatch):
    _, payload, bundle, key = signed_material
    store = Store(tmp_path / 'state')
    expires = datetime.now(timezone.utc) + timedelta(days=1)
    trust(store, key['public_key'], expires.isoformat())
    assert verify_signature(store, payload, bundle) == key['fingerprint']
    monkeypatch.setattr('sgsc.signing.now', lambda: (expires + timedelta(seconds=1)).isoformat())
    with pytest.raises(ValueError, match='expired'):
        verify_signature(store, payload, bundle)


def test_signature_verification_rejects_damaged_audit_before_crypto(signed_material, tmp_path):
    _, payload, bundle, key = signed_material
    store = Store(tmp_path / 'state')
    trust(store, key['public_key'])
    before = store.audit_events()['total']
    with store.log.open('ab') as stream:
        stream.write(b'damaged audit mirror')
    with pytest.raises(ValueError, match='Audit integrity failure'):
        verify_signature(store, payload, bundle)
    assert store.audit_events()['total'] == before


@pytest.mark.parametrize('kind', ['weak-rsa', 'ec'])
def test_unsupported_public_and_private_keys_are_rejected(tmp_path, kind):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if kind == 'weak-rsa' else ec.generate_private_key(ec.SECP256R1())
    store = Store(tmp_path / 'state')
    with pytest.raises(ValueError):
        trust(store, public_pem(key.public_key()))
    private = tmp_path / 'private.pem'
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    secure_permissions(private, True)
    with pytest.raises(ValueError, match='Unsupported or undersized'):
        sign({'test': 'payload'}, private)
    assert store.trusted_keys() == [] and store.audit_events()['total'] == 0


@pytest.mark.parametrize('stage', ['secure_permissions', 'trust'])
def test_key_generation_failure_removes_private_key(tmp_path, monkeypatch, stage):
    store = Store(tmp_path / 'state')
    def fail(*args, **kwargs):
        raise ValueError('Injected ' + stage + ' failure')
    monkeypatch.setattr('sgsc.signing.' + stage, fail)
    with pytest.raises(ValueError, match='Injected'):
        generate_key(store)
    assert list((store.directory / 'keys').glob('*.pem')) == []
    assert store.trusted_keys() == [] and store.audit_events()['total'] == 0 and store.audit_valid()


def test_invalid_algorithm_expiry_and_unknown_revocation_are_atomic(signed_material, tmp_path):
    _, _, _, key = signed_material
    store = Store(tmp_path / 'state')
    with pytest.raises(ValueError, match='Unsupported'):
        generate_key(store, 'unknown')
    with pytest.raises(ValueError, match='future'):
        trust(store, key['public_key'], '2000-01-01T00:00:00Z')
    with pytest.raises(ValueError, match='Unknown'):
        revoke(store, 'f' * 64)
    assert store.audit_events()['total'] == 0 and store.trusted_keys() == []


@pytest.mark.skipif(os.name != 'nt', reason='Windows ACL contract')
def test_windows_acl_requires_explicit_verification_marker(tmp_path, monkeypatch):
    key = tmp_path / 'key.pem'
    key.write_bytes(b'not loaded by this ACL test')
    monkeypatch.setattr('sgsc.signing.subprocess.run', lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=b'', stderr=b'No verification marker'))
    with pytest.raises(ValueError, match='ACL verification failed'):
        secure_permissions(key)


@pytest.mark.skipif(os.name == 'nt', reason='POSIX permission and ownership contract')
def test_posix_permissions_and_owner_checks(tmp_path, monkeypatch):
    key = tmp_path / 'private.pem'
    key.write_bytes(b'permission test only')
    key.chmod(0o644)
    with pytest.raises(ValueError, match='owner-only'):
        secure_permissions(key)
    secure_permissions(key, True)
    assert key.stat().st_mode & 0o777 == 0o600
    current_uid = os.getuid()
    monkeypatch.setattr('sgsc.signing.os.getuid', lambda: current_uid + 1)
    with pytest.raises(ValueError, match='owner-only'):
        secure_permissions(key)
