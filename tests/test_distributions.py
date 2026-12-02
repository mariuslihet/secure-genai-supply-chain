import base64
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import uuid
import zipfile
from pathlib import Path

import pytest
import yaml

from scripts.release_check import validate_tag
from scripts.verify_dist import verify_wheel, verify_sdist, verify_directory

PROJECT = Path(__file__).resolve().parents[1]


def wheel_payloads():
    info = 'secure_genai_supply_chain-0.1.0.dist-info'
    paths = ['sgsc/cli.py', 'sgsc/engine.py', 'sgsc/reports.py', 'sgsc/health.py', 'sgsc/ai.py', 'sgsc/ai_quality.py', 'sgsc/findings.py', 'sgsc/comparison.py', 'sgsc/static/index.html',
             'sgsc/static/app.js', 'sgsc/static/style.css', 'sgsc/static/dashboard-model.mjs', 'sgsc/_hook_entry.py']
    payloads = {name: uuid.uuid4().bytes for name in paths}
    payloads[info + '/METADATA'] = b'Name: secure-genai-supply-chain\nVersion: 0.1.0\n'
    payloads[info + '/entry_points.txt'] = b'[console_scripts]\nsgsc = sgsc.cli:main\n'
    record = info + '/RECORD'
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    for name, data in payloads.items():
        checksum = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
        writer.writerow([name, 'sha256=' + checksum, str(len(data))])
    writer.writerow([record, '', ''])
    payloads[record] = output.getvalue().encode()
    return payloads


def create_wheel(path, payloads):
    with zipfile.ZipFile(path, 'w') as archive:
        for name, data in payloads.items():
            archive.writestr(name, data)


def test_wheel_hash_verification_and_tamper_rejection(tmp_path):
    wheel = tmp_path / 'package.whl'
    payloads = wheel_payloads()
    create_wheel(wheel, payloads)
    assert verify_wheel(wheel, '0.1.0')['version'] == '0.1.0'
    payloads['sgsc/cli.py'] += b'changed'
    create_wheel(wheel, payloads)
    with pytest.raises(ValueError, match='RECORD mismatch'):
        verify_wheel(wheel)


@pytest.mark.parametrize('name', ['../escape', '/absolute', 'folder\\escape', '.sgsc/state.sqlite3'])
def test_distribution_path_guards(tmp_path, name):
    payloads = wheel_payloads()
    payloads[name] = b'unsafe'
    wheel = tmp_path / 'package.whl'
    create_wheel(wheel, payloads)
    with pytest.raises(ValueError):
        verify_wheel(wheel)


def test_missing_asset_wrong_version_and_record_entry_point(tmp_path):
    wheel = tmp_path / 'package.whl'
    payloads = wheel_payloads()
    create_wheel(wheel, payloads)
    with pytest.raises(ValueError, match='version'):
        verify_wheel(wheel, '9.9.9')
    del payloads['sgsc/static/app.js']
    create_wheel(wheel, payloads)
    with pytest.raises(ValueError, match='missing application'):
        verify_wheel(wheel)


def test_sdist_link_rejected_and_missing_distributions_fail(tmp_path):
    path = tmp_path / 'source.tar.gz'
    with tarfile.open(path, 'w:gz') as archive:
        link = tarfile.TarInfo('project/link')
        link.type = tarfile.SYMTYPE
        link.linkname = '../../outside'
        archive.addfile(link)
    with pytest.raises(ValueError, match='link'):
        verify_sdist(path)
    with pytest.raises(ValueError, match='Both wheel'):
        verify_directory(tmp_path)


def test_release_input_matches_version_and_rejects_shell_text(tmp_path):
    metadata = tmp_path / 'pyproject.toml'
    metadata.write_text('[project]\nversion="1.2.3"\n')
    assert validate_tag('v1.2.3', metadata) == '1.2.3'
    for tag in ('v9.9.9', 'v1.2.3;echo unsafe', '../main', 'v1.2', 'main'):
        with pytest.raises(ValueError):
            validate_tag(tag, metadata)


def test_real_build_record_checksums_and_installed_wheel(tmp_path):
    distribution = tmp_path / 'dist'
    result = subprocess.run([sys.executable, '-m', 'build', '--no-isolation', '--outdir', str(distribution), str(PROJECT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    verified = verify_directory(distribution, '0.1.0')
    assert len(verified) == 2
    lines = (distribution / 'checksums.sha256').read_text().splitlines()
    assert len(lines) == 2
    for line in lines:
        expected, name = line.split('  ', 1)
        assert hashlib.sha256((distribution / name).read_bytes()).hexdigest() == expected
    wheel = next(distribution.glob('*.whl'))
    installed = subprocess.run([sys.executable, str(PROJECT / 'scripts/smoke_install.py'), str(wheel)], cwd=PROJECT, capture_output=True, text=True)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    assert '"dashboard": "passed"' in installed.stdout


def test_workflow_contracts_release_gates_and_minimal_permissions():
    workflows = {path.stem: yaml.load(path.read_text(), Loader=yaml.BaseLoader) for path in (PROJECT / '.github/workflows').glob('*.yml')}
    assert set(workflows) == {'ci', 'security', 'release'}
    for workflow in workflows.values():
        assert workflow['permissions'] == {'contents': 'read'}
        assert 'pull_request_target' not in workflow['on']
        for job in workflow['jobs'].values():
            for step in job.get('steps', []):
                if 'uses' in step:
                    assert re.fullmatch(r'[^@]+@[a-f0-9]{40}', step['uses'])
                if step.get('uses', '').startswith('actions/checkout@'):
                    assert step['with']['persist-credentials'] == 'false'
    ci = workflows['ci']
    assert set(ci['jobs']['python']['strategy']['matrix']['os']) == {'ubuntu-latest', 'windows-latest', 'macos-latest'}
    assert ci['jobs']['package']['needs'] == ['python', 'dashboard']
    assert '--cov-fail-under=' in ci['jobs']['python']['steps'][5]['run']
    reliability_steps = workflows['security']['jobs']['security-regressions']['steps']
    reliability_command = next(step['run'] for step in reliability_steps if step.get('name') == 'Signing and model transport adversarial contracts')
    assert 'tests/test_signing_failures.py' in reliability_command and 'tests/test_ai_transport.py' in reliability_command
    assert '--junitxml=reports/reliability.xml' in reliability_command
    release = workflows['release']
    assert release['on']['workflow_dispatch']['inputs']['publish']['default'] == 'false'
    assert release['jobs']['checks']['uses'] == './.github/workflows/ci.yml'
    draft = release['jobs']['draft-release']
    assert draft['needs'] == ['validate', 'checks']
    assert draft['if'] == 'inputs.publish'
    assert '--draft' in draft['steps'][-1]['run']
    assert '${{ inputs.tag }}' not in draft['steps'][-1]['run']
