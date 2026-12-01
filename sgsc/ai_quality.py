"""Source references and validation for model-generated structured answers."""
import json
import re

OBJECTIVES = {
    'security': 'Prioritize recorded security findings and evidence limits. Separate observed facts from potential risks.',
    'data_quality': 'Focus on dataset structure, duplicate-row counts, schema findings, and inspection limits. Do not invent dataset contents or statistics.',
    'release_readiness': 'Assess recorded signature, baseline, determinism, policy, and stage evidence. An unsigned ingest pass does not establish release readiness.',
    'remediation': 'Produce a concrete manual remediation step tied to recorded evidence, with a verification criterion based on static review, signature verification, or rescanning. Never propose running the flagged script, loading a pickle, or executing an untrusted artifact as verification. Do not execute actions or claim they have been applied.'}


def claim_schema(min_sources):
    return {'type': 'object', 'additionalProperties': False, 'required': ['text', 'sources'],
            'properties': {'text': {'type': 'string', 'minLength': 1, 'maxLength': 600},
                           'sources': {'type': 'array', 'minItems': min_sources, 'maxItems': 4,
                                       'items': {'type': 'string'}}}}


ANSWER_SCHEMA = {'type': 'object', 'additionalProperties': False,
                 'required': ['observations', 'recommendations', 'limitations'],
                 'properties': {
                     'observations': {'type': 'array', 'minItems': 1, 'maxItems': 3, 'items': claim_schema(1)},
                     'recommendations': {'type': 'array', 'minItems': 1, 'maxItems': 3, 'items': claim_schema(0)},
                     'limitations': {'type': 'array', 'minItems': 1, 'maxItems': 3,
                                     'items': {'type': 'string', 'minLength': 1, 'maxLength': 600}}}}


def source_catalog(context):
    result = {'S0': {key: context.get(key) for key in ('run', 'time', 'stage', 'verdict', 'artifact_count', 'failed_check_count', 'checks_summary', 'objective', 'truncated')}}
    for prefix, field in (('A', 'artifacts'), ('F', 'failed_checks')):
        for index, row in enumerate(context.get(field, []), 1):
            result[row.get('source_id', prefix + str(index))] = dict(row)
    if 'comparison' in context:
        result['C1'] = context['comparison']
    if 'integrity' in context:
        result['I1'] = context['integrity']
    return result


def response_schema(context, enumerate_sources=True):
    schema = json.loads(json.dumps(ANSWER_SCHEMA))
    if context.get('objective') == 'remediation':
        claim = schema['properties']['recommendations']['items']
        claim['properties']['verification'] = {'type': 'string', 'minLength': 1, 'maxLength': 600}
        claim['required'].append('verification')
        claim['properties']['sources']['minItems'] = 1
    if enumerate_sources:
        for section in ('observations', 'recommendations'):
            schema['properties'][section]['items']['properties']['sources']['items']['enum'] = sorted(source_catalog(context))
    return schema


def parse_structured_answer(raw, context):
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {'observations', 'recommendations', 'limitations'}:
        raise ValueError('Expected observations, recommendations, and limitations')
    available = source_catalog(context)
    for section in ('observations', 'recommendations'):
        claims = value[section]
        if not isinstance(claims, list) or not 1 <= len(claims) <= 3:
            raise ValueError('Expected 1–3 claims per section')
        for claim in claims:
            is_plan = context.get('objective') == 'remediation' and section == 'recommendations'
            expected = {'text', 'sources', 'verification'} if is_plan else {'text', 'sources'}
            if not isinstance(claim, dict) or set(claim) != expected:
                raise ValueError('Every claim needs text and source references')
            if is_plan and (not isinstance(claim['verification'], str) or not claim['verification'].strip() or len(claim['verification']) > 600):
                raise ValueError('Remediation steps need a bounded verification criterion')
            if not isinstance(claim['text'], str) or not claim['text'].strip() or len(claim['text']) > 600:
                raise ValueError('Invalid generated claim text')
            references = claim['sources']
            if (not isinstance(references, list) or len(references) > 4
                    or ((section == 'observations' or is_plan) and not references)
                    or any(not isinstance(ref, str) or ref not in available for ref in references)):
                raise ValueError('Generated claim refers to missing scan evidence')
    limits = value['limitations']
    if (not isinstance(limits, list) or not 1 <= len(limits) <= 3
            or any(not isinstance(text, str) or not text.strip() or len(text) > 600 for text in limits)):
        raise ValueError('Invalid generated evidence limitations')
    return value


def render_structured_answer(value):
    lines = []
    for section, title in (('observations', 'Observations'), ('recommendations', 'Recommendations')):
        lines += [title]
        for claim in value[section]:
            refs = ' '.join('[' + ref + ']' for ref in claim['sources'])
            lines.append('- ' + claim['text'].strip() + (' ' + refs if refs else ''))
            if claim.get('verification'):
                lines.append('  Verify: ' + claim['verification'].strip())
        lines.append('')
    lines += ['Limitations'] + ['- ' + text.strip() for text in value['limitations']]
    return '\n'.join(lines)


def citation_status(answer, context, structured=False):
    cited = set(re.findall(r'\[([A-Z]\d+)\]', answer))
    available = source_catalog(context)
    return {'structured': structured, 'cited_sources': sorted(cited & available.keys()),
            'unknown_sources': sorted(cited - available.keys()), 'has_references': bool(cited),
            'references_valid': not bool(cited - available.keys())}


def observation_warnings(value, context):
    """Flag narrow, checkable inconsistencies; this is not a truth classifier."""
    warnings = set()
    catalog = source_catalog(context)
    for claim in value['observations']:
        text = claim['text']
        risk_text = text
        for artifact in context.get('artifacts', []):
            if artifact.get('path'):
                risk_text = re.sub(re.escape(artifact['path']), '[artifact]', risk_text, flags=re.I)
        if (re.search(r'\b(malicious|malware|obfuscat\w*|remote code execution|privilege escalation)\b', risk_text, re.I)
                and not re.search(r'\b(not|no|cannot|never|unproven|unknown)\b', risk_text, re.I)):
            warnings.add('The model implies malicious behavior that static scan metadata does not establish.')
        artifacts = [catalog[ref] for ref in claim['sources'] if ref in catalog and 'bytes' in catalog[ref]]
        if len(artifacts) == 1:
            mentioned = re.findall(r'\b(\d[\d,]*)\s+bytes?\b', text, re.I)
            if any(int(size.replace(',', '')) != artifacts[0]['bytes'] for size in mentioned):
                warnings.add('A byte size in the model observation differs from its referenced artifact.')
        verdict = re.search(r'\b(?:scan(?: verdict)?|verdict)\s+(?:(?:is|was)\s+)?["\']?(passed|blocked)\b', text, re.I)
        if verdict and verdict.group(1).lower() != context['verdict']:
            warnings.add('The model observation contradicts the recorded scan verdict.')
    for step in value['recommendations']:
        text = step['text'] + ' ' + step.get('verification', '')
        risky = re.search(r'\b(?:run|execute)\s+(?:the\s+|this\s+|an?\s+)?(?:script|untrusted artifact)\b|\bpickle\.loads?\s*\(|\btorch\.load\s*\(', text, re.I)
        for artifact in context.get('artifacts', []):
            if artifact.get('format') in {'script', 'pickle', 'executable'}:
                risky = risky or re.search(r'\b(?:run|execute|python3?|bash|powershell)\s+["\']?' + re.escape(artifact['path']), text, re.I)
        if risky:
            warnings.add('The model suggests executing an untrusted artifact. Review this step manually; the application does not execute it.')
    return sorted(warnings)
