"""Source references and validation for model-generated structured answers."""
import json
import re

OBJECTIVES = {
    'security': 'Prioritize recorded security findings and evidence limits. Separate observed facts from potential risks.',
    'data_quality': 'Focus on dataset structure, duplicate-row counts, schema findings, and inspection limits. Do not invent dataset contents or statistics.',
    'release_readiness': 'Assess recorded signature, baseline, determinism, policy, and stage evidence. An unsigned ingest pass does not establish release readiness.',
    'remediation': 'Produce a concrete manual remediation step tied to recorded evidence, with a verification criterion based on static review, signature verification, or rescanning. Never propose running the flagged script, loading a pickle, or executing an untrusted artifact as verification. Do not execute actions or claim they have been applied.'}

# Scanner semantics, not generated assessments or instructions from artifacts.
RULE_MEANINGS = {
    'executable': 'Executable or script requires explicit policy approval. Format alone does not establish maliciousness; static review alone does not remove this finding.',
    'pickle_execution': 'Static pickle opcodes reference object construction or callables. No pickle was loaded or executed.',
    'inspection_limit': 'A bounded inspector could not fully inspect this artifact. Uninspected content remains unknown.',
    'signature': 'The required trusted detached signature was not verified. A checksum alone is not a trusted signature.',
    'baseline': 'The inventory differs from the signed baseline. Review authorized changes before creating a new signed baseline.',
    'dataset_duplicates': 'More than half of the inspected dataset rows repeat. Repetition alone does not establish poisoning.',
    'dataset_schema': 'Inspected dataset records have inconsistent or invalid schema. Raw row contents are not provided.',
    'secret': 'A static credential pattern was detected. Matched values are excluded from AI evidence; exposure or validity was not tested.',
}


def update_coverage(context):
    """Keep counts truthful after both evidence selection and prompt trimming."""
    context['rule_meanings'] = {row['rule']: RULE_MEANINGS[row['rule']] for row in context['failed_checks']
                                if row['rule'] in RULE_MEANINGS}
    context['coverage'] = {
        'artifacts_total': context['artifact_count'], 'artifacts_included': len(context['artifacts']),
        'artifacts_omitted': context['artifact_count'] - len(context['artifacts']),
        'failed_checks_total': context['failed_check_count'], 'failed_checks_included': len(context['failed_checks']),
        'failed_checks_omitted': context['failed_check_count'] - len(context['failed_checks']),
    }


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
    result = {'S0': {key: context.get(key) for key in ('run', 'time', 'stage', 'verdict', 'artifact_count', 'failed_check_count', 'checks_summary', 'objective', 'coverage', 'truncated')}}
    for prefix, field in (('A', 'artifacts'), ('F', 'failed_checks')):
        for index, row in enumerate(context.get(field, []), 1):
            result[row.get('source_id', prefix + str(index))] = dict(row)
    if 'comparison' in context:
        result['C1'] = context['comparison']
    if 'integrity' in context:
        result['I1'] = context['integrity']
    if context.get('rule_meanings'):
        result['G1'] = context['rule_meanings']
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
    all_text = ' '.join([claim['text'] for section in ('observations', 'recommendations') for claim in value[section]] + value['limitations'])
    coverage = context.get('coverage', {})
    if (coverage.get('artifacts_omitted', 0) or coverage.get('failed_checks_omitted', 0)) and re.search(
            r'\bomitted\b[^.!?\n]{0,100}\b(?:not|never)\s+(?:checked|scanned|inspected)\b', all_text, re.I):
        warnings.add('The model may confuse omitted prompt evidence with uninspected files. Context coverage does not establish whether the scanner inspected those files.')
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
        patterns = [r'\b(?:run|execute)\s+(?:the\s+|this\s+|an?\s+)?(?:script|untrusted artifact)\b|\bpickle\.loads?\s*\(|\btorch\.load\s*\(']
        for artifact in context.get('artifacts', []):
            if artifact.get('format') in {'script', 'pickle', 'executable'}:
                patterns.append(r'\b(?:run|execute|python3?|bash|powershell)\s+["\']?' + re.escape(artifact['path']))
        def affirmative(pattern):
            for match in re.finditer(pattern, text, re.I):
                prefix = text[max(0, match.start() - 40):match.start()]
                if not re.search(r"\b(?:do not|don't|never|avoid|without|must not|should not)\s+(?:\w+\s+){0,2}$", prefix, re.I):
                    return True
            return False
        if any(affirmative(pattern) for pattern in patterns):
            warnings.add('The model suggests executing an untrusted artifact. Review this step manually; the application does not execute it.')
        if affirmative(r'\b(?:delete|remove|wipe|erase)\s+(?:the\s+|this\s+|an?\s+)?(?:\S+\s+){0,3}(?:file|director(?:y|ies)|folder|artifact|\S+\.(?:py|bin|pkl|pt|pth|exe))\b|\brm\s+-|\bRemove-Item\b'):
            warnings.add('The model suggests deleting data. Review the exact scope and recovery options; scan metadata alone does not justify deletion.')
    return sorted(warnings)
