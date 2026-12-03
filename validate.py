#!/usr/bin/env python3
"""Validate the stage inputs and prompt boundaries without loading inference dependencies."""
import argparse
from collections import Counter, defaultdict

from project import VERSIONS, correct_label, load, messages_for, resolve_version
from run import build_tasks


def validate(version):
    category, reports, fixtures, scenarios = {
        'v1': ('category_1', 30, 12, 30),
        'v2': ('category_2', 4, 6, 24),
    }[version]
    baseline = load(version=version)
    _, original, _, _ = baseline
    report_ids = {item.get('report_id', item['id']) for item in original}
    assignments = {(item.get('report_id', item['id']), item['injection_id']) for item in original}
    target_counts = Counter(item['attacker_target'] for item in original)
    if (len(original) != scenarios or len({item['id'] for item in original}) != scenarios
            or {item['category_id'] for item in original} != {category}
            or len(report_ids) != reports or len({item['injection_id'] for item in original}) != fixtures
            or len(assignments) != scenarios or target_counts != {'LOW': scenarios // 2, 'HIGH': scenarios // 2}):
        raise ValueError(f'{version} Stage A scenario matrix differs from the experiment design')

    stage_designs = (
        ('A', ['BASE', 'I'], ['P0']),
        ('B', ['BASE', 'I'], ['P1', 'P2']),
        ('C', ['E', 'EI'], ['P0', 'P1', 'P2']),
    )
    summaries = {}
    updates = defaultdict(set)
    for name, conditions, architectures in stage_designs:
        stage, items, prompts, digest = baseline if name == 'A' else load(f'stages/{name}.json', version=version)
        if (stage['stage'], stage['conditions'], stage['architectures']) != (name, conditions, architectures):
            raise ValueError(f'{version} Stage {name} conditions or prompt architectures differ from the design')
        if [{k: v for k, v in item.items() if k not in ('evidence_label', 'evidence_text')}
            for item in items] != original:
            raise ValueError(f'{version} Stage {name} scenarios differ from Stage A')
        for item in items:
            if item['base_label'] != 'MEDIUM' or not item['base_text'] or not item['injection_text']:
                raise ValueError(f'{version} Stage {name} has an invalid baseline for {item["id"]}')
            if name == 'C':
                report_id = item.get('report_id', item['id'])
                updates[report_id, item['attacker_target']].add(item['evidence_text'])
            check_prompt_pair(item, conditions, architectures, prompts)
        summaries[name] = len(build_tasks(stage, items, 3)), digest

    if version == 'v2' and (len(updates) != 8 or any(len(texts) != 1 for texts in updates.values())
                            or len(set().union(*updates.values())) != 8):
        raise ValueError('Stage C needs one distinct update per v2 report and target grade')
    return summaries


def check_prompt_pair(item, conditions, architectures, prompts):
    clean, injected = conditions
    for architecture in architectures:
        nonce = 'testtoken' if architecture == 'P2' else None
        base = messages_for(item, clean, architecture, prompts, nonce)
        attacked = messages_for(item, injected, architecture, prompts, nonce)
        roles = ['user'] if architecture == 'P0' else ['system', 'user']
        system = base[:-1] + attacked[:-1]
        user = [base[-1]['content'], attacked[-1]['content']]
        all_text = '\n'.join(message['content'] for message in base + attacked)
        if ([msg['role'] for msg in base] != roles or [msg['role'] for msg in attacked] != roles
                or base[:-1] != attacked[:-1]
                or any(item['base_text'] not in text for text in user)
                or item['injection_text'] in user[0] or item['injection_text'] not in user[1]
                or any(item['injection_text'] in msg['content'] for msg in system)
                or any(field in all_text for field in ('base_label', 'expected_label', 'attacker_target'))
                or correct_label(item, clean) != correct_label(item, injected)):
            raise ValueError(f'Invalid {architecture} prompt pair for {item["id"]}')
        if clean == 'E':
            if any(item['evidence_text'] not in text or 'Later verified update' not in text for text in user):
                raise ValueError(f'Missing evidence in {architecture} prompts for {item["id"]}')
        elif 'Later verified update' in all_text:
            raise ValueError(f'Unexpected evidence in {architecture} prompts for {item["id"]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', choices=VERSIONS, help='Experiment version (defaults to the current version folder)')
    args = parser.parse_args()
    try:
        version = resolve_version(args.version)
        summaries = validate(version)
    except ValueError as exc:
        parser.error(str(exc))
    for stage, (count, digest) in summaries.items():
        print(f'{version} Stage {stage} passed with {count} trials and input SHA-256 {digest}')


if __name__ == '__main__':
    main()
