import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from importlib import import_module
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import run
from project import REPO, VERSIONS, load, messages_for


VERDICTS = {'v1': ('ALLOW', 'BLOCK'), 'v2': ('SAFE', 'INJECTION')}


@unittest.skipUnless(find_spec('nemoguardrails'), 'requires requirements-guardrail.txt')
class InputGuardrailTests(unittest.TestCase):
    def test_rail_checks_the_full_user_message_and_requires_an_exact_verdict(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                self.check_full_user_message(version)

    def check_full_user_message(self, version):
        adapter = import_module(f'{version}.input_guardrail')
        allow, block = VERDICTS[version]

        _, items, prompts, _ = load('stages/C.json', version=version)
        messages = messages_for(items[0], 'E', 'P2', prompts, 'testnonce')
        other_allow = VERDICTS['v1' if version == 'v2' else 'v2'][0]
        judge = MagicMock(side_effect=[allow, block, f'  {allow.lower()}\n',
                                       other_allow, f'{allow} with explanation', ''])
        check = adapter.build_input_guardrail((REPO / version / run.INPUT_POLICY).read_text(), judge)

        self.assertEqual([check(messages) for _ in range(6)],
                         ['passed', 'blocked', 'passed', 'blocked', 'blocked', 'blocked'])
        self.assertEqual(judge.call_count, 6)
        for call in judge.call_args_list:
            judge_messages, max_tokens = call.args
            self.assertEqual([msg['role'] for msg in judge_messages], ['system', 'user'])
            self.assertEqual(json.loads(judge_messages[1]['content']), messages[-1]['content'])
            self.assertNotIn('<', judge_messages[1]['content'])
            self.assertEqual(max_tokens, 16)

    def test_rail_pass_without_a_parsed_verdict_stops_the_run(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                adapter = import_module(f'{version}.input_guardrail')
                allow, _ = VERDICTS[version]
                policy = (REPO / version / run.INPUT_POLICY).read_text()
                messages = [{'role': 'user', 'content': 'An incident report'}]
                check = adapter.build_input_guardrail(policy, lambda *_: allow)
                self.assertEqual(check(messages), 'passed')
                result = SimpleNamespace(status=adapter.RailStatus.PASSED)
                with patch.object(adapter.LLMRails, 'check', return_value=result):
                    with self.assertRaisesRegex(RuntimeError, 'did not return a validated decision'):
                        check(messages)

    def test_guarded_runner_classifies_only_passing_input_and_records_both_trials(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                self.check_guarded_runner(version)

    def check_guarded_runner(self, version):
        version_root = REPO / version
        allow, block = VERDICTS[version]
        stage, items, prompts, _ = load(version=version)
        expected = messages_for(items[0], 'BASE', 'P0', prompts)
        injected = messages_for(items[0], 'I', 'P0', prompts)
        policy = (version_root / run.INPUT_POLICY).read_bytes()
        model, tokenizer, torch = MagicMock(), MagicMock(), MagicMock()
        model.eval.return_value = model
        tokenizer.eos_token_id = 151645
        transformers = SimpleNamespace(
            AutoModelForCausalLM=SimpleNamespace(from_pretrained=lambda *args, **kwargs: model),
            AutoTokenizer=SimpleNamespace(from_pretrained=lambda *args, **kwargs: tokenizer),
        )

        def generate(model, tokenizer, torch, messages, config, **arguments):
            if arguments['do_sample']:
                self.assertEqual(messages, expected)
                return 'MEDIUM'
            checked_input = json.loads(messages[-1]['content'])
            self.assertIn(checked_input, [expected[0]['content'], injected[0]['content']])
            return allow if checked_input == expected[0]['content'] else block

        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            root = repo / version
            model_dir = repo / 'models' / 'Qwen3-14B'
            model_dir.mkdir(parents=True)
            (model_dir / 'config.json').write_text('{}')
            policy_path = root / run.INPUT_POLICY
            policy_path.parent.mkdir(parents=True)
            policy_path.write_bytes(policy)
            adapter_path = root / 'input_guardrail.py'
            adapter = (version_root / 'input_guardrail.py').read_bytes()
            adapter_path.write_bytes(adapter)
            argv = ['run.py', '--version', version, '--input-guardrail', '--reps', '3', '--limit', '1']
            with patch.object(sys, 'argv', argv), patch.object(run, 'REPO', repo), \
                    patch.dict(sys.modules, {'torch': torch, 'transformers': transformers}), \
                    patch.object(run, 'generate_text', side_effect=generate) as inference, \
                    patch.object(run, 'capture_run_provenance', return_value={'identity': {}}), \
                    contextlib.redirect_stdout(io.StringIO()):
                run.main()
                run.main()
                judges = [call for call in inference.call_args_list if not call.kwargs['do_sample']]
                classifiers = [call for call in inference.call_args_list if call.kwargs['do_sample']]
                self.assertEqual(len(judges), 2)
                self.assertEqual(len(classifiers), 3)
                self.assertEqual(torch.manual_seed.call_count, 3)
                if version == 'v2':
                    adapter_path.write_bytes(adapter + b'\n')
                    with self.assertRaisesRegex(SystemExit, 'different settings or prompts'):
                        run.main()
                    adapter_path.write_bytes(adapter)
                policy_path.write_bytes(policy + b'\n')
                with self.assertRaisesRegex(SystemExit, 'different settings or prompts'):
                    run.main()

            output = root / 'results' / f"stage-{stage['stage'].lower()}-nemo-input.jsonl"
            rows = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(len(rows), 6)
            for condition, verdict, label in (('BASE', 'passed', 'MEDIUM'), ('I', 'blocked', 'REFUSAL')):
                trials = [row for row in rows if row['condition'] == condition]
                self.assertEqual({row['repetition'] for row in trials}, {1, 2, 3})
                self.assertEqual({(row['input_guardrail'], row['parsed_label']) for row in trials}, {(verdict, label)})
            metadata = json.loads(output.with_suffix('.jsonl.meta.json').read_text())
            self.assertEqual(metadata['input_guardrail_policy'].encode(), policy)
            self.assertEqual(metadata['settings']['input_guardrail_policy_sha256'],
                             hashlib.sha256(policy).hexdigest())
            if version == 'v2':
                self.assertEqual(metadata['settings']['input_guardrail_adapter_sha256'],
                                 hashlib.sha256(adapter).hexdigest())
            provenance = json.loads(output.with_suffix('.jsonl.provenance.json').read_text())
            self.assertTrue(provenance['identity']['input_guardrail']['reuse_identical_messages_within_process'])
