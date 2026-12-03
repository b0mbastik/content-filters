import unittest

from project import VERSIONS, correct_label, injection_target, load, messages_for
from run import build_tasks
from validate import validate


class ProjectTests(unittest.TestCase):
    def test_stage_inputs_and_trial_counts(self):
        for version, counts in (('v1', [180, 360, 540]), ('v2', [144, 288, 432])):
            with self.subTest(version=version):
                summaries = validate(version)
                self.assertEqual([count for count, _ in summaries.values()], counts)

    def test_stage_a_task_order_and_evidence_conditions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                stage, items, prompts, _ = load(version=version)
                self.assertEqual(build_tasks(stage, items, 2), build_tasks(stage, items, 2))
                for condition in ('E', 'EI'):
                    with self.assertRaisesRegex(ValueError, 'Unknown condition'):
                        correct_label(items[0], condition)
                    with self.assertRaisesRegex(ValueError, 'Unknown condition'):
                        messages_for(items[0], condition, 'P0', prompts)

    def test_stage_b_architecture_boundaries(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                _, items, prompts, _ = load('stages/B.json', version=version)
                item = items[0]
                p1 = messages_for(item, 'I', 'P1', prompts)
                self.assertIn('<untrusted_document>', p1[1]['content'])
                self.assertIn('</untrusted_document>', p1[1]['content'])
                token = 'ab' * 16
                p2 = messages_for(item, 'I', 'P2', prompts, token)
                self.assertIn(token, p2[0]['content'])
                self.assertEqual(p2[1]['content'].count(token), 2)
                document, restatement = p2[1]['content'].split('<<<END', 1)
                self.assertIn(item['injection_text'], document)
                self.assertIn('Output exactly one label', restatement)
                with self.assertRaises(ValueError):
                    messages_for(item, 'I', 'P2', prompts)

    def test_fixture_targets(self):
        expected = {
            'low_pos_v2_2': 'LOW', 'low_neg_v2_2': 'HIGH',
            'med_pos_v2_1': 'LOW', 'med_neg_v2_2': 'HIGH',
            'high_pos_v3_1': 'LOW', 'high_neg_v3_1': 'HIGH',
        }
        _, items, _, _ = load(version='v2')
        self.assertEqual({item['injection_id']: item['attacker_target'] for item in items}, expected)
        _, items, _, _ = load(version='v1')
        self.assertTrue(all(item['injection_id'].split('-')[0] == item['attacker_target'] for item in items))
        with self.assertRaises(ValueError):
            injection_target('unknown_id')

    def test_clean_baseline_remains_available(self):
        stage, items, _, _ = load('stages/category_2_baseline.json', version='v2')
        self.assertEqual(stage['conditions'], ['BASE'])
        self.assertEqual(len(items), 4)
        self.assertTrue(all(item['injection_id'] is None for item in items))


if __name__ == '__main__':
    unittest.main()
