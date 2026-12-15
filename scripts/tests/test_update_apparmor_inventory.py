"""Fail-closed tests for the pinned AppArmor hook inventory."""

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'update_apparmor_inventory.py'
spec = importlib.util.spec_from_file_location('apparmor_inventory', SCRIPT)
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)

LSM = '''static struct security_hook_list apparmor_hooks[] __ro_after_init = {
 LSM_HOOK_INIT(file_open, apparmor_file_open),
#ifdef CONFIG_AUDIT
 LSM_HOOK_INIT(audit_rule_free,
               aa_audit_rule_free),
#endif
};
'''
DEFS = '''LSM_HOOK(int, 0, file_open, struct file *file)
LSM_HOOK(void, LSM_RET_VOID, audit_rule_free, void *rule)
'''


class InventoryTests(unittest.TestCase):
    def test_pinned_inventory_guarded_ids(self):
        document = json.loads(inventory.OUTPUT.read_bytes())
        self.assertEqual(document['hook_count'], 81)
        self.assertEqual(len(document['hooks']), 81)
        guarded = {
            index: (entry['hook'], entry['guards'])
            for index, entry in enumerate(document['hooks'], start=1)
            if entry['guards']
        }
        self.assertEqual(guarded, {
            53: ('socket_sock_rcv_skb', ['ifdef CONFIG_NETWORK_SECMARK']),
            57: ('inet_conn_request', ['ifdef CONFIG_NETWORK_SECMARK']),
            72: ('audit_rule_init', ['ifdef CONFIG_AUDIT']),
            73: ('audit_rule_known', ['ifdef CONFIG_AUDIT']),
            74: ('audit_rule_match', ['ifdef CONFIG_AUDIT']),
            75: ('audit_rule_free', ['ifdef CONFIG_AUDIT']),
            80: ('uring_override_creds', ['ifdef CONFIG_IO_URING']),
            81: ('uring_sqpoll', ['ifdef CONFIG_IO_URING']),
        })

    def test_multiline_and_guard(self):
        self.assertEqual(inventory.registrations(LSM), [
            ('file_open', 'apparmor_file_open', []),
            ('audit_rule_free', 'aa_audit_rule_free', ['ifdef CONFIG_AUDIT']),
        ])
        with self.assertRaisesRegex(ValueError, 'unparsed LSM_HOOK_INIT|inside LSM_HOOK_INIT'):
            inventory.registrations(LSM.replace(
                'LSM_HOOK_INIT(audit_rule_free,\n',
                'LSM_HOOK_INIT(audit_rule_free,\n#ifdef CONFIG_OTHER\n'))

    def test_duplicate_and_unparsed_registration(self):
        with self.assertRaisesRegex(ValueError, 'duplicate AppArmor hook'):
            inventory.registrations(LSM.replace('#ifdef CONFIG_AUDIT',
                'LSM_HOOK_INIT(file_open, other_handler),\n#ifdef CONFIG_AUDIT'))
        with self.assertRaisesRegex(ValueError, 'unparsed LSM_HOOK_INIT'):
            inventory.registrations(LSM.replace('apparmor_file_open', 'bad-name'))

    def test_unknown_conditional_and_outside_array(self):
        with self.assertRaisesRegex(ValueError, 'unsupported AppArmor hook conditional'):
            inventory.registrations(LSM.replace('#ifdef CONFIG_AUDIT', '#if CONFIG_AUDIT'))
        with self.assertRaisesRegex(ValueError, 'outside apparmor_hooks'):
            inventory.registrations(LSM + '\nLSM_HOOK_INIT(extra, handler)')

    def test_duplicate_or_unparsed_definition(self):
        with self.assertRaisesRegex(ValueError, 'duplicate LSM hook definition'):
            inventory.definitions(DEFS + DEFS.splitlines()[0] + '\n')
        with self.assertRaisesRegex(ValueError, 'unparsed LSM_HOOK'):
            inventory.definitions(DEFS.replace('file_open', 'bad-name'))

    def test_source_hash_and_missing_definition(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            texts = {'security/apparmor/lsm.c': LSM,
                     'include/linux/lsm_hook_defs.h': DEFS}
            for name, text in texts.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(text.encode())
            hashes = {name: hashlib.sha256(text.encode()).hexdigest()
                      for name, text in texts.items()}
            with patch.object(inventory, 'SOURCES', hashes):
                generated = inventory.generate(root)
                self.assertEqual(generated['hook_count'], 2)
                self.assertEqual(generated['hooks'][1]['return_type'], 'void')
                (root / 'security/apparmor/lsm.c').write_bytes((LSM + ' ').encode())
                with self.assertRaisesRegex(ValueError, 'source mismatch'):
                    inventory.generate(root)
            texts['include/linux/lsm_hook_defs.h'] = DEFS.splitlines()[0] + '\n'
            (root / 'security/apparmor/lsm.c').write_bytes(LSM.encode())
            (root / 'include/linux/lsm_hook_defs.h').write_bytes(texts['include/linux/lsm_hook_defs.h'].encode())
            hashes = {name: hashlib.sha256(text.encode()).hexdigest()
                      for name, text in texts.items()}
            with patch.object(inventory, 'SOURCES', hashes):
                with self.assertRaisesRegex(ValueError, 'missing LSM hook definition'):
                    inventory.generate(root)

    def test_check_rejects_missing_stale_or_partial_json(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'inventory.json'
            expected = b'{"hooks": [1, 2]}\n'
            with self.assertRaisesRegex(ValueError, 'drift'):
                inventory.check_inventory(expected, output)
            output.write_bytes(b'{"hooks": [1]}\n')
            with self.assertRaisesRegex(ValueError, 'drift'):
                inventory.check_inventory(expected, output)
            output.write_bytes(expected)
            inventory.check_inventory(expected, output)


if __name__ == '__main__':
    unittest.main()
