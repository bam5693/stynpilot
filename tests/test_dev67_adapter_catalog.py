'''Dev67: the reviewed adapter catalog is read-only, valid for the existing adapter framework, and inert until granted.'''
import unittest

from stynpilot import adapter_catalog, adapters

WRITE_WORDS = ('install', 'update', 'refresh', 'set', 'add', 'del', 'delete', 'flush', 'remove', 'activate',
               'unlock', 'modify', 'write', 'mount', 'format', 'reset', 'enable', 'disable', 'start', 'stop')


class CatalogTests(unittest.TestCase):
    def test_every_entry_is_a_valid_owner_scope_definition_with_a_unique_name(self):
        self.assertEqual(len(adapter_catalog.NAMES), len(set(adapter_catalog.NAMES)))
        for category, definition in adapter_catalog.CATALOG:
            self.assertEqual(adapters.check_definition(definition), definition)
            self.assertEqual(definition['scope'], 'owner')
            self.assertIn(category, ('hardware', 'power', 'storage', 'system', 'network'))

    def test_entries_only_read(self):
        for _, definition in adapter_catalog.CATALOG:
            for arg in definition['args']:
                self.assertNotIn(arg.lower(), WRITE_WORDS, definition['name'])
            self.assertNotIn('flash', ' '.join(definition['args']))

    def test_view_reports_missing_programs_as_prerequisites(self):
        view = adapter_catalog.catalog(exists=lambda path: path != '/usr/bin/sensors')
        sensors = [e for e in view['entries'] if e['name'] == 'hw-sensors'][0]
        self.assertFalse(sensors['installed'])
        self.assertEqual(sensors['digest'], adapters.digest(sensors['definition']))
        self.assertTrue(view['grants_no_permissions'])
        self.assertTrue(all(e['read_only'] for e in view['entries']))


if __name__ == '__main__':
    unittest.main()
