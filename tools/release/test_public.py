import unittest

from check_public import check_fields, check_text


class PublishPrivacyTest(unittest.TestCase):
    def test_documentation_examples(self):
        self.assertFalse(list(check_fields([{'host': 'sub.example.org', 'origin': 'https://app.test:443'}])))
        self.assertFalse(list(check_text('127.0.0.1 192.0.2.45 198.51.100.17 203.0.113.1')))

    def test_linkable_values(self):
        self.assertTrue(list(check_fields({'nested': [{'origin': 'https://example.org.untrusted.net/'}]})))
        for text in ['1.2.3.4', '?token='+'x'*43, '{"fingerprint":"'+'a'*64+'"}', r'C:\Users\dummy']:
            self.assertTrue(list(check_text(text)))
