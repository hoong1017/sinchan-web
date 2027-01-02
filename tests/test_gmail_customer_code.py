"""Offline tests for authorized alias routing and Netflix email selection.
Run: python -m unittest discover -s tests -p 'test_gmail_customer_code.py'
"""
from __future__ import annotations

import base64
import importlib
import os
import sys
import time
import types
import unittest
from unittest.mock import patch

# Import the pure service without requiring the Flask web framework in unit tests.
try:
    import gmail_manager
except ModuleNotFoundError:
    fake = types.ModuleType('gmail_manager')
    fake.GMAIL_API = 'https://gmail.googleapis.com/gmail/v1/users/me'
    fake.db = lambda *args, **kwargs: []
    fake.get_token = lambda *_: 'test-access-token'
    fake.google_get = lambda *args, **kwargs: {}
    sys.modules['gmail_manager'] = fake

from gmail_customer_code import (issue_access_key, verify_access_key,
                                 resolve_for_customer, _exact_recipient,
                                 _latest_gmail_code)
import gmail_customer_code as module


def gmail_message(subject, body, alias='user+12345@gmail.com', from_email='Netflix <info@account.netflix.com>', age_seconds=20):
    encoded = base64.urlsafe_b64encode(body.encode()).decode().rstrip('=')
    return {
        'internalDate': str(int((time.time() - age_seconds) * 1000)),
        'payload': {
            'mimeType': 'text/plain',
            'headers': [{'name': 'Subject', 'value': subject},
                        {'name': 'From', 'value': from_email},
                        {'name': 'To', 'value': alias}],
            'body': {'data': encoded},
        },
    }


class CustomerCodeTests(unittest.TestCase):
    def test_secret_generates_and_verifies(self):
        secret, salt, stored = issue_access_key()
        self.assertGreaterEqual(len(secret), 28)
        self.assertTrue(verify_access_key(secret, salt, stored))
        self.assertFalse(verify_access_key('wrong', salt, stored))
        self.assertFalse(verify_access_key(secret, 'invalid', stored))

    def test_existing_mail_provider_skips_gmail_database(self):
        with patch.dict(os.environ, {'SUPABASE_URL':'https://db.supabase.co',
                                     'SUPABASE_SERVICE_ROLE_KEY':'sb_secret_fake'}), \
             patch.object(module, 'db', side_effect=AssertionError('must not query')):
            self.assertEqual(resolve_for_customer('old@hotmail.com','pass','signin'),
                             (False, None, None))

    def test_registered_alias_requires_key_before_gmail(self):
        _, salt, stored = issue_access_key()
        rows = [[{'id':'a', 'account_id':'parent'}], [{'key_salt':salt,'key_hash':stored}]]
        with patch.dict(os.environ, {'SUPABASE_URL':'https://db.supabase.co',
                                     'SUPABASE_SERVICE_ROLE_KEY':'sb_secret_fake'}), \
             patch.object(module, 'db', side_effect=rows), \
             patch.object(module, '_latest_gmail_code', side_effect=AssertionError('not authorized')):
            handled, code, msg = resolve_for_customer('user+12345@gmail.com', 'wrong', 'signin')
            self.assertTrue(handled)
            self.assertIsNone(code)
            self.assertIn('Incorrect', msg)

    def test_registered_alias_right_key_reads_correct_kind(self):
        key, salt, stored = issue_access_key()
        rows = [[{'id':'a', 'account_id':'parent'}], [{'key_salt':salt,'key_hash':stored}]]
        with patch.dict(os.environ, {'SUPABASE_URL':'https://db.supabase.co',
                                     'SUPABASE_SERVICE_ROLE_KEY':'sb_secret_fake'}), \
             patch.object(module, 'db', side_effect=rows), \
             patch.object(module, '_latest_gmail_code', return_value=('558812', None)):
            self.assertEqual(resolve_for_customer('user+12345@gmail.com',key,'verification'),
                             (True,'558812',None))

    def test_recipient_must_match_exact_alias(self):
        msg = gmail_message('Sign-in code', 'Enter this code to sign in: 1234',
                            alias='user+44444@gmail.com')
        self.assertFalse(_exact_recipient(msg, 'user+12345@gmail.com'))

    def test_malay_signin_and_verification(self):
        for kind, subject, body, expected in [
            ('signin', 'Netflix: Kod daftar masuk anda', 'Masukkan kod ini untuk daftar masuk 1422', '1422'),
            ('verification', 'Kod pengesahan. Tamat tempoh dalam masa 15 minit.',
             'Buat pengesahan dengan kod ini: 495717', '495717'),
            ('verification', 'Kode verifikasi. Kedaluwarsa dalam 15 mnt.',
             'Verifikasi dengan kode ini: 522033', '522033'),
            ('signin', 'Netflix: 您的登录代码', '输入此代码登录 6179', '6179'),
        ]:
            with self.subTest(kind=kind,subject=subject):
                payload = gmail_message(subject, body)
                def mock_get(url, token, params=None):
                    if url.endswith('/messages'):
                        return {'messages':[{'id':'abcd1234'}]}
                    return payload
                with patch.object(module, 'get_token',return_value='token'), \
                     patch.object(module, 'google_get', side_effect=mock_get):
                    self.assertEqual(_latest_gmail_code('parent','user+12345@gmail.com',kind),
                                     (expected, None))

    def test_household_link_direct_code(self):
        html = '<a href="https://www.netflix.com/temporary-access/abc">Get Code</a>'
        payload = gmail_message('Your Netflix temporary access code', html)
        payload['payload']['mimeType'] = 'text/html'
        def mock_get(url, token, params=None):
            return {'messages':[{'id':'abcd1234'}]} if url.endswith('/messages') else payload
        with patch.object(module, 'get_token', return_value='token'), \
             patch.object(module, 'google_get', side_effect=mock_get), \
             patch.object(module, 'fetch_official_household_code', return_value=('3482', 'Code found.')):
            self.assertEqual(_latest_gmail_code('parent','user+12345@gmail.com','2'), ('3482', None))

    def test_old_mail_not_returned(self):
        payload = gmail_message('Netflix: Your sign-in code', 'Enter this code to sign in 1234', age_seconds=1000)
        def mock_get(url, token, params=None):
            return {'messages':[{'id':'abcd1234'}]} if url.endswith('/messages') else payload
        with patch.object(module, 'get_token', return_value='token'), \
             patch.object(module, 'google_get', side_effect=mock_get):
            code, message = _latest_gmail_code('parent', 'user+12345@gmail.com', 'signin')
            self.assertIsNone(code)
            self.assertIn('No matching recent', message)

    def test_not_from_netflix(self):
        payload = gmail_message('Netflix: Your sign-in code', 'Enter this code to sign in 1234',
                                from_email='bad@example.com')
        def mock_get(url, token, params=None):
            return {'messages':[{'id':'abcd1234'}]} if url.endswith('/messages') else payload
        with patch.object(module, 'get_token',return_value='token'), \
             patch.object(module, 'google_get',side_effect=mock_get):
            self.assertIsNone(_latest_gmail_code('parent','user+12345@gmail.com','signin')[0])


if __name__ == '__main__':
    unittest.main()
