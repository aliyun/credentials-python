import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from Tea.core import TeaResponse

from alibabacloud_credentials import providers, models
from alibabacloud_credentials.client import Client
from alibabacloud_credentials.exceptions import CredentialException
from alibabacloud_credentials.utils import auth_util


def _sts_response(name):
    response = TeaResponse()
    response.status_code = 200
    response.body = json.dumps({'Credentials': {
        'AccessKeyId': name + '-id',
        'AccessKeySecret': name + '-secret',
        'SecurityToken': name + '-token',
        'Expiration': '2099-01-01T00:00:00Z',
    }}).encode('utf-8')
    return response


class TestIntegration(unittest.TestCase):
    @patch.object(providers.TeaCore, 'do_action')
    def test_RamRoleArn(self, send):
        send.return_value.status_code = 200
        send.return_value.body = (
            b'{"Credentials":{"AccessKeyId":"session","AccessKeySecret":"secret",'
            b'"SecurityToken":"token","Expiration":"2099-01-01T00:00:00Z"}}'
        )
        conf = models.Config(
            access_key_id='fixture', access_key_secret='fixture',
            role_session_name='local', role_arn='acs:ram::123:role/test'
        )
        prov = providers.RamRoleArnCredentialProvider(config=conf)
        cred = prov.get_credentials()
        self.assertEqual('session', cred.access_key_id)
        self.assertEqual('token', cred.security_token)
        self.assertEqual('AssumeRole', send.call_args[0][0].query['Action'])

    @unittest.skipUnless(os.getenv('SDK_OIDC_INTEGRATION') == '1', 'Live OIDC disabled')
    def test_OIDCRoleArn(self):
        self._verify_oidc_chain(os.environ['SDK_CI_TARGET_ROLE_ARN'])

    def _verify_oidc_chain(self, target):
        self.assertTrue(all([
            auth_util.environment_role_arn,
            auth_util.environment_oidc_provider_arn,
            auth_util.environment_role_session_name,
            auth_util.environment_oidc_token_file,
            auth_util.enable_oidc_credential,
        ]))

        self.assertTrue(target)
        self.assertNotEqual(auth_util.environment_role_arn, target)
        default_client = Client()
        credential = default_client.get_credential()
        self.assertEqual('default/oidc_role_arn', credential.provider_name)
        self.assertTrue(credential.access_key_id)
        self.assertTrue(credential.access_key_secret)
        self.assertTrue(credential.security_token)

        config = models.Config(
            role_session_name=auth_util.environment_role_session_name,
            role_arn=auth_util.environment_role_arn,
            oidc_provider_arn=auth_util.environment_oidc_provider_arn,
            oidc_token_file_path=auth_util.environment_oidc_token_file,
            type='oidc_role_arn',
        )
        client = Client(config)
        credential = client.get_credential()
        self.assertTrue(credential.access_key_id)
        self.assertTrue(credential.access_key_secret)
        self.assertTrue(credential.security_token)
        self.assertEqual('oidc_role_arn', credential.type)

        chained = Client(models.Config(
            type='ram_role_arn',
            access_key_id=credential.access_key_id,
            access_key_secret=credential.access_key_secret,
            security_token=credential.security_token,
            role_arn=target,
            role_session_name=config.role_session_name + '-chain',
            role_session_expiration=900,
            external_id='for-test',
        ))
        session = chained.get_credential()
        self.assertEqual('ram_role_arn', session.type)
        self.assertTrue(session.access_key_id and session.access_key_secret and session.security_token)
        # Do not print session material on a mismatch.
        self.assertTrue(session.access_key_id != credential.access_key_id)
        self.assertTrue(session.security_token != credential.security_token)

    def _run_with_sts_responses(self, send, result):
        # Use the real clients, token file, request builders and response parsers.
        send.side_effect = [_sts_response('default'), _sts_response('explicit'), result]
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / 'oidc-token'
            token_file.write_text('fixture-oidc-token', encoding='utf-8')
            with patch.multiple(
                auth_util,
                environment_access_key_id=None,
                environment_access_key_secret=None,
                environment_security_token=None,
                environment_oidc_token=None,
                environment_oidc_token_file=str(token_file),
                environment_role_arn='acs:ram::123:role/source',
                environment_oidc_provider_arn='acs:ram::123:oidc-provider/test',
                environment_role_session_name='local',
                enable_oidc_credential=True,
            ):
                self._verify_oidc_chain('acs:ram::123:role/target')

    @patch.object(providers.TeaCore, 'do_action')
    def test_oidc_chain_forwards_temporary_credentials(self, send):
        self._run_with_sts_responses(send, _sts_response('target'))
        default, explicit, chained = [call.args[0] for call in send.call_args_list]
        for request in (default, explicit):
            self.assertEqual('https', request.protocol)
            self.assertEqual('AssumeRoleWithOIDC', request.query['Action'])
            self.assertEqual('fixture-oidc-token', request.query['OIDCToken'])
            self.assertEqual('acs:ram::123:oidc-provider/test', request.query['OIDCProviderArn'])
            self.assertEqual('acs:ram::123:role/source', request.query['RoleArn'])
            self.assertEqual('local', request.query['RoleSessionName'])

        self.assertEqual('https', chained.protocol)
        self.assertEqual('AssumeRole', chained.query['Action'])
        self.assertEqual('explicit-id', chained.query['AccessKeyId'])
        self.assertEqual('explicit-token', chained.query['SecurityToken'])
        self.assertNotIn('OIDCToken', chained.query)
        self.assertEqual('acs:ram::123:role/target', chained.query['RoleArn'])
        self.assertEqual('local-chain', chained.query['RoleSessionName'])
        self.assertEqual('900', chained.query['DurationSeconds'])
        self.assertEqual('for-test', chained.query['ExternalId'])

    @patch.object(providers.TeaCore, 'do_action')
    def test_oidc_chain_propagates_assume_role_denial(self, send):
        denied = TeaResponse()
        denied.status_code = 403
        denied.body = b'{"Code":"Forbidden.RAM"}'
        with self.assertRaisesRegex(CredentialException, r'ram_role_arn.*403.*Forbidden\.RAM'):
            self._run_with_sts_responses(send, denied)
        self.assertEqual(3, send.call_count)
