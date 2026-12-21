import os
import unittest
from unittest.mock import patch

from alibabacloud_credentials import providers, models
from alibabacloud_credentials.client import Client
from alibabacloud_credentials.utils import auth_util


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
        self.assertTrue(all([
            auth_util.environment_role_arn,
            auth_util.environment_oidc_provider_arn,
            auth_util.environment_role_session_name,
            auth_util.environment_oidc_token_file,
            auth_util.enable_oidc_credential,
        ]))

        default_client = Client()
        credential = default_client.get_credential()
        self.assertTrue(credential.access_key_id)
        self.assertTrue(credential.access_key_secret)
        self.assertTrue(credential.security_token)

        role_session_name = os.environ.get('ALIBABA_CLOUD_ROLE_SESSION_NAME')
        oidc_role_arn = os.environ.get('ALIBABA_CLOUD_ROLE_ARN')
        oidc_provider_arn = os.environ.get('ALIBABA_CLOUD_OIDC_PROVIDER_ARN')
        oidc_token_file = os.environ.get('ALIBABA_CLOUD_OIDC_TOKEN_FILE')
        config = models.Config(
            role_session_name=role_session_name,
            role_arn=oidc_role_arn,
            oidc_provider_arn=oidc_provider_arn,
            oidc_token_file_path=oidc_token_file,
            type='oidc_role_arn',
        )
        client = Client(config)
        credential = client.get_credential()
        self.assertTrue(credential.access_key_id)
        self.assertTrue(credential.access_key_secret)
        self.assertTrue(credential.security_token)
        self.assertEqual('oidc_role_arn', credential.type)

        target = os.environ['SDK_CI_TARGET_ROLE_ARN']
        self.assertTrue(target)
        self.assertNotEqual(oidc_role_arn, target)
        chained = Client(models.Config(
            type='ram_role_arn',
            access_key_id=credential.access_key_id,
            access_key_secret=credential.access_key_secret,
            security_token=credential.security_token,
            role_arn=target,
            role_session_name=role_session_name + '-chain',
            role_session_expiration=900,
            external_id='for-test',
        ))
        session = chained.get_credential()
        self.assertEqual('ram_role_arn', session.type)
        self.assertTrue(session.access_key_id and session.access_key_secret and session.security_token)
        # Do not print session material on a mismatch.
        self.assertTrue(session.access_key_id != credential.access_key_id)
        self.assertTrue(session.security_token != credential.security_token)
