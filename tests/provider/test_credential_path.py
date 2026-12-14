"""Tests for the credential acquisition path (``cp``) reported by providers.

Every test exercises real provider code paths with the network layer mocked;
no cloud endpoint is contacted.
"""
import asyncio
import json
import unittest
from unittest.mock import AsyncMock, patch

from Tea.core import TeaResponse

from alibabacloud_credentials.models import Config, CredentialModel
from alibabacloud_credentials.provider import (
    CLIProfileCredentialsProvider,
    DefaultCredentialsProvider,
    EcsRamRoleCredentialsProvider,
    EnvironmentVariableCredentialsProvider,
    OIDCRoleArnCredentialsProvider,
    RamRoleArnCredentialsProvider,
    StaticAKCredentialsProvider,
    StaticSTSCredentialsProvider,
)
from alibabacloud_credentials.provider.credential_path import (
    append_action,
    from_profile,
    material_source,
    material_type,
    path_of,
    rewrite_source,
    source_matched,
)
from alibabacloud_credentials.provider.refreshable import Credentials
from alibabacloud_credentials.provider.profile import ProfileCredentialsProvider

FUTURE_EXPIRATION = '2099-12-31T23:59:59Z'


def _test_only_fixture(*parts):
    """Builds synthetic placeholders used only by local fixture assertions; never real credentials."""
    return '_'.join(parts)


def _test_only_hyphen_fixture(*parts):
    """Builds hyphenated synthetic placeholders used only by local fixture assertions; never real credentials."""
    return '-'.join(parts)


def _sts_response():
    body = json.dumps({
        'Credentials': {
            'AccessKeyId': _test_only_fixture('sts', 'access', 'key', 'id'),
            'AccessKeySecret': _test_only_fixture('sts', 'access', 'key', 'secret'),
            'SecurityToken': _test_only_fixture('sts', 'security', 'token'),
            'Expiration': FUTURE_EXPIRATION,
        }
    })
    response = TeaResponse()
    response.status_code = 200
    response.body = body.encode('utf-8')
    return response


def _ecs_response():
    body = json.dumps({
        'Code': 'Success',
        'AccessKeyId': _test_only_fixture('ecs', 'access', 'key', 'id'),
        'AccessKeySecret': _test_only_fixture('ecs', 'access', 'key', 'secret'),
        'SecurityToken': _test_only_fixture('ecs', 'security', 'token'),
        'Expiration': FUTURE_EXPIRATION,
    })
    response = TeaResponse()
    response.status_code = 200
    response.body = body.encode('utf-8')
    return response


class TestCredentialPathHelpers(unittest.TestCase):

    def test_material_source(self):
        self.assertEqual('p', material_source(2, 0))
        self.assertEqual('e', material_source(0, 2))
        self.assertEqual('m', material_source(1, 1))

    def test_material_type(self):
        self.assertEqual('a', material_type(None))
        self.assertEqual('a', material_type(''))
        self.assertEqual('t', material_type('token'))

    def test_source_matched(self):
        self.assertTrue(source_matched('e'))
        self.assertTrue(source_matched('u'))
        self.assertFalse(source_matched('r'))
        self.assertFalse(source_matched(''))

    def test_rewrite_source(self):
        self.assertEqual('', rewrite_source('', 'c'))
        self.assertEqual('c,a', rewrite_source('e,a', 'c'))
        self.assertEqual('c,a,r,t', rewrite_source('p,a,r,t', 'c'))
        # First token is an action/type, not a source: keep the inner path.
        self.assertEqual('c,r,a', rewrite_source('r,a', 'c'))

    def test_from_profile(self):
        self.assertEqual('c,t', from_profile('', 'c', 'token'))
        self.assertEqual('c,a', from_profile('', 'c', None))
        self.assertEqual('e,a', from_profile('e,a', 's', None))
        self.assertEqual('m,t', from_profile('m,t', 'c', 'token'))
        self.assertEqual('i,f,t', from_profile('i,f,t', 'c', 'token'))
        self.assertEqual('e,w,t', from_profile('e,w,t', 'c', 'token'))
        self.assertEqual('c,o,w,t', from_profile('p,o,w,t', 'c', 'token'))

    def test_append_action(self):
        self.assertEqual('u,r,t', append_action('', 'r', 't'))
        self.assertEqual('e,a,r,t', append_action('e,a', 'r', 't'))
        self.assertEqual('e,t,r,t', append_action('e,t', 'r', 't'))
        self.assertEqual('e,a,r,t,r,t', append_action('e,a,r,t', 'r', 't'))

    def test_path_of(self):
        self.assertEqual('', path_of(None))
        self.assertEqual('', path_of(object()))

        class _NoPath(object):
            def get_credential_path(self):
                return None

        class _WithPath(object):
            def get_credential_path(self):
                return 'e,a'

        self.assertEqual('', path_of(_NoPath()))
        self.assertEqual('e,a', path_of(_WithPath()))


class TestStaticMaterialPaths(unittest.TestCase):

    def test_explicit_static_ak_is_params(self):
        provider = StaticAKCredentialsProvider(
            access_key_id=_test_only_fixture('id'), access_key_secret=_test_only_fixture('secret'))
        self.assertEqual('p,a', provider.get_credentials().get_credential_path())

    def test_explicit_static_sts_is_params(self):
        provider = StaticSTSCredentialsProvider(
            access_key_id=_test_only_fixture('id'), access_key_secret=_test_only_fixture('secret'),
            security_token=_test_only_fixture('token'))
        self.assertEqual('p,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.static_ak.auth_util')
    def test_env_static_ak_is_env(self, mock_auth_util):
        mock_auth_util.environment_access_key_id = _test_only_fixture('id')
        mock_auth_util.environment_access_key_secret = _test_only_fixture('secret')
        provider = StaticAKCredentialsProvider()
        self.assertEqual('e,a', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.static_sts.auth_util')
    def test_env_static_sts_is_env(self, mock_auth_util):
        mock_auth_util.environment_access_key_id = _test_only_fixture('id')
        mock_auth_util.environment_access_key_secret = _test_only_fixture('secret')
        mock_auth_util.environment_security_token = _test_only_fixture('token')
        provider = StaticSTSCredentialsProvider()
        self.assertEqual('e,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.static_ak.auth_util')
    def test_mixed_static_ak_is_mixed(self, mock_auth_util):
        mock_auth_util.environment_access_key_secret = _test_only_fixture('secret')
        provider = StaticAKCredentialsProvider(access_key_id=_test_only_fixture('id'))
        self.assertEqual('m,a', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.env.auth_util')
    def test_environment_provider(self, mock_auth_util):
        mock_auth_util.environment_access_key_id = _test_only_fixture('id')
        mock_auth_util.environment_access_key_secret = _test_only_fixture('secret')
        mock_auth_util.environment_security_token = _test_only_fixture('token')
        provider = EnvironmentVariableCredentialsProvider()
        self.assertEqual('e,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.default.au.enable_oidc_credential', False)
    @patch('alibabacloud_credentials.provider.default.au.environment_ecs_metadata_disabled', 'false')
    @patch('alibabacloud_credentials.provider.default.au.environment_credentials_uri', None)
    def test_default_passes_inner_path_through(self):
        inner = Credentials(
            access_key_id=_test_only_fixture('id'), access_key_secret=_test_only_fixture('secret'),
            security_token=_test_only_fixture('token'), provider_name='test_provider',
            credential_path='e,a,r,t')
        env_provider = EnvironmentVariableCredentialsProvider()
        env_provider.get_credentials = lambda: inner

        with patch('alibabacloud_credentials.provider.default.EnvironmentVariableCredentialsProvider',
                   return_value=env_provider):
            provider = DefaultCredentialsProvider()
            self.assertEqual('e,a,r,t', provider.get_credentials().get_credential_path())


class TestInstanceAndOidcPaths(unittest.TestCase):

    def test_instance_role_path(self):
        with patch('alibabacloud_credentials.provider.ecs_ram_role.au.environment_ecs_metadata_disabled', 'false'):
            with patch('alibabacloud_credentials.provider.ecs_ram_role.au.environment_ecs_metadata', 'role'):
                with patch(
                        'alibabacloud_credentials.provider.ecs_ram_role.EcsRamRoleCredentialsProvider._get_metadata_token',
                        return_value=_test_only_fixture('metadata', 'token')):
                    with patch('Tea.core.TeaCore.do_action', return_value=_ecs_response()):
                        provider = EcsRamRoleCredentialsProvider(role_name='role')
                        self.assertEqual('i,f,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.oidc.au')
    def test_oidc_env_token_is_env(self, mock_au):
        mock_au.environment_role_arn = 'role_arn'
        mock_au.environment_oidc_provider_arn = 'provider_arn'
        mock_au.environment_oidc_token = _test_only_fixture('oidc', 'token')
        mock_au.environment_oidc_token_file = ''
        with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
            provider = OIDCRoleArnCredentialsProvider(enable_vpc=False)
            self.assertEqual('e,w,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.oidc._get_token', return_value=_test_only_fixture('file', 'token'))
    @patch('alibabacloud_credentials.provider.oidc.au')
    def test_oidc_env_file_is_env_file(self, mock_au, mock_get_token):
        mock_au.environment_role_arn = 'role_arn'
        mock_au.environment_oidc_provider_arn = 'provider_arn'
        mock_au.environment_oidc_token = ''
        mock_au.environment_oidc_token_file = _test_only_fixture('token', 'file')
        with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
            provider = OIDCRoleArnCredentialsProvider(enable_vpc=False)
            self.assertEqual('e,o,w,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.oidc.au')
    def test_oidc_explicit_token_is_params(self, mock_au):
        mock_au.environment_role_arn = 'role_arn'
        mock_au.environment_oidc_provider_arn = 'provider_arn'
        mock_au.environment_oidc_token = ''
        mock_au.environment_oidc_token_file = ''
        with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
            provider = OIDCRoleArnCredentialsProvider(
                oidc_token=_test_only_fixture('oidc', 'token'), enable_vpc=False)
            self.assertEqual('p,w,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.oidc._get_token', return_value=_test_only_fixture('file', 'token'))
    @patch('alibabacloud_credentials.provider.oidc.au')
    def test_oidc_explicit_file_is_params_file(self, mock_au, mock_get_token):
        mock_au.environment_role_arn = 'role_arn'
        mock_au.environment_oidc_provider_arn = 'provider_arn'
        mock_au.environment_oidc_token = ''
        mock_au.environment_oidc_token_file = ''
        with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
            provider = OIDCRoleArnCredentialsProvider(
                oidc_token_file_path=_test_only_fixture('token', 'file'), enable_vpc=False)
            self.assertEqual('p,o,w,t', provider.get_credentials().get_credential_path())


    @patch('alibabacloud_credentials.provider.oidc.au')
    def test_oidc_async_explicit_token_is_params(self, mock_au):
        mock_au.environment_role_arn = 'role_arn'
        mock_au.environment_oidc_provider_arn = 'provider_arn'
        mock_au.environment_oidc_token = ''
        mock_au.environment_oidc_token_file = ''
        with patch('Tea.core.TeaCore.async_do_action',
                   AsyncMock(return_value=_sts_response())):
            provider = OIDCRoleArnCredentialsProvider(
                oidc_token=_test_only_fixture('oidc', 'token'), enable_vpc=False)
            credentials = asyncio.run(provider._refresh_credentials_async())
            self.assertEqual('p,w,t', credentials.value().get_credential_path())


class TestAssumeRolePaths(unittest.TestCase):

    def test_static_ak_inner_is_params(self):
        with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
            provider = RamRoleArnCredentialsProvider(
                access_key_id=_test_only_fixture('id'), access_key_secret=_test_only_fixture('secret'),
                role_arn='role_arn', enable_vpc=False)
            self.assertEqual('p,a,r,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.static_ak.auth_util')
    @patch('alibabacloud_credentials.provider.ram_role_arn.au')
    def test_env_ak_inner_is_env(self, mock_ram_au, mock_ak_au):
        mock_ram_au.environment_access_key_id = _test_only_fixture('id')
        mock_ram_au.environment_access_key_secret = _test_only_fixture('secret')
        mock_ram_au.environment_security_token = ''
        mock_ram_au.environment_role_arn = 'role_arn'
        mock_ram_au.environment_role_session_name = 'session'
        mock_ram_au.environment_enable_vpc = 'false'
        mock_ram_au.environment_sts_region = None
        mock_ak_au.environment_access_key_id = _test_only_fixture('id')
        mock_ak_au.environment_access_key_secret = _test_only_fixture('secret')
        with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
            provider = RamRoleArnCredentialsProvider(enable_vpc=False)
            self.assertEqual('e,a,r,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.static_sts.auth_util')
    def test_env_sts_inner_is_env(self, mock_sts_au):
        mock_sts_au.environment_access_key_id = _test_only_fixture('id')
        mock_sts_au.environment_access_key_secret = _test_only_fixture('secret')
        mock_sts_au.environment_security_token = _test_only_fixture('token')
        with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
            provider = RamRoleArnCredentialsProvider(
                credentials_provider=StaticSTSCredentialsProvider(),
                role_arn='role_arn', enable_vpc=False)
            self.assertEqual('e,t,r,t', provider.get_credentials().get_credential_path())


class TestProfilePaths(unittest.TestCase):

    def _cli_config(self):
        return {
            'current': 'ak_profile',
            'profiles': [
                {
                    'name': 'ak_profile',
                    'mode': 'AK',
                    'access_key_id': _test_only_fixture('id'),
                    'access_key_secret': _test_only_fixture('secret'),
                },
                {
                    'name': 'ram_profile',
                    'mode': 'RamRoleArn',
                    'access_key_id': _test_only_fixture('id'),
                    'access_key_secret': _test_only_fixture('secret'),
                    'ram_role_arn': 'role_arn',
                    'ram_session_name': 'session',
                    'expired_seconds': 7200,
                    'sts_region': 'region',
                    'enable_vpc': False,
                },
            ],
        }

    def _nested_cli_config(self):
        return {
            'current': 'chain_profile',
            'profiles': [
                {
                    'name': 'base_ram_profile',
                    'mode': 'RamRoleArn',
                    'access_key_id': _test_only_fixture('id'),
                    'access_key_secret': _test_only_fixture('secret'),
                    'ram_role_arn': 'base_role_arn',
                    'ram_session_name': 'base_session',
                    'expired_seconds': 7200,
                    'sts_region': 'region',
                    'enable_vpc': False,
                },
                {
                    'name': 'chain_profile',
                    'mode': 'ChainableRamRoleArn',
                    'source_profile': 'base_ram_profile',
                    'ram_role_arn': 'chain_role_arn',
                    'ram_session_name': 'chain_session',
                    'expired_seconds': 7200,
                    'sts_region': 'region',
                    'enable_vpc': False,
                },
            ],
        }

    @patch('alibabacloud_credentials.provider.cli_profile.au.environment_cli_profile_disabled', 'False')
    def test_cli_profile_ak_is_cli(self):
        with patch('os.path.exists', return_value=True):
            with patch('os.path.isfile', return_value=True):
                with patch('alibabacloud_credentials.provider.cli_profile._load_config',
                           return_value=self._cli_config()):
                    provider = CLIProfileCredentialsProvider(profile_name='ak_profile')
                    self.assertEqual('c,a', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.cli_profile.au.environment_cli_profile_disabled', 'False')
    def test_cli_profile_ram_role_arn(self):
        with patch('os.path.exists', return_value=True):
            with patch('os.path.isfile', return_value=True):
                with patch('alibabacloud_credentials.provider.cli_profile._load_config',
                           return_value=self._cli_config()):
                    with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
                        provider = CLIProfileCredentialsProvider(profile_name='ram_profile')
                        self.assertEqual('c,a,r,t', provider.get_credentials().get_credential_path())

    @patch('alibabacloud_credentials.provider.cli_profile.au.environment_cli_profile_disabled', 'False')
    def test_cli_profile_uses_sts_to_assume_role(self):
        config = self._cli_config()
        config['profiles'][1]['sts_token'] = _test_only_hyphen_fixture('base', 'token')
        with patch('os.path.exists', return_value=True), patch('os.path.isfile', return_value=True), \
             patch('alibabacloud_credentials.provider.cli_profile._load_config', return_value=config), \
             patch('Tea.core.TeaCore.do_action', return_value=_sts_response()) as exchange:
            provider = CLIProfileCredentialsProvider(profile_name='ram_profile')
            self.assertEqual('c,t,r,t', provider.get_credentials().get_credential_path())
            self.assertEqual('c,t,r,t', provider.get_credentials().get_credential_path())
            self.assertEqual(1, exchange.call_count)
            self.assertEqual('base-token', exchange.call_args.args[0].query['SecurityToken'])

    @patch('alibabacloud_credentials.provider.cli_profile.au.environment_cli_profile_disabled', 'False')
    def test_cli_profile_chainable_ram_role_arn(self):
        with patch('os.path.exists', return_value=True):
            with patch('os.path.isfile', return_value=True):
                with patch('alibabacloud_credentials.provider.cli_profile._load_config',
                           return_value=self._nested_cli_config()):
                    with patch('Tea.core.TeaCore.do_action', return_value=_sts_response()):
                        provider = CLIProfileCredentialsProvider(profile_name='chain_profile')
                        self.assertEqual('c,a,r,t,r,t', provider.get_credentials().get_credential_path())

    def test_sdk_profile_rewrites_source(self):
        config = {'default': {
            'type': 'access_key',
            'access_key_id': _test_only_fixture('id'),
            'access_key_secret': _test_only_fixture('secret'),
        }}
        with patch('os.path.exists', return_value=True):
            with patch('os.path.isfile', return_value=True):
                with patch('alibabacloud_credentials.provider.profile._load_ini', return_value=config):
                    provider = ProfileCredentialsProvider(
                        profile_file='credentials.ini', profile_name='default')
                    self.assertEqual('s,a', provider.get_credentials().get_credential_path())


class TestLegacyCredentialPaths(unittest.TestCase):
    """The v1 credential classes keep their own snapshot path."""

    class _Provider(object):
        def get_credentials(self):
            return Credentials(
                access_key_id=_test_only_fixture('id'), access_key_secret=_test_only_fixture('secret'),
                security_token=_test_only_fixture('token'), expiration=640900000000,
                provider_name='legacy')

    def test_legacy_ram_without_token_is_params_ak(self):
        from alibabacloud_credentials import credentials as legacy
        cred = legacy.RamRoleArnCredential(
            _test_only_fixture('id'), _test_only_fixture('secret'), None, 640900000000, self._Provider())
        self.assertEqual('p,a,r,t', cred.get_credential().get_credential_path())

    def test_legacy_ram_with_token_is_params_sts(self):
        from alibabacloud_credentials import credentials as legacy
        cred = legacy.RamRoleArnCredential(
            _test_only_fixture('id'), _test_only_fixture('secret'),
            _test_only_fixture('token'), 640900000000, self._Provider())
        self.assertEqual('p,t,r,t', cred.get_credential().get_credential_path())

    def test_legacy_oidc_keeps_oidc_action(self):
        from alibabacloud_credentials import credentials as legacy
        cred = legacy.OIDCRoleArnCredential(
            _test_only_fixture('id'), _test_only_fixture('secret'),
            _test_only_fixture('token'), 640900000000, self._Provider())
        self.assertEqual('u,w,t', cred.get_credential().get_credential_path())

    def test_legacy_access_key_and_sts_are_params(self):
        from alibabacloud_credentials import credentials as legacy
        access_key = legacy.AccessKeyCredential(_test_only_fixture('id'), _test_only_fixture('secret'))
        self.assertEqual('p,a', access_key.get_credential().get_credential_path())
        sts = legacy.StsCredential(
            _test_only_fixture('id'), _test_only_fixture('secret'), _test_only_fixture('token'))
        self.assertEqual('p,t', sts.get_credential().get_credential_path())


class TestModelAndWrap(unittest.TestCase):

    def test_credential_model_path_roundtrip(self):
        model = CredentialModel(access_key_id=_test_only_fixture('id'), credential_path='e,a,r,t')
        self.assertEqual('e,a,r,t', model.get_credential_path())
        self.assertEqual('e,a,r,t', model.to_map()['credentialPath'])

        restored = CredentialModel().from_map({'credentialPath': 'c,a'})
        self.assertEqual('c,a', restored.get_credential_path())

        self.assertNotIn('credentialPath', CredentialModel(access_key_id=_test_only_fixture('id')).to_map())
        self.assertIsNone(CredentialModel().get_credential_path())

    def test_config_oidc_token_roundtrip(self):
        config = Config(oidc_token=_test_only_fixture('token'))
        self.assertEqual('token', config.oidc_token)
        self.assertEqual('token', config.to_map()['oidcToken'])
        self.assertEqual('token', Config().from_map({'oidcToken': _test_only_fixture('token')}).oidc_token)

    def test_wrap_reports_path(self):
        from alibabacloud_credentials.client import _CredentialsProviderWrap

        class _Provider(object):
            def get_credentials(self):
                return Credentials(
                    access_key_id=_test_only_fixture('id'), access_key_secret=_test_only_fixture('secret'),
                    security_token=_test_only_fixture('token'), provider_name='env',
                    credential_path='e,t')

        wrap = _CredentialsProviderWrap(type_name='access_key', provider=_Provider())
        model = wrap.get_credential()
        self.assertEqual('e,t', model.get_credential_path())
        self.assertEqual('e,t', model.to_map()['credentialPath'])

    def test_wrap_tolerates_provider_without_path(self):
        from alibabacloud_credentials.client import _CredentialsProviderWrap, _credential_path_of

        class _Credential(object):
            def get_access_key_id(self):
                return _test_only_fixture('id')

            def get_access_key_secret(self):
                return _test_only_fixture('secret')

            def get_security_token(self):
                return None

            def get_provider_name(self):
                return 'custom'

        self.assertIsNone(_credential_path_of(None))
        self.assertIsNone(_credential_path_of(_Credential()))


if __name__ == '__main__':
    unittest.main()
