from alibabacloud_credentials.provider.refreshable import Credentials
from alibabacloud_credentials.provider.credential_path import (
    material_source, TYPE_STS)
from alibabacloud_credentials_api import ICredentialsProvider
from alibabacloud_credentials.utils import auth_util


class StaticSTSCredentialsProvider(ICredentialsProvider):

    def __init__(self, *,
                 access_key_id: str = None,
                 access_key_secret: str = None,
                 security_token: str = None):

        explicit, env = 0, 0
        if access_key_id is None or access_key_id == '':
            env += 1
            self.access_key_id = auth_util.environment_access_key_id
        else:
            explicit += 1
            self.access_key_id = access_key_id
        if self.access_key_id is None or self.access_key_id == '':
            raise ValueError('the access key id is empty')

        if access_key_secret is None or access_key_secret == '':
            env += 1
            self.access_key_secret = auth_util.environment_access_key_secret
        else:
            explicit += 1
            self.access_key_secret = access_key_secret
        if self.access_key_secret is None or self.access_key_secret == '':
            raise ValueError('the access key secret is empty')

        if security_token is None or security_token == '':
            env += 1
            self.security_token = auth_util.environment_security_token
        else:
            explicit += 1
            self.security_token = security_token
        if self.security_token is None or self.security_token == '':
            raise ValueError('the security token is empty')

        self._source = material_source(explicit, env)

    def get_credentials(self) -> Credentials:

        return Credentials(
            access_key_id=self.access_key_id,
            access_key_secret=self.access_key_secret,
            security_token=self.security_token,
            provider_name=self.get_provider_name(),
            credential_path=f'{self._source},{TYPE_STS}'
        )

    async def get_credentials_async(self) -> Credentials:
        return self.get_credentials()

    def get_provider_name(self) -> str:
        return 'static_sts'
