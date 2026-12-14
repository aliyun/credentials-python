"""Helpers that build the credential acquisition path reported as the SDK
User-Agent ``cp`` field.

The path is a comma separated source/action/type code sequence in acquisition
order, mirroring the Go reference implementation
(``credentials/providers/credential_path.go``). Sources: ``p`` caller
parameters, ``e`` environment variables, ``j`` system properties, ``s`` SDK
profile, ``c`` CLI profile, ``i`` instance metadata, ``o`` OIDC file, ``k`` RSA
private key file, ``h`` HTTP credentials URI, ``x`` external process, ``m``
mixed material, ``u`` unknown. Actions: ``f`` instance role, ``w`` OIDC
exchange, ``r`` AssumeRole, ``l`` CloudSSO, ``v`` OAuth, ``q`` RSA session key,
``g`` opaque upstream. Types: ``a`` AK/SK, ``t`` STS, ``b`` Bearer, ``d`` ID
token, ``y`` RSA key pair.
"""

SOURCE_PARAMS = 'p'
SOURCE_ENV = 'e'
SOURCE_SYSTEM = 'j'
SOURCE_SDK = 's'
SOURCE_CLI = 'c'
SOURCE_INSTANCE = 'i'
SOURCE_OIDC_FILE = 'o'
SOURCE_RSA_FILE = 'k'
SOURCE_URI = 'h'
SOURCE_EXTERNAL = 'x'
SOURCE_MATERIAL = 'm'
SOURCE_UNKNOWN = 'u'

ACTION_INSTANCE_ROLE = 'f'
ACTION_OIDC = 'w'
ACTION_ASSUME_ROLE = 'r'
ACTION_CLOUD_SSO = 'l'
ACTION_OAUTH = 'v'
ACTION_RSA = 'q'
ACTION_OPAQUE = 'g'

TYPE_AK = 'a'
TYPE_STS = 't'
TYPE_BEARER = 'b'
TYPE_ID = 'd'
TYPE_RSA = 'y'

_MATCHED_SOURCES = frozenset(
    (SOURCE_PARAMS, SOURCE_ENV, SOURCE_SYSTEM, SOURCE_SDK, SOURCE_CLI,
     SOURCE_INSTANCE, SOURCE_OIDC_FILE, SOURCE_URI, SOURCE_EXTERNAL,
     SOURCE_MATERIAL, SOURCE_RSA_FILE, SOURCE_UNKNOWN))


def source_matched(token: str) -> bool:
    return token in _MATCHED_SOURCES


def material_source(explicit: int, env: int) -> str:
    """Report where material came from when a provider accepts both explicit
    parameters and environment fallbacks."""
    if env == 0:
        return SOURCE_PARAMS
    if explicit == 0:
        return SOURCE_ENV
    return SOURCE_MATERIAL


def material_type(security_token: str) -> str:
    """Report the final material type this snapshot represents."""
    if security_token:
        return TYPE_STS
    return TYPE_AK


def rewrite_source(path: str, source: str) -> str:
    """Replace the source token of an inner path with the outer source while
    keeping the observed material and actions intact."""
    if not path:
        return ''
    tokens = path.split(',')
    if tokens and source_matched(tokens[0]):
        tokens[0] = source
        return ','.join(tokens)
    return source + ',' + path


def from_profile(inner_path: str, source: str, security_token: str) -> str:
    """Attribute profile-supplied parameters while retaining observed sources."""
    if not inner_path:
        return source + ',' + material_type(security_token)
    if inner_path.startswith(SOURCE_PARAMS + ','):
        return source + inner_path[len(SOURCE_PARAMS):]
    return inner_path


def append_action(path: str, action: str, type_code: str) -> str:
    """Append one action and the final credential type to an already ordered
    path, preserving duplicates."""
    if not path:
        path = SOURCE_UNKNOWN
    return path + ',' + action + ',' + type_code


def path_of(credentials) -> str:
    """Read the credential path from an inner acquisition result, tolerating
    custom providers whose result object cannot report one."""
    if credentials is None:
        return ''
    getter = getattr(credentials, 'get_credential_path', None)
    if getter is None:
        return ''
    return getter() or ''
