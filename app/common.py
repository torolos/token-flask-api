import datetime
import random
import jwt
from app.models import Secret
import random
import secrets
import base64
from .extensions import db
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from .models import RSAKeypair, Token
from .schemas import RSAKeypairSchema

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('utf-8')

def set_secret(client_id, secret_size, active):
    secret = Secret.query.filter_by(client_id=client_id).first()
    client_secret = secrets.token_urlsafe(secret_size)
    if secret:
        secret.client_secret = client_secret
        secret.active = active
    else:
        secret = Secret(client_id=client_id, client_secret=client_secret, active=active)
        db.session.add(secret)

    db.session.commit()
    return secret

def create_keypair(client_id:str, algorithm: str):
    algorithms = {'RS256': 2048, 'RS384': 3072, 'RS512': 4096}
    if algorithm not in algorithms:
        raise ValueError('Algorithm must be one of RS256, RS384, RS512')
    size = algorithms.get(algorithm)
    print(f'Selected algorithm size: {size}')
    if not client_id:
        raise ValueError('Client ID is required')
    key_id = secrets.token_hex(32)
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=size,
        backend=default_backend()
    )
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('UTF-8')

    public_key = private_key.public_key()
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('UTF-8')

    numbers = public_key.public_numbers()
    n = b64url_encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, byteorder='big'))
    e = b64url_encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, byteorder='big'))

    keypair = RSAKeypair(
        key_id=key_id,
        key_type="RSA",
        key_size=size,
        private_key=private_key_pem,
        public_key=public_key_pem,
        key_algorithm=algorithm,
        client_id=client_id,
        modulus=n,
        exponent=e,
        expires=datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=60)
    )
    db.session.add(keypair)
    db.session.commit()

def create_auth_token(
        token_type: str,
        client_id:str,
        data: dict,
        duration_seconds: int,
        not_before_seconds: int = 0):
    # Check token_type is correct
    if token_type not in ['jwt', 'opaque']:
        raise ValueError('Incorrect token type supplied, must be "jwt" or "opaque"')

    # Retrieve key pairs for specified client_id
    rsa_keypair_schema = RSAKeypairSchema(many=True)
    keys = list(rsa_keypair_schema.dump(RSAKeypair.query.filter_by(client_id=client_id).all()))
    if not keys:
        raise ValueError('No key pairs found for specified client_id')
    key = random.choice(keys)

    # Create token claims
    now = int(datetime.datetime.now(datetime.UTC).timestamp())
    nbf = now + not_before_seconds
    exp = now + duration_seconds + not_before_seconds
    token_data = {
        'iat': now,
        'nbf': nbf,
        'exp': now + duration_seconds + not_before_seconds,
        'jti': secrets.token_hex(32),
        'iss': "http://localhost:5000",
        'aud': ["http://localhost:5000", "https://localhost:5001"],
        'sub': 'anonymous'}

    if 'email' in data:
        token_data['sub'] = data['email']
    if 'username' in data:
        token_data['sub'] = data['username']
    signing_key = jwt.jwk.jwk_from_pem(str(key['private_key']).encode('UTF-8'))
    for k in data:
        if k not in token_data:
            token_data[k] = data[k]
    header = {'alg': key['key_algorithm'], 'kid': key['key_id'], 'kty': 'RSA'}

    # Create jwt
    jwt_instance = jwt.JWT()
    jwt_token = jwt_instance.encode(token_data, signing_key, alg=key['key_algorithm'], optional_headers=header)

    # If token_type specified is 'opaque' create a reference token and store
    # to DB for retrieval/introspection
    if token_type == 'opaque':
        opaque = secrets.token_urlsafe(random.choice(range(32, 65)))
        existing = Token.query.filter_by(subject=token_data['sub'], client_id=client_id).first()
        if existing:
            existing.expires = exp
            existing.opaque_token = opaque
            existing.token=jwt_token
            db.session.add(existing)
        else:
            db.session.add(Token(
                client_id=client_id,
                token=jwt_token,
                opaque_token=opaque,
                expires = exp,
                subject=token_data['sub'],
            ))
        db.session.commit()
        print('Created opaque token reference')
        return opaque
    return jwt_token





