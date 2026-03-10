import datetime
import json
import base64

from flask import Blueprint, jsonify, Request, request
from jwt.exceptions import JWTException

# from flask_jwt_extended import create_access_token
from .models import Token, Secret, RSAKeypair
from .common import set_secret, create_auth_token, create_keypair
import jwt

#bp = Blueprint('token', __name__, url_prefix='/token')

bp = Blueprint("root", __name__)

@bp.post('/secret')
def create_secret():
    data = request.get_json()
    if data and 'client_id' in data and 'secret_size' in data:
        secret = set_secret(data['client_id'], data['secret_size'], True)
        return jsonify(message=f'Created secret for {secret.client_id}')
    return jsonify(message=f'Secret details not specified'), 400

@bp.post('/keypair')
def create_new_keypair():
    data = request.get_json()
    if 'client_id' not in data or 'algorithm' not in data:
        return jsonify(message=f'Missing client_id or algorithm parameter'), 400
    create_keypair(data['client_id'], data['algorithm'])
    return jsonify(message=f'Created new keypair for {data["client_id"]}')

@bp.get('/hello')
def hello():
    return jsonify(message='Hello World!')

@bp.post('/oauth2/<string:token_type>')
def create_jwt(token_type: str):
    data = request.get_json()
    print(type(data))
    print(data)
    if 'client_id' not in data:
        return jsonify(message=f'Client ID not provided'), 400
    if 'client_secret' not in data:
        return jsonify(message=f'Client secret not provided'), 400
    if 'payload' not in data:
        return jsonify(message=f'Payload not provided'), 400
    secret = Secret.query.filter_by(client_id=data['client_id'], client_secret=data["client_secret"]).first()
    if not secret:
        return jsonify(message=f'Secret not found for {data["client_id"]}'), 401
    validity_seconds = data.get('token_duration', 3600)
    not_before = data.get('not_before_seconds', 0)

    token = create_auth_token(token_type, data['client_id'], data['payload'], validity_seconds, not_before)

    return jsonify(token=token)

@bp.post('/oauth2/introspect')
def introspect():
    data = request.form.to_dict()
    # data = request.get_json()
    if 'client_id' not in data.keys():
        return jsonify(message=f'Client ID not provided'), 400
    if 'client_secret' not in data.keys():
        return jsonify(message=f'Client secret not provided'), 400
    if 'opaque_token' not in data.keys():
        return jsonify(message=f'Opaque token not provided'), 400
    print('opaque_token:', data['opaque_token'])
    secret = Secret.query.filter_by(
        client_id=data['client_id'],
        client_secret=data['client_secret'],
        active=True).first()
    if not secret:
        return jsonify(message=f'Secret not found for {data["client_id"]}'), 401

    if not is_opaque(data['opaque_token']):
        return jsonify(message=f'Supplied token is incorrect'), 400

    token = Token.query.filter_by(
        opaque_token=data['opaque_token'],
    ).first()

    try:
        kid = get_header(token.token).get('kid')
        if not kid:
            return jsonify(message=f'Supplied token is incorrect'), 400
        kp = RSAKeypair.query.filter_by(client_id=data['client_id'], key_id=kid).first()
        if not kp:
            return jsonify(message=f'Unable to validate token, key not found'), 400
        web_key = jwt.jwk_from_dict({
            "kty": kp.key_type,
            "n": kp.modulus,
            "e": kp.exponent
        })
        claims= jwt.JWT().decode(token.token, key=web_key, do_verify=True, do_time_check=True)
        claims['active'] = True
        return jsonify(claims)

    except JWTException as e:
        print(e)
        return jsonify(active=False)

@bp.get('/<string:client_id>/.well-known/jwks.json')
def get_jwks(client_id: str):
    keypairs = RSAKeypair.query.filter_by(client_id=client_id).all()
    jwks = []
    for keypair in keypairs:
        if keypair.expires > datetime.datetime.now():
            jwks.append({
                "kty": keypair.key_type,
                "kid": keypair.key_id,
                "use": "sig",
                "alg": keypair.key_algorithm,
                "n": keypair.modulus,
                "e": keypair.exponent
            })
    return jsonify(keys=jwks)





def get_header(jwt_token):
    try:
        header_b64 = jwt_token.split(".", 1)[0]
        padding = "=" * (-len(header_b64) % 4)
        return json.loads(
            base64.urlsafe_b64decode(header_b64 + padding)
        )
    except Exception:
        return None

def is_opaque(token:str):
    try:
        _ = jwt.JWT().decode(token, do_verify=False, do_time_check=False)
        return False
    except:
        return True














