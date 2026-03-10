import datetime

import click
import secrets
from .extensions import db
from .models import Secret, RSAKeypair, Token
from .common import set_secret, create_keypair

def register_cli(app):
    @app.cli.command('introspection_db_create')
    def introspection_db_create():
        db.create_all()
        print("Database created")

    @app.cli.command('introspection_db_drop')
    def introspection_db_drop():
        db.drop_all()
        print("Database dropped")

    @app.cli.command('create_secret')
    @click.argument('client_id', type=str)
    @click.argument('secret_size', type=int)
    @click.option('--disabled', is_flag=True, default=False)
    def create_secret(client_id: str, secret_size: int, disabled: bool):
        secret = set_secret(client_id, secret_size, disabled)
        if secret:
            print(f'Created secret for {secret.client_id}')
        else:
            print(f'Failed to create secret for {client_id}')

    @app.cli.command('delete_secret')
    @click.argument('client_id', type=str)
    def delete_secret(client_id: str):
        secret = Secret.query.filter_by(client_id=client_id).first()
        if secret:
            db.session.delete(secret)
            db.session.commit()
            print(f'Deleted secret for {secret.client_id}')
        else:
            print(f'No secret for {client_id}')

    @app.cli.command('create_keypair')
    @click.argument('client_id', type=str)
    @click.argument('algorithm', type=str)
    def create_new_keypair(client_id: str, algorithm: str):
        try:
            create_keypair(client_id, algorithm)
            print(f'Created new keypair for {client_id}')
        except Exception as e:
            print(e)
            print(f'Failed to create keypair for {client_id}')

    @app.cli.command('delete_expired')
    def delete_expired():
        expired_keypairs = db.session.query(RSAKeypair).filter(RSAKeypair.expires < datetime.datetime.now(datetime.UTC)).all()
        if expired_keypairs:
            for kp in expired_keypairs:
                db.session.delete(kp)
        now = int(datetime.datetime.now(datetime.UTC).timestamp())
        expired_tokens = db.session.query(Token).filter(Token.expires < now).all()
        if expired_tokens:
            for token in expired_tokens:
                db.session.delete(token)
        db.session.commit()