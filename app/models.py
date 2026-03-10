from .extensions import db

class Token(db.Model):
    __tablename__ = 'tokens'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    client_id = db.Column(db.String,  nullable=False)
    opaque_token = db.Column(db.String, nullable=False)
    token = db.Column(db.String, nullable=False)
    expires = db.Column(db.Integer, nullable=False)
    subject = db.Column(db.String, nullable=False)


class Secret(db.Model):
    __tablename__ = 'secrets'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    # app_name = db.Column(db.String, nullable=False)
    client_id = db.Column(db.String, nullable=False)
    client_secret = db.Column(db.String, nullable=False)
    active = db.Column(db.Boolean, nullable=False)

class RSAKeypair(db.Model):
    __tablename__ = 'rsa_keypairs'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    key_id = db.Column(db.String, nullable=False)
    key_type = db.Column(db.String, nullable=False)
    key_algorithm = db.Column(db.String, nullable=False)
    key_size = db.Column(db.Integer, nullable=False)
    client_id = db.Column(db.String, nullable=False)
    private_key = db.Column(db.String, nullable=False)
    public_key = db.Column(db.String, nullable=False)
    modulus = db.Column(db.String, nullable=False)
    exponent = db.Column(db.String, nullable=False)
    expires = db.Column(db.DateTime, nullable=False)

