from .extensions import ma
from .models import RSAKeypair

class RSAKeypairSchema(ma.SQLAlchemyAutoSchema):
    class Meta:
        model = RSAKeypair
        load_instance = True