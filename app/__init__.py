# app/__init__.py
import os
from flask import Flask
from flask_cors import CORS
from .extensions import db, ma
from .cli import register_cli
from .routes import bp as api_bp

def create_app():
    app = Flask(__name__)

    basedir = os.path.abspath(os.path.dirname(__file__))
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(basedir, "..", "app.sqlite")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # init extensions
    db.init_app(app)
    ma.init_app(app)

    # routes
    app.register_blueprint(api_bp)

    # cli commands
    register_cli(app)

    return app