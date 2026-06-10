# models.py
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import uuid

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    
    # Store ONLY public key + an identifier for key version.
    public_key_pem = db.Column(db.Text, nullable=True)
    key_version = db.Column(db.Integer, default=1)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class StegoItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(64), unique=True, nullable=False, index=True)
    
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

    # Path to stego image on disk
    stego_path = db.Column(db.String(255), nullable=False)

    # RSA-encrypted envelope containing AES key + scramble key
    rsa_encrypted_envelope = db.Column(db.LargeBinary, nullable=False)

    # Extra info needed for AES (nonce, tag)
    aes_nonce = db.Column(db.LargeBinary, nullable=False)
    aes_tag = db.Column(db.LargeBinary, nullable=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    receiver_key_version = db.Column(db.Integer, nullable=False)

    def generate_token(self):
        self.token = uuid.uuid4().hex
