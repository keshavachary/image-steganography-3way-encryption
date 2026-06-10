# app.py
import os
from flask import Flask, render_template, request, redirect, url_for, session, send_file, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from models import db, User, StegoItem
from crypto_utils import generate_rsa_keypair, encrypt_3way, decrypt_3way
from steg_utils import embed_data_in_image, extract_data_from_image
import uuid

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change_this_in_production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'instance', 'stego_app.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, 'instance'), exist_ok=True)

db.init_app(app)

with app.app_context():
    db.create_all()


# ---------- HELPERS ----------

def login_required(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper

def current_user():
    if 'user_id' in session:
        return User.query.get(session['user_id'])
    return None


# ---------- AUTH ROUTES ----------

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password']

        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already exists.")
            return redirect(url_for('register'))

        user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password)
        )
        db.session.add(user)
        db.session.commit()
        flash("Registration successful. Please login.")
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        user = User.query.filter_by(username=username).first()
        if not user or not check_password_hash(user.password_hash, password):
            flash("Invalid credentials")
            return redirect(url_for('login'))

        session['user_id'] = user.id
        return redirect(url_for('dashboard'))

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ---------- DASHBOARD ----------

@app.route('/')
@login_required
def dashboard():
    user = current_user()
    return render_template('dashboard.html', user=user)


# ---------- KEY MANAGEMENT ----------

@app.route('/keys', methods=['GET', 'POST'])
@login_required
def keys():
    user = current_user()
    private_key_pem = None

    if request.method == 'POST':
        # Generate or reset keys
        priv_pem, pub_pem = generate_rsa_keypair()
        user.public_key_pem = pub_pem.decode()
        user.key_version = (user.key_version or 0) + 1
        db.session.commit()

        # Provide private key for download (show in textarea or force download)
        private_key_pem = priv_pem.decode()
        flash("New key pair generated. Save your private key safely. It will NOT be stored on server.")

    return render_template('keys.html', user=user, private_key_pem=private_key_pem)


# ---------- ENCRYPT / HIDE DATA ----------

@app.route('/encrypt', methods=['GET', 'POST'])
@login_required
def encrypt_view():
    user = current_user()

    if request.method == 'POST':
        receiver_username = request.form['receiver']
        secret_message = request.form['message']
        cover_image = request.files['cover_image']

        receiver = User.query.filter_by(username=receiver_username).first()
        if not receiver or not receiver.public_key_pem:
            flash("Receiver not found or has no public key.")
            return redirect(url_for('encrypt_view'))

        if not cover_image:
            flash("Please upload a cover image.")
            return redirect(url_for('encrypt_view'))

        filename = secure_filename(cover_image.filename)
        cover_path = os.path.join(app.config['UPLOAD_FOLDER'], f"cover_{uuid.uuid4().hex}_{filename}")
        cover_image.save(cover_path)

        # 3-way encryption of the message
        enc_result = encrypt_3way(secret_message.encode('utf-8'),
                                  receiver.public_key_pem.encode())

        # Pack ciphertext + nonce into a single payload to embed
        # structure: [len(nonce:1byte)][nonce][ciphertext]
        nonce = enc_result['nonce']
        ciphertext = enc_result['ciphertext']
        rsa_env = enc_result['rsa_envelope']

        if len(nonce) > 255:
            raise ValueError("Nonce too large for this simple header scheme")

        payload = bytes([len(nonce)]) + nonce + ciphertext

        # Embed into image
        stego_filename = f"stego_{uuid.uuid4().hex}.png"
        stego_path = os.path.join(app.config['UPLOAD_FOLDER'], stego_filename)
        embed_data_in_image(cover_path, payload, stego_path)

        # Save metadata in DB
        item = StegoItem(
            sender_id=user.id,
            receiver_id=receiver.id,
            stego_path=stego_path,
            rsa_encrypted_envelope=rsa_env,
            aes_nonce=nonce,
            aes_tag=b'',  # not needed separately for AESGCM as we stored combined; but keep field
            receiver_key_version=receiver.key_version,
        )
        item.generate_token()
        db.session.add(item)
        db.session.commit()

        decrypt_link = url_for('decrypt_with_token', token=item.token, _external=True)
        return render_template('encrypt.html', user=user,
                               decrypt_link=decrypt_link,
                               stego_image_url=url_for('static', filename=f"uploads/{os.path.basename(stego_path)}"))

    return render_template('encrypt.html', user=user)


# ---------- DECRYPT / EXTRACT DATA ----------

@app.route('/decrypt/<token>', methods=['GET', 'POST'])
@login_required
def decrypt_with_token(token):
    user = current_user()
    item = StegoItem.query.filter_by(token=token).first()
    if not item:
        flash("Invalid or expired link.")
        return redirect(url_for('dashboard'))

    if item.receiver_id != user.id:
        flash("You are not authorized to decrypt this message.")
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        # User must upload their private key file
        priv_file = request.files.get('private_key')
        if not priv_file:
            flash("Please upload your private key.")
            return redirect(url_for('decrypt_with_token', token=token))

        private_pem = priv_file.read()

        # Check key version (if user reset keys, old messages are invalid)
        if user.key_version != item.receiver_key_version:
            flash("Your keys have been reset since this message was created. It cannot be decrypted.")
            return redirect(url_for('decrypt_with_token', token=token))

        # Extract payload from stego image
        payload = extract_data_from_image(item.stego_path)
        nonce_len = payload[0]
        nonce = payload[1:1 + nonce_len]
        ciphertext = payload[1 + nonce_len:]

        try:
            plaintext_bytes = decrypt_3way(
                ciphertext=ciphertext,
                rsa_encrypted_envelope=item.rsa_encrypted_envelope,
                nonce=nonce,
                receiver_private_pem=private_pem
            )
            message = plaintext_bytes.decode('utf-8', errors='replace')
        except Exception as e:
            flash("Decryption failed. Check your private key and stego image.")
            return redirect(url_for('decrypt_with_token', token=token))

        return render_template('decrypted_result.html', user=user, message=message)

    return render_template('decrypt.html', user=user, token=token)
    

if __name__ == '__main__':
    app.run(debug=True)
