"""
Digital Evidence Locker - Secure Backend System
Optimized & Corrected Version
"""

from flask import Flask, request, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime, timezone, timedelta
import hashlib
import secrets
import os
import jwt
import re
from functools import wraps
import qrcode
from io import BytesIO
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib.units import inch

app = Flask(__name__)
CORS(app)

# --- Configuration ---
# Production mein isse environment variable (.env) se load karein
app.config['SECRET_KEY'] = 'your-very-secure-static-key-here-12345' 
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///evidence_locker.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'secure_evidence_storage'
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500MB

db = SQLAlchemy(app)

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# --- Database Models ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    aadhaar_hash = db.Column(db.String(64), nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    gender = db.Column(db.String(10), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    evidences = db.relationship('Evidence', backref='uploader', lazy=True)

class Evidence(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.String(50), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    category = db.Column(db.String(100), nullable=False)
    is_women_safety = db.Column(db.Boolean, default=False)
    filename = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    file_type = db.Column(db.String(50), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    upload_timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    verification_token = db.Column(db.String(100), unique=True, nullable=False)
    description = db.Column(db.Text)
    case_number = db.Column(db.String(50))

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    evidence_id = db.Column(db.String(50))
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    ip_address = db.Column(db.String(50))

CASE_CATEGORIES = [
    "Cyber Crime & Online Fraud",
    "Domestic Violence & Harassment",
    "Financial & Property Disputes",
    "Workplace Harassment & Consumer Complaints",
    "Accident, Insurance & Public Incident Evidence"
]

# --- Utilities ---
def hash_aadhaar(aadhaar):
    # Salted hashing for better security
    return hashlib.sha256((aadhaar + app.config['SECRET_KEY']).encode()).hexdigest()

def calculate_file_hash(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({'error': 'Token is missing'}), 401
        try:
            if token.startswith('Bearer '):
                token = token[7:]
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = User.query.get(data['user_id'])
            if not current_user:
                return jsonify({'error': 'User not found'}), 401
        except:
            return jsonify({'error': 'Token is invalid or expired'}), 401
        return f(current_user, *args, **kwargs)
    return decorated

# --- Routes ---

@app.route('/')
def home():
    return jsonify({
        "status": "Online",
        "message": "Digital Evidence Locker API is running. Use /api endpoints."
    }), 200

@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    if User.query.filter_by(email=data.get('email')).first():
        return jsonify({'error': 'Email already registered'}), 400
    
    new_user = User(
        full_name=data['full_name'],
        email=data['email'],
        aadhaar_hash=hash_aadhaar(data['aadhaar']),
        password_hash=generate_password_hash(data['password']),
        gender=data['gender'].lower()
    )
    db.session.add(new_user)
    db.session.commit()
    return jsonify({'message': 'User created successfully'}), 201

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    user = User.query.filter_by(email=data.get('email')).first()
    if not user or not check_password_hash(user.password_hash, data.get('password')):
        return jsonify({'error': 'Invalid credentials'}), 401
    
    token = jwt.encode({
        'user_id': user.id,
        'exp': datetime.now(timezone.utc) + timedelta(hours=24)
    }, app.config['SECRET_KEY'], algorithm="HS256")
    
    return jsonify({'token': token, 'user_name': user.full_name}), 200

@app.route('/api/upload-evidence', methods=['POST'])
@token_required
def upload_evidence(current_user):
    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400
    
    file = request.files['file']
    category = request.form.get('category')
    is_women_safety = request.form.get('is_women_safety', 'false').lower() == 'true'

    if is_women_safety and current_user.gender != 'female':
        return jsonify({'error': 'Access restricted to female users for this category'}), 403

    evidence_id = f"EVD-{secrets.token_hex(4).upper()}-{datetime.now().strftime('%y%m%d')}"
    original_filename = secure_filename(file.filename)
    filename = f"{evidence_id}_{original_filename}"
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    
    file.save(file_path)
    
    new_evidence = Evidence(
        evidence_id=evidence_id,
        user_id=current_user.id,
        category=category,
        is_women_safety=is_women_safety,
        filename=filename,
        original_filename=original_filename,
        file_type=original_filename.split('.')[-1],
        file_hash=calculate_file_hash(file_path),
        file_size=os.path.getsize(file_path),
        verification_token=secrets.token_urlsafe(32),
        description=request.form.get('description'),
        case_number=request.form.get('case_number')
    )
    db.session.add(new_evidence)
    db.session.commit()
    
    return jsonify({'message': 'Uploaded', 'evidence_id': evidence_id}), 201

@app.route('/api/my-evidence', methods=['GET'])
@token_required
def get_my_evidence(current_user):
    evidences = Evidence.query.filter_by(user_id=current_user.id).all()
    return jsonify([{
        'evidence_id': e.evidence_id,
        'category': e.category,
        'timestamp': e.upload_timestamp.isoformat()
    } for e in evidences]), 200

# Initialize Database
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(debug=True)