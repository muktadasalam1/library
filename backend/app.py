from flask import Flask, send_from_directory
from flask_cors import CORS
from flask_login import LoginManager, login_user, logout_user, login_required, current_user, UserMixin
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask import Blueprint, request, jsonify
from datetime import datetime, timedelta, timezone
from functools import wraps
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__, static_folder='../frontend', static_url_path='')
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'default-secret-key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'postgresql://postgres:postgres@localhost:5432/library_db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

CORS(app, supports_credentials=True, origins="*")
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager()
login_manager.init_app(app)

class User(db.Model, UserMixin):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "is_admin": self.is_admin,
            "created_at": self.created_at.strftime('%Y-%m-%d')
        }

class Book(db.Model):
    __tablename__ = "books"
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    author = db.Column(db.String(100))
    isbn = db.Column(db.String(20), unique=True)
    category = db.Column(db.String(50))
    image_url = db.Column(db.String(500))
    copies = db.relationship('Copy', backref='book', lazy=True)

    def to_dict(self):
        available = Copy.query.filter_by(book_id=self.id, status='available').count()
        return {
            "id": self.id,
            "title": self.title,
            "author": self.author,
            "isbn": self.isbn,
            "category": self.category,
            "image_url": self.image_url or f"https://source.unsplash.com/400x300/?book,{self.category or 'library'}",
            "available_copies": available,
            "total_copies": len(self.copies)
        }

class Copy(db.Model):
    __tablename__ = "copies"
    id = db.Column(db.Integer, primary_key=True)
    book_id = db.Column(db.Integer, db.ForeignKey('books.id'))
    internal_code = db.Column(db.String(50), unique=True, nullable=False)
    status = db.Column(db.String(20), default="available")

    def to_dict(self):
        return {
            "id": self.id,
            "book_id": self.book_id,
            "internal_code": self.internal_code,
            "status": self.status
        }

class Borrowing(db.Model):
    __tablename__ = "borrowings"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    copy_id = db.Column(db.Integer, db.ForeignKey('copies.id'))
    borrow_date = db.Column(db.Date, default=lambda: datetime.now(timezone.utc).date())
    due_date = db.Column(db.Date, nullable=False)
    actual_return_date = db.Column(db.Date, nullable=True)

    def to_dict(self):
        copy = db.session.get(Copy, self.copy_id)
        book_title = copy.book.title if copy else "Unknown"
        return {
            "id": self.id,
            "user_id": self.user_id,
            "copy_id": self.copy_id,
            "book_title": book_title,
            "borrow_date": str(self.borrow_date),
            "due_date": str(self.due_date),
            "actual_return_date": str(self.actual_return_date) if self.actual_return_date else None,
            "status": "returned" if self.actual_return_date else "active"
        }

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

api = Blueprint('api', __name__)

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            return jsonify({"error": "Admin access required"}), 403
        return f(*args, **kwargs)
    return decorated_function

@api.route('/api/auth/register', methods=['POST'])
def register():
    data = request.get_json()
    if User.query.filter_by(email=data['email']).first():
        return jsonify({"error": "Email already registered"}), 400
    user = User(username=data['username'], email=data['email'])
    user.set_password(data['password'])
    db.session.add(user)
    try:
        db.session.commit()
        return jsonify({"message": "Registration successful", "user": user.to_dict()}), 201
    except:
        db.session.rollback()
        return jsonify({"error": "Registration failed"}), 500

@api.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    user = User.query.filter_by(email=data['email']).first()
    if user and user.check_password(data['password']):
        login_user(user, remember=True)
        return jsonify({"message": "Login successful", "user": user.to_dict()}), 200
    return jsonify({"error": "Invalid credentials"}), 401

@api.route('/api/auth/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    return jsonify({"message": "Logged out"}), 200

@api.route('/api/auth/me', methods=['GET'])
@login_required
def me():
    return jsonify({"user": current_user.to_dict()}), 200

@api.route('/api/auth/update-profile', methods=['PUT'])
@login_required
def update_profile():
    data = request.get_json()
    if 'email' in data:
        existing = User.query.filter_by(email=data['email']).first()
        if existing and existing.id != current_user.id:
            return jsonify({"error": "Email already in use"}), 400
        current_user.email = data['email']
    if 'username' in data:
        current_user.username = data['username']
    try:
        db.session.commit()
        return jsonify({"message": "Profile updated", "user": current_user.to_dict()}), 200
    except:
        db.session.rollback()
        return jsonify({"error": "Update failed"}), 500

@api.route('/api/auth/change-password', methods=['PUT'])
@login_required
def change_password():
    data = request.get_json()
    if not current_user.check_password(data.get('current_password', '')):
        return jsonify({"error": "Current password is incorrect"}), 400
    current_user.set_password(data['new_password'])
    try:
        db.session.commit()
        return jsonify({"message": "Password changed"}), 200
    except:
        db.session.rollback()
        return jsonify({"error": "Failed"}), 500

@api.route('/api/books', methods=['GET'])
@login_required
def get_books():
    books = Book.query.all()
    return jsonify({"books": [book.to_dict() for book in books]}), 200

@api.route('/api/books', methods=['POST'])
@login_required
@admin_required
def add_book():
    data = request.get_json()
    book = Book(
        title=data['title'],
        author=data.get('author'),
        isbn=data.get('isbn'),
        category=data.get('category'),
        image_url=data.get('image_url')
    )
    db.session.add(book)
    db.session.flush()
    num_copies = data.get('num_copies', 1)
    for i in range(num_copies):
        copy = Copy(book_id=book.id, internal_code=f"{data.get('isbn', 'BK')}-{i+1}")
        db.session.add(copy)
    try:
        db.session.commit()
        return jsonify({"message": "Book added", "book": book.to_dict()}), 201
    except:
        db.session.rollback()
        return jsonify({"error": "Failed to add book"}), 500

@api.route('/api/borrow/<int:book_id>', methods=['POST'])
@login_required
def borrow_book(book_id):
    copy = Copy.query.filter_by(book_id=book_id, status='available').first()
    if not copy:
        return jsonify({"error": "No copies available"}), 400
    
    active = Borrowing.query.filter_by(user_id=current_user.id, actual_return_date=None).count()
    if active >= 3:
        return jsonify({"error": "Maximum 3 books allowed"}), 400
    
    borrowing = Borrowing(
        user_id=current_user.id,
        copy_id=copy.id,
        due_date=datetime.now(timezone.utc).date() + timedelta(days=14)
    )
    copy.status = 'borrowed'
    db.session.add(borrowing)
    try:
        db.session.commit()
        return jsonify({"message": "Borrowed successfully", "borrowing": borrowing.to_dict()}), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({"error": str(e)}), 500

@api.route('/api/return/<int:borrowing_id>', methods=['POST'])
@login_required
def return_book(borrowing_id):
    borrowing = db.session.get(Borrowing, borrowing_id)
    if not borrowing:
        return jsonify({"error": "Borrowing not found"}), 404
    if borrowing.user_id != current_user.id and not current_user.is_admin:
        return jsonify({"error": "Unauthorized"}), 403
    if borrowing.actual_return_date:
        return jsonify({"error": "Already returned"}), 400
    
    copy = db.session.get(Copy, borrowing.copy_id)
    borrowing.actual_return_date = datetime.now(timezone.utc).date()
    copy.status = 'available'
    
    fine = 0
    if borrowing.actual_return_date > borrowing.due_date:
        days_late = (borrowing.actual_return_date - borrowing.due_date).days
        fine = days_late * 5
    
    try:
        db.session.commit()
        return jsonify({"message": "Returned", "fine": fine, "borrowing": borrowing.to_dict()}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({"error": str(e)}), 500

@api.route('/api/borrowings', methods=['GET'])
@login_required
def get_borrowings():
    borrowings = Borrowing.query.filter_by(user_id=current_user.id).all()
    return jsonify({"borrowings": [b.to_dict() for b in borrowings]}), 200

@api.route('/api/stats', methods=['GET'])
@login_required
@admin_required
def get_stats():
    return jsonify({
        "total_books": Book.query.count(),
        "total_users": User.query.count(),
        "active_borrowings": Borrowing.query.filter_by(actual_return_date=None).count(),
        "total_copies": Copy.query.count()
    }), 200

app.register_blueprint(api)

@app.route('/')
def serve_frontend():
    return send_from_directory(app.static_folder, 'index.html')

@app.route('/<path:path>')
def serve_static(path):
    if os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    return send_from_directory(app.static_folder, 'index.html')

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(email='admin@library.com').first():
            admin = User(username='admin', email='admin@library.com', is_admin=True)
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
    app.run(debug=True, port=5000)