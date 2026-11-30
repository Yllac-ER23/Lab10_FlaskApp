import os
from functools import wraps

from flask import Flask, render_template, redirect, url_for, request, flash
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from forms import RegisterForm, LoginForm, ProfileForm
from models import db, User, Student

# ---------------------------------------------------------------
# App setup
# ---------------------------------------------------------------
app = Flask(__name__, instance_relative_config=True)

app.config['SECRET_KEY'] = 'my-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(app.instance_path, 'app.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(app.static_folder, 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024  # 2 MB upload limit

os.makedirs(app.instance_path, exist_ok=True)
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png'}
ALLOWED_MIMETYPES = {'image/jpeg', 'image/png'}

db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------
def admin_required(view):
    """Allow only users whose role is 'admin'. Use below @login_required."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user.role != 'admin':
            flash("Permission denied: this action is for admin users only.")
            return redirect(url_for('students'))
        return view(*args, **kwargs)
    return wrapped


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# ---------------------------------------------------------------
# Public pages
# ---------------------------------------------------------------
@app.route('/')
def home():
    return render_template('home.html')


@app.route('/about')
def about():
    return render_template('about.html')


@app.route('/contact')
def contact():
    return render_template('contact.html')


# ---------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        existing_user = User.query.filter_by(email=form.email.data).first()
        if existing_user:
            flash("Email already registered.")
            return redirect(url_for('register'))

        hashed_pw = generate_password_hash(form.password.data)
        user = User(
            email=form.email.data,
            password=hashed_pw,
            role=form.role.data
        )
        db.session.add(user)
        db.session.commit()
        flash("Registration successful!")
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and check_password_hash(user.password, form.password.data):
            login_user(user)
            flash("Logged in successfully as " + user.role + ".")
            return redirect(url_for('students'))
        else:
            flash("Invalid email or password.")
    return render_template('login.html', form=form)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("You have been logged out.")
    return redirect(url_for('home'))


# ---------------------------------------------------------------
# Exercise 1: Role-based student management
# ---------------------------------------------------------------
@app.route('/students')
@login_required
def students():
    student_list = Student.query.order_by(Student.full_name).all()
    return render_template('students.html', students=student_list)


@app.route('/add-student', methods=['POST'])
@login_required
@admin_required
def add_student():
    name = request.form['name'].strip()
    email = request.form['email'].strip()

    if Student.query.filter_by(email=email).first():
        flash("A student with that email already exists.")
        return redirect(url_for('students'))

    student = Student(full_name=name, email=email)
    db.session.add(student)
    db.session.commit()
    flash("Student added.")
    return redirect(url_for('students'))


@app.route('/delete-student/<int:id>', methods=['POST'])
@login_required
@admin_required
def delete_student(id):
    student = Student.query.get_or_404(id)
    db.session.delete(student)
    db.session.commit()
    flash("Student deleted.")
    return redirect(url_for('students'))


# ---------------------------------------------------------------
# Exercise 2: Profile management with image upload
# ---------------------------------------------------------------
@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user)


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileForm()

    if form.validate_on_submit():
        current_user.display_name = form.display_name.data.strip()

        file = form.picture.data
        if file and file.filename:
            # Validate extension and MIME type
            if not allowed_file(file.filename) or file.mimetype not in ALLOWED_MIMETYPES:
                flash("Invalid file. Only .jpg, .jpeg and .png images are allowed.")
                return redirect(url_for('profile'))

            # Secure filename, prefixed with the user's id so it is unique per user
            filename = secure_filename("user_" + str(current_user.id) + "_" + file.filename)

            # Remove the old picture (if any)
            if current_user.image_filename:
                old_path = os.path.join(app.config['UPLOAD_FOLDER'], current_user.image_filename)
                if os.path.exists(old_path):
                    os.remove(old_path)

            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            current_user.image_filename = filename

        db.session.commit()
        flash("Profile updated successfully.")
        return redirect(url_for('dashboard'))

    if request.method == 'GET':
        form.display_name.data = current_user.display_name

    return render_template('profile.html', form=form)


@app.errorhandler(413)
def file_too_large(e):
    flash("File is too large. Maximum size is 2 MB.")
    return redirect(url_for('profile'))


# ---------------------------------------------------------------
# Run
# ---------------------------------------------------------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)