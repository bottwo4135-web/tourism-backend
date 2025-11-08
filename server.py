from flask import Flask, send_from_directory, request, jsonify
from flask_cors import CORS
import sqlite3, os, hashlib, secrets

app = Flask(__name__, static_folder='static', static_url_path='/static')
CORS(app)
DB_PATH = os.path.join(os.path.dirname(__file__), 'terravista.db')

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT CHECK(role IN ('tourist','owner')) NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS listings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  location TEXT NOT NULL,
  price INTEGER NOT NULL,
  rating REAL DEFAULT 4.8,
  image TEXT,
  FOREIGN KEY(owner_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS bookings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  listing_id INTEGER NOT NULL,
  start_date TEXT, end_date TEXT,
  status TEXT DEFAULT 'confirmed',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id),
  FOREIGN KEY(listing_id) REFERENCES listings(id)
);
"""

def db():
  con = sqlite3.connect(DB_PATH)
  con.row_factory = sqlite3.Row
  return con

# Initialize DB
with db() as con:
  con.executescript(SCHEMA)
  con.commit()

# Helpers

def hash_pw(pw: str) -> str:
  salt = secrets.token_hex(8)
  h = hashlib.sha256((salt + pw).encode()).hexdigest()
  return f"{salt}:{h}"

def check_pw(pw: str, stored: str) -> bool:
  try:
    salt, h = stored.split(':', 1)
    return hashlib.sha256((salt + pw).encode()).hexdigest() == h
  except Exception:
    return False

# Routes
@app.route('/')
def home():
  return send_from_directory('.', 'index.html')

@app.route('/<path:path>')
def static_proxy(path):
  if os.path.exists(os.path.join(os.path.dirname(__file__), path)):
    return send_from_directory('.', path)
  return send_from_directory('static', path)

@app.post('/api/signup')
def api_signup():
  data = request.get_json() or {}
  name = data.get('name') or data.get('email', '').split('@')[0]
  email = (data.get('email') or '').strip().lower()
  pw = data.get('password') or ''
  role = data.get('role') if data.get('role') in ('tourist','owner') else 'tourist'
  if not email or not pw:
    return jsonify({'error':'email and password required'}), 400
  with db() as con:
    try:
      con.execute('INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)', (name, email, hash_pw(pw), role))
      user_id = con.execute('SELECT last_insert_rowid()').fetchone()[0]
    except sqlite3.IntegrityError:
      return jsonify({'error':'email already exists'}), 409
  return jsonify({'id': user_id, 'name': name, 'email': email, 'role': role})

@app.post('/api/login')
def api_login():
  data = request.get_json() or {}
  email = (data.get('email') or '').strip().lower()
  pw = data.get('password') or ''
  with db() as con:
    row = con.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
    if not row or not check_pw(pw, row['password_hash']):
      return jsonify({'error':'invalid credentials'}), 401
  return jsonify({'id': row['id'], 'name': row['name'], 'email': row['email'], 'role': row['role']})

@app.get('/api/listings')
def api_listings():
  with db() as con:
    rows = con.execute('SELECT * FROM listings ORDER BY id DESC').fetchall()
  data = [dict(r) for r in rows]
  if not data:
    # seed a few demo listings (one-time, ephemeral in memory only)
    data = [
      {"id": i+1, "title": p[0], "location": p[1], "price": p[2], "rating": p[3], "image": p[4]}
      for i,p in enumerate([
        ("Santorini Cliffs","Greece",180,4.9,"https://images.unsplash.com/photo-1505731132164-cca68f0b9ad1?q=80&w=1200&auto=format&fit=crop"),
        ("Ubud Jungle Villa","Bali",140,4.8,"https://images.unsplash.com/photo-1541417904950-b855846fe074?q=80&w=1200&auto=format&fit=crop"),
        ("Amalfi Terrace","Italy",190,4.8,"https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?q=80&w=1200&auto=format&fit=crop"),
        ("Banff Lake Cabin","Canada",200,4.9,"https://images.unsplash.com/photo-1508264165352-258a6c4dc581?q=80&w=1200&auto=format&fit=crop"),
      ])
    ]
  return jsonify(data)

@app.post('/api/listings')
def api_create_listing():
  data = request.get_json() or {}
  owner_id = int(data.get('owner_id') or 0)
  title = data.get('title') or ''
  location = data.get('location') or ''
  price = int(data.get('price') or 0)
  image = data.get('image') or ''
  if not (owner_id and title and location and price):
    return jsonify({'error':'missing fields'}), 400
  with db() as con:
    con.execute('INSERT INTO listings (owner_id,title,location,price,image) VALUES (?,?,?,?,?)', (owner_id,title,location,price,image))
    lid = con.execute('SELECT last_insert_rowid()').fetchone()[0]
  return jsonify({'id': lid, 'owner_id': owner_id, 'title': title, 'location': location, 'price': price, 'image': image})

@app.post('/api/book')
def api_book():
  data = request.get_json() or {}
  user_id = int(data.get('user_id') or 0)
  listing_id = int(data.get('listing_id') or 0)
  if not (user_id and listing_id):
    return jsonify({'error':'missing fields'}), 400
  with db() as con:
    con.execute('INSERT INTO bookings (user_id, listing_id) VALUES (?,?)', (user_id, listing_id))
    bid = con.execute('SELECT last_insert_rowid()').fetchone()[0]
  return jsonify({'id': bid, 'status':'confirmed'})

if __name__ == '__main__':
  port = int(os.environ.get('PORT', 5000))
  app.run(host='0.0.0.0', port=port, debug=True)
