
// Simple Center System MVP - server.js
const express = require('express');
const bodyParser = require('body-parser');
const sqlite3 = require('sqlite3').verbose();
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const path = require('path');
const fs = require('fs');
const cors = require('cors');

const SECRET = "change_this_secret_in_production";
const DB_FILE = path.join(__dirname, 'data.db');

const app = express();
app.use(bodyParser.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

// Initialize DB
let dbExists = fs.existsSync(DB_FILE);
const db = new sqlite3.Database(DB_FILE);

db.serialize(() => {
  if (!dbExists) {
    db.run(`CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT,
      email TEXT UNIQUE,
      password TEXT,
      role TEXT,
      phone TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`CREATE TABLE courses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT,
      description TEXT,
      created_by INTEGER,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`CREATE TABLE sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      course_id INTEGER,
      tutor_id INTEGER,
      start_time DATETIME,
      end_time DATETIME,
      location TEXT,
      capacity INTEGER DEFAULT 30,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`CREATE TABLE enrollments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id INTEGER,
      student_id INTEGER,
      status TEXT DEFAULT 'registered',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`CREATE TABLE attendance (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      enrollment_id INTEGER,
      present INTEGER DEFAULT 0,
      note TEXT,
      recorded_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // seed admin user (password: admin123)
    const bcrypt = require('bcrypt');
    const salt = bcrypt.genSaltSync(10);
    const passHash = bcrypt.hashSync('admin123', salt);
    db.run(`INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)`, ['المشرف', 'admin@center.test', passHash, 'admin']);
    // sample tutor and student
    const tutorPass = bcrypt.hashSync('tutor123', salt);
    db.run(`INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)`, ['أحمد المدرس', 'tutor@center.test', tutorPass, 'tutor']);
    const studPass = bcrypt.hashSync('student123', salt);
    db.run(`INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)`, ['عمار الطالب', 'student@center.test', studPass, 'student']);

    db.run(`INSERT INTO courses (title,description,created_by) VALUES (?,?,?)`, ['رياضيات ثانوي', 'تحضيري للثانوية العامة', 1]);
    db.run(`INSERT INTO sessions (course_id,tutor_id,start_time,end_time,location,capacity) VALUES (?,?,?,?,?,?)`,
      [1, 2, '2025-10-10 16:00', '2025-10-10 18:00', 'قاعة 1', 30]);
  }
});

// Helpers
function generateToken(user) {
  return jwt.sign({ id: user.id, role: user.role, name: user.name }, SECRET, { expiresIn: '8h' });
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'No token' });
  const token = auth.split(' ')[1];
  jwt.verify(token, SECRET, (err, decoded) => {
    if (err) return res.status(401).json({ error: 'Invalid token' });
    req.user = decoded;
    next();
  });
}

function roleRequired(roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}

// Auth
app.post('/auth/login', (req, res) => {
  const { email, password } = req.body;
  db.get(`SELECT * FROM users WHERE email = ?`, [email], (err, row) => {
    if (err) return res.status(500).json({ error: err.message });
    if (!row) return res.status(400).json({ error: 'User not found' });
    const bcrypt = require('bcrypt');
    if (!bcrypt.compareSync(password, row.password)) return res.status(400).json({ error: 'Wrong password' });
    const token = generateToken(row);
    res.json({ token, user: { id: row.id, name: row.name, email: row.email, role: row.role } });
  });
});

// Register (simple)
app.post('/auth/signup', (req, res) => {
  const { name, email, password, role='student' } = req.body;
  const bcrypt = require('bcrypt');
  const passHash = bcrypt.hashSync(password, 10);
  db.run(`INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)`, [name,email,passHash,role], function(err){
    if (err) return res.status(500).json({ error: err.message });
    db.get(`SELECT id,name,email,role FROM users WHERE id = ?`, [this.lastID], (e, row) => {
      const token = generateToken(row);
      res.json({ token, user: row });
    });
  });
});

// Basic endpoints
app.get('/users', authMiddleware, (req, res) => {
  db.all(`SELECT id,name,email,role,phone,created_at FROM users`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.get('/courses', (req, res) => {
  db.all(`SELECT * FROM courses`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/courses', authMiddleware, (req, res) => {
  const { title, description } = req.body;
  db.run(`INSERT INTO courses (title,description,created_by) VALUES (?,?,?)`, [title,description, req.user.id], function(err){
    if (err) return res.status(500).json({ error: err.message });
    res.json({ id: this.lastID, title, description });
  });
});

app.get('/sessions', (req, res) => {
  db.all(`SELECT s.*, c.title as course_title, u.name as tutor_name FROM sessions s LEFT JOIN courses c ON c.id = s.course_id LEFT JOIN users u ON u.id = s.tutor_id`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/sessions', authMiddleware, (req, res) => {
  const { course_id, tutor_id, start_time, end_time, location, capacity } = req.body;
  db.run(`INSERT INTO sessions (course_id,tutor_id,start_time,end_time,location,capacity) VALUES (?,?,?,?,?,?)`,
    [course_id,tutor_id,start_time,end_time,location,capacity||30], function(err){
      if (err) return res.status(500).json({ error: err.message });
      res.json({ id: this.lastID });
    });
});

app.post('/sessions/:id/enroll', authMiddleware, (req, res) => {
  const session_id = req.params.id;
  const student_id = req.user.id;
  db.run(`INSERT INTO enrollments (session_id,student_id) VALUES (?,?)`, [session_id, student_id], function(err){
    if (err) return res.status(500).json({ error: err.message });
    res.json({ id: this.lastID });
  });
});

app.get('/sessions/:id/enrollments', authMiddleware, (req, res) => {
  const sid = req.params.id;
  db.all(`SELECT e.*, u.name as student_name, u.email FROM enrollments e LEFT JOIN users u ON u.id = e.student_id WHERE e.session_id = ?`, [sid], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/enrollments/:id/attendance', authMiddleware, (req, res) => {
  const enroll_id = req.params.id;
  const { present, note } = req.body;
  db.run(`INSERT INTO attendance (enrollment_id,present,note) VALUES (?,?,?)`, [enroll_id, present?1:0, note||null], function(err){
    if (err) return res.status(500).json({ error: err.message });
    res.json({ id: this.lastID });
  });
});

// Serve index
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log('Server listening on', PORT);
});
