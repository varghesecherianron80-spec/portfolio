require("dotenv").config();
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2/promise");

const app = express();
app.use(express.json());
app.use(cors({ origin: process.env.ALLOWED_ORIGIN || "*" }));

// Connection to Amazon RDS (MySQL)
const db = mysql.createPool({
  host: process.env.DB_HOST,       // your RDS endpoint
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  ssl: { rejectUnauthorized: false },
  connectionLimit: 5,
});

const sign = u => jwt.sign({ id: u.id, name: u.name }, process.env.JWT_SECRET, { expiresIn: "2h" });

app.post("/api/register", async (req, res) => {
  const { name, email, organization, purpose, password } = req.body || {};
  if (!name || !email || !password) return res.status(400).json({ error: "Name, email and password are required." });
  if (!/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ error: "Enter a valid email address." });
  if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters." });
  try {
    const hash = await bcrypt.hash(password, 10);
    const [r] = await db.execute(
      "INSERT INTO users (name, email, organization, purpose, password_hash) VALUES (?,?,?,?,?)",
      [name.trim(), email.trim().toLowerCase(), organization || null, purpose || null, hash]);
    res.json({ token: sign({ id: r.insertId, name }), name });
  } catch (e) {
    if (e.code === "ER_DUP_ENTRY") return res.status(409).json({ error: "That email is already registered. Try logging in." });
    console.error(e); res.status(500).json({ error: "Server error." });
  }
});

app.post("/api/login", async (req, res) => {
  const { email, password } = req.body || {};
  try {
    const [rows] = await db.execute("SELECT * FROM users WHERE email = ?", [(email || "").trim().toLowerCase()]);
    const u = rows[0];
    if (!u || !(await bcrypt.compare(password || "", u.password_hash)))
      return res.status(401).json({ error: "Incorrect email or password." });
    res.json({ token: sign(u), name: u.name });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.get("/api/me", (req, res) => {
  try {
    const t = (req.headers.authorization || "").replace("Bearer ", "");
    const d = jwt.verify(t, process.env.JWT_SECRET);
    res.json({ name: d.name });
  } catch { res.status(401).json({ error: "Please log in again." }); }
});

app.listen(process.env.PORT || 3000, () => console.log("API running"));
