require("dotenv").config();
const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

const pool = new Pool({
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  host: process.env.DB_HOST,
  port: process.env.DB_PORT,
  database: process.env.DB_NAME,
});

const JWT_SECRET = process.env.JWT_SECRET;
const SALT_ROUNDS = Number(process.env.SALT_ROUNDS);

app.use((req, res, next) => {
  console.log(`👉 ${req.method} ${req.path}`);
  next();
});

const validarToken = (req, res, next) => {
  try {
    const autorizacion = req.headers.authorization;
    if (!autorizacion) return res.status(401).json({ error: "Falta token" });

    const token = autorizacion.split(" ")[1];
    const payload = jwt.verify(token, JWT_SECRET);

    req.email = payload.email;
    next();
  } catch (error) {
    return res.status(401).json({ error: "Token inválido" });
  }
};

app.post("/usuarios", async (req, res) => {
  try {
    const { email, password, rol, lenguage } = req.body;

    if (!email || !password)
      return res.status(400).json({ error: "Faltan datos" });

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    const consulta = `
      INSERT INTO usuarios (email, password, rol, lenguage)
      VALUES ($1, $2, $3, $4)
      RETURNING id, email, rol, lenguage
    `;

    const values = [email, passwordHash, rol, lenguage];
    const { rows } = await pool.query(consulta, values);

    res.json(rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const { rows } = await pool.query(
      "SELECT * FROM usuarios WHERE email = $1",
      [email]
    );

    if (rows.length === 0)
      return res.status(401).json({ error: "Usuario no existe" });

    const user = rows[0];

    const coincide = await bcrypt.compare(password, user.password);
    if (!coincide)
      return res.status(401).json({ error: "Credenciales incorrectas" });

    const token = jwt.sign({ email: user.email }, JWT_SECRET);

    res.json({ token });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get("/usuarios", validarToken, async (req, res) => {
  try {
    const { rows } = await pool.query(
      "SELECT id, email, rol, lenguage FROM usuarios WHERE email = $1",
      [req.email]
    );

    res.json(rows[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor en puerto ${PORT}`));
