import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { Pool } from 'pg';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

dotenv.config();

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());

// PostgreSQL Pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// Authentifizierungs-Middleware
const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

// ===== DATENBANK INITIALISIERUNG =====
const initializeDatabase = async () => {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username VARCHAR(255) UNIQUE NOT NULL,
        email VARCHAR(255) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );

      CREATE TABLE IF NOT EXISTS customers (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name VARCHAR(255) NOT NULL,
        email VARCHAR(255),
        phone VARCHAR(20),
        street VARCHAR(255),
        house_number VARCHAR(10),
        postal_code VARCHAR(10),
        city VARCHAR(255),
        project_type VARCHAR(50),
        status VARCHAR(50),
        offer_amount DECIMAL(10, 2),
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );

      CREATE INDEX IF NOT EXISTS idx_customers_user_id ON customers(user_id);
    `);
    console.log('✅ Datenbank initialisiert');
  } catch (error) {
    console.error('❌ Fehler bei Datenbankinitialisierung:', error);
  }
};

// ===== AUTH ROUTES =====

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    
    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Username, Email und Passwort erforderlich' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    
    const result = await pool.query(
      'INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id, username, email',
      [username, email, hashedPassword]
    );

    const token = jwt.sign(
      { id: result.rows[0].id, username: result.rows[0].username },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({ user: result.rows[0], token });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email und Passwort erforderlich' });
    }

    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    
    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Benutzer nicht gefunden' });
    }

    const user = result.rows[0];
    const passwordMatch = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatch) {
      return res.status(401).json({ error: 'Falsches Passwort' });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({ user: { id: user.id, username: user.username, email: user.email }, token });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// ===== KUNDEN ROUTES =====

// GET alle Kunden des Benutzers
app.get('/api/customers', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM customers WHERE user_id = $1 ORDER BY created_at DESC',
      [req.user.id]
    );
    res.json(result.rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// GET einen Kunden
app.get('/api/customers/:id', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM customers WHERE id = $1 AND user_id = $2',
      [req.params.id, req.user.id]
    );
    
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Kunde nicht gefunden' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// POST neuen Kunden erstellen
app.post('/api/customers', authenticateToken, async (req, res) => {
  try {
    const { name, email, phone, street, house_number, postal_code, city, project_type, status, offer_amount, notes } = req.body;
    
    if (!name) {
      return res.status(400).json({ error: 'Kundenname erforderlich' });
    }

    const result = await pool.query(
      `INSERT INTO customers (user_id, name, email, phone, street, house_number, postal_code, city, project_type, status, offer_amount, notes)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       RETURNING *`,
      [req.user.id, name, email, phone, street, house_number, postal_code, city, project_type, status, offer_amount, notes]
    );

    res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// PUT Kunden aktualisieren
app.put('/api/customers/:id', authenticateToken, async (req, res) => {
  try {
    const { name, email, phone, street, house_number, postal_code, city, project_type, status, offer_amount, notes } = req.body;
    
    const result = await pool.query(
      `UPDATE customers 
       SET name = $1, email = $2, phone = $3, street = $4, house_number = $5, postal_code = $6, city = $7, project_type = $8, status = $9, offer_amount = $10, notes = $11, updated_at = CURRENT_TIMESTAMP
       WHERE id = $12 AND user_id = $13
       RETURNING *`,
      [name, email, phone, street, house_number, postal_code, city, project_type, status, offer_amount, notes, req.params.id, req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Kunde nicht gefunden' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// DELETE Kunden löschen
app.delete('/api/customers/:id', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      'DELETE FROM customers WHERE id = $1 AND user_id = $2 RETURNING id',
      [req.params.id, req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Kunde nicht gefunden' });
    }

    res.json({ message: 'Kunde gelöscht' });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// ===== DASHBOARD ROUTE =====
app.get('/api/dashboard', authenticateToken, async (req, res) => {
  try {
    const stats = await pool.query(`
      SELECT 
        COUNT(*) as total_customers,
        SUM(CASE WHEN status = 'Lead' THEN 1 ELSE 0 END) as leads,
        SUM(CASE WHEN status = 'Angebot' THEN 1 ELSE 0 END) as offers,
        SUM(CASE WHEN status = 'Verkauft' THEN 1 ELSE 0 END) as sales,
        SUM(CAST(offer_amount AS NUMERIC)) as total_revenue
      FROM customers WHERE user_id = $1
    `, [req.user.id]);

    res.json(stats.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: error.message });
  }
});

// Server starten
initializeDatabase();

app.listen(port, () => {
  console.log(`🚀 Server läuft auf http://localhost:${port}`);
});
