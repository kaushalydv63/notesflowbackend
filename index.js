
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const db = require("./db");

const app = express();
const PORT = 3002;
const JWT_SECRET = "notes_secret_key_12345";

app.use(cors());
app.use(express.json());

// TEST API
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "NotesFlow API Running"
  });
});

// REGISTER
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        success: false,
        message: "All fields required"
      });
    }

    const hashPassword = await bcrypt.hash(password, 10);

    await db.query(
      "INSERT INTO users(name,email,password) VALUES(?,?,?)",
      [name, email, hashPassword]
    );

    res.json({
      success: true,
      message: "Register Successful"
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

// LOGIN
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const [users] = await db.query(
      "SELECT * FROM users WHERE email=?",
      [email]
    );

    if (users.length === 0) {
      return res.status(401).json({
        success: false,
        message: "User not found"
      });
    }

    const user = users[0];

    const match = await bcrypt.compare(password, user.password);

    if (!match) {
      return res.status(401).json({
        success: false,
        message: "Wrong password"
      });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: "30d" }
    );

    res.json({
      success: true,
      token: token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

// JWT MIDDLEWARE
function verifyToken(req, res, next) {
  const header = req.headers["authorization"];

  if (!header) {
    return res.status(401).json({
      message: "Token required"
    });
  }

  const token = header.split(" ")[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({
      message: "Invalid Token"
    });
  }
}

// ADD NOTE
app.post("/api/notes", verifyToken, async (req, res) => {
  try {
    const { title, content, description, category } = req.body;
    const noteContent = content ?? description ?? "";

    await db.query(
      `INSERT INTO notes (user_id, title, content, category)
       VALUES(?,?,?,?)`,
      [req.user.id, title, noteContent, category || "Personal"]
    );

    res.json({
      success: true,
      message: "Note Saved"
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

// GET ALL NOTES
app.get("/api/notes", verifyToken, async (req, res) => {
  try {
    const [notes] = await db.query(
      `SELECT * FROM notes
       WHERE user_id=?
       ORDER BY id DESC`,
      [req.user.id]
    );

    res.json({
      success: true,
      data: notes
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

// GET NOTE BY ID
app.get("/api/notes/:id", verifyToken, async (req, res) => {
  try {
    const [notes] = await db.query(
      `SELECT * FROM notes
       WHERE id=? AND user_id=?`,
      [req.params.id, req.user.id]
    );

    if (notes.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Note not found or access denied"
      });
    }

    res.json({
      success: true,
      data: notes[0]
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

// UPDATE NOTE
app.put("/api/notes/:id", verifyToken, async (req, res) => {
  try {
    const id = req.params.id;
    const { title, content, description, category } = req.body;
    const noteContent = content ?? description ?? "";

    const [result] = await db.query(
      `UPDATE notes
       SET title=?, content=?, category=?
       WHERE id=? AND user_id=?`,
      [title, noteContent, category || "Personal", id, req.user.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: "Note not found or access denied"
      });
    }

    res.json({
      success: true,
      message: "Updated"
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

// DELETE NOTE
app.delete("/api/notes/:id", verifyToken, async (req, res) => {
  try {
    const [result] = await db.query(
      `DELETE FROM notes
       WHERE id=? AND user_id=?`,
      [req.params.id, req.user.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: "Note not found or access denied"
      });
    }

    res.json({
      success: true,
      message: "Deleted"
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log("NotesFlow API Running on port " + PORT);
});
