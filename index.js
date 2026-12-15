require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const db = require("./db");
const { firebaseAuth } = require("./firebase");

const app = express();

const PORT = Number(process.env.PORT) || 3002;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
    console.error("JWT_SECRET environment variable is missing!");
    process.exit(1);
}

app.use(cors());
app.use(express.json());

// ==========================================
// TEST API
// ==========================================

app.get("/", (req, res) => {
    res.json({
        success: true,
        message: "NotesFlow API Running"
    });
});

// ==========================================
// REGISTER
// ==========================================

app.post("/api/register", async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                success: false,
                message: "All fields required"
            });
        }

        const normalizedEmail = String(email).trim().toLowerCase();

        const [existingUsers] = await db.query(
            "SELECT id FROM users WHERE email = ?",
            [normalizedEmail]
        );

        if (existingUsers.length > 0) {
            return res.status(409).json({
                success: false,
                message: "Email already registered"
            });
        }

        const hashPassword = await bcrypt.hash(password, 10);

        await db.query(
            "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
            [String(name).trim(), normalizedEmail, hashPassword]
        );

        res.status(201).json({
            success: true,
            message: "Register Successful"
        });

    } catch (error) {
        console.error("Register Error:", error.code || "", error.message);

        res.status(500).json({
            success: false,
            message: "Registration failed"
        });
    }
});

// ==========================================
// EMAIL + PASSWORD LOGIN
// ==========================================

app.post("/api/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                success: false,
                message: "Email and password required"
            });
        }

        const normalizedEmail = String(email).trim().toLowerCase();

        const [users] = await db.query(
            `SELECT id, name, email, password
             FROM users
             WHERE email = ?`,
            [normalizedEmail]
        );

        if (users.length === 0) {
            return res.status(401).json({
                success: false,
                message: "User not found"
            });
        }

        const user = users[0];

        if (!user.password) {
            return res.status(401).json({
                success: false,
                message: "Please login using your social account"
            });
        }

        const match = await bcrypt.compare(password, user.password);

        if (!match) {
            return res.status(401).json({
                success: false,
                message: "Wrong password"
            });
        }

        const token = jwt.sign(
            {
                id: user.id,
                email: user.email
            },
            JWT_SECRET,
            {
                expiresIn: "30d"
            }
        );

        res.json({
            success: true,
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email
            }
        });

    } catch (error) {
        console.error("Login Error:", error.code || "", error.message);

        res.status(500).json({
            success: false,
            message: "Login failed"
        });
    }
});

// ==========================================
// GOOGLE + FACEBOOK SOCIAL LOGIN
// ==========================================

app.post("/api/social-login", async (req, res) => {
    try {
        const { idToken } = req.body;

        if (!idToken || typeof idToken !== "string") {
            return res.status(400).json({
                success: false,
                message: "Firebase ID Token required"
            });
        }

        // Verify Firebase ID Token on backend
        const decodedToken = await firebaseAuth.verifyIdToken(idToken);

        const firebaseUid = decodedToken.uid;

        const email = decodedToken.email
            ? decodedToken.email.trim().toLowerCase()
            : null;

        const provider = decodedToken.firebase?.sign_in_provider;

        // Allow only Google and Facebook
        if (!["google.com", "facebook.com"].includes(provider)) {
            return res.status(403).json({
                success: false,
                message: "Only Google and Facebook login allowed"
            });
        }

        if (!email) {
            return res.status(400).json({
                success: false,
                message: "Email is required for social login"
            });
        }

        // Find user using Firebase UID
        let [users] = await db.query(
            `SELECT id, name, email, firebase_uid
             FROM users
             WHERE firebase_uid = ?`,
            [firebaseUid]
        );

        let user;

        if (users.length > 0) {

            // Existing Firebase user
            user = users[0];

        } else {

            // Find account using verified email
            const [existingUsers] = await db.query(
                `SELECT id, name, email, firebase_uid
                 FROM users
                 WHERE email = ?`,
                [email]
            );

            if (existingUsers.length > 0) {

                const existingUser = existingUsers[0];

                // Do not link an unverified email
                if (!decodedToken.email_verified) {
                    return res.status(409).json({
                        success: false,
                        message: "Please verify your email before linking this account"
                    });
                }

                // Do not overwrite another Firebase UID
                if (
                    existingUser.firebase_uid &&
                    existingUser.firebase_uid !== firebaseUid
                ) {
                    return res.status(409).json({
                        success: false,
                        message: "This email is linked to another social account"
                    });
                }

                // Link existing account with Firebase UID
                await db.query(
                    `UPDATE users
                     SET firebase_uid = ?
                     WHERE id = ?`,
                    [firebaseUid, existingUser.id]
                );

                user = {
                    ...existingUser,
                    firebase_uid: firebaseUid
                };

            } else {

                // Create new social account
                const name = (
                    decodedToken.name || email.split("@")[0]
                ).substring(0, 100);

                const [result] = await db.query(
                    `INSERT INTO users
                     (name, email, password, firebase_uid)
                     VALUES (?, ?, NULL, ?)`,
                    [
                        name,
                        email,
                        firebaseUid
                    ]
                );

                user = {
                    id: result.insertId,
                    name,
                    email,
                    firebase_uid: firebaseUid
                };
            }
        }

        // Generate NotesFlow backend JWT
        const token = jwt.sign(
            {
                id: user.id,
                email: user.email
            },
            JWT_SECRET,
            {
                expiresIn: "30d"
            }
        );

        return res.status(200).json({
            success: true,
            message: "Social login successful",
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email
            }
        });

    } catch (error) {
        console.error(
            "Social Login Error:",
            error.code || "",
            error.message
        );

        return res.status(401).json({
            success: false,
            message: "Social authentication failed"
        });
    }
});

// ==========================================
// JWT MIDDLEWARE
// ==========================================

function verifyToken(req, res, next) {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
        return res.status(401).json({
            success: false,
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
            success: false,
            message: "Invalid or expired token"
        });
    }
}

// ==========================================
// GET USER PROFILE
// ==========================================

app.get("/api/profile", verifyToken, async (req, res) => {
    try {
        const [users] = await db.query(
            `SELECT id, name, email
             FROM users
             WHERE id = ?`,
            [req.user.id]
        );

        if (users.length === 0) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        return res.status(200).json({
            success: true,
            message: "Profile fetched successfully",
            user: users[0]
        });

    } catch (error) {
        console.error("Get Profile Error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Could not fetch profile"
        });
    }
});

// ==========================================
// UPDATE USER PROFILE
// ==========================================

app.put("/api/profile", verifyToken, async (req, res) => {
    try {
        const { name, email } = req.body;

        if (!name || !email) {
            return res.status(400).json({
                success: false,
                message: "Name and email are required"
            });
        }

        const normalizedName = String(name).trim();
        const normalizedEmail = String(email).trim().toLowerCase();

        if (normalizedName.length < 2) {
            return res.status(400).json({
                success: false,
                message: "Name must contain at least 2 characters"
            });
        }

        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

        if (!emailRegex.test(normalizedEmail)) {
            return res.status(400).json({
                success: false,
                message: "Please enter a valid email"
            });
        }

        const [existingUsers] = await db.query(
            `SELECT id FROM users
             WHERE email = ? AND id != ?`,
            [normalizedEmail, req.user.id]
        );

        if (existingUsers.length > 0) {
            return res.status(409).json({
                success: false,
                message: "Email already registered by another user"
            });
        }

        await db.query(
            `UPDATE users
             SET name = ?, email = ?
             WHERE id = ?`,
            [
                normalizedName,
                normalizedEmail,
                req.user.id
            ]
        );

        const [updatedUsers] = await db.query(
            `SELECT id, name, email
             FROM users
             WHERE id = ?`,
            [req.user.id]
        );

        if (updatedUsers.length === 0) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        return res.status(200).json({
            success: true,
            message: "Profile updated successfully",
            user: updatedUsers[0]
        });

    } catch (error) {
        console.error(
            "Update Profile Error:",
            error.code || "",
            error.message
        );

        return res.status(500).json({
            success: false,
            message: "Could not update profile"
        });
    }
});

// ==========================================
// ADD NOTE
// ==========================================

app.post("/api/notes", verifyToken, async (req, res) => {
    try {
        const { title, content, description, category } = req.body;

        const noteContent = content ?? description ?? "";

        if (!title || !String(title).trim()) {
            return res.status(400).json({
                success: false,
                message: "Title required"
            });
        }

        const [result] = await db.query(
            `INSERT INTO notes
             (user_id, title, content, category)
             VALUES (?, ?, ?, ?)`,
            [
                req.user.id,
                String(title).trim(),
                noteContent,
                category || "Personal"
            ]
        );

        res.status(201).json({
            success: true,
            message: "Note Saved",
            id: result.insertId
        });

    } catch (error) {
        console.error("Add Note Error:", error.code || "", error.message);

        res.status(500).json({
            success: false,
            message: "Could not save note"
        });
    }
});

// ==========================================
// GET ALL NOTES
// ==========================================

app.get("/api/notes", verifyToken, async (req, res) => {
    try {
        const [notes] = await db.query(
            `SELECT * FROM notes
             WHERE user_id = ?
             ORDER BY id DESC`,
            [req.user.id]
        );

        res.json({
            success: true,
            data: notes
        });

    } catch (error) {
        console.error("Get Notes Error:", error.code || "", error.message);

        res.status(500).json({
            success: false,
            message: "Could not fetch notes"
        });
    }
});

// ==========================================
// GET NOTE BY ID
// ==========================================

app.get("/api/notes/:id", verifyToken, async (req, res) => {
    try {
        const [notes] = await db.query(
            `SELECT * FROM notes
             WHERE id = ? AND user_id = ?`,
            [
                req.params.id,
                req.user.id
            ]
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
        console.error("Get Note Error:", error.code || "", error.message);

        res.status(500).json({
            success: false,
            message: "Could not fetch note"
        });
    }
});

// ==========================================
// UPDATE NOTE
// ==========================================

app.put("/api/notes/:id", verifyToken, async (req, res) => {
    try {
        const id = req.params.id;

        const { title, content, description, category } = req.body;

        const noteContent = content ?? description ?? "";

        if (!title || !String(title).trim()) {
            return res.status(400).json({
                success: false,
                message: "Title required"
            });
        }

        const [result] = await db.query(
            `UPDATE notes
             SET title = ?, content = ?, category = ?
             WHERE id = ? AND user_id = ?`,
            [
                String(title).trim(),
                noteContent,
                category || "Personal",
                id,
                req.user.id
            ]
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
        console.error("Update Note Error:", error.code || "", error.message);

        res.status(500).json({
            success: false,
            message: "Could not update note"
        });
    }
});

// ==========================================
// DELETE NOTE
// ==========================================

app.delete("/api/notes/:id", verifyToken, async (req, res) => {
    try {
        const [result] = await db.query(
            `DELETE FROM notes
             WHERE id = ? AND user_id = ?`,
            [
                req.params.id,
                req.user.id
            ]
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
        console.error("Delete Note Error:", error.code || "", error.message);

        res.status(500).json({
            success: false,
            message: "Could not delete note"
        });
    }
});

// ==========================================
// START SERVER
// ==========================================

app.listen(PORT, "0.0.0.0", () => {
    console.log(`NotesFlow API Running on port ${PORT}`);
});