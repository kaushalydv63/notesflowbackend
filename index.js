require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { rateLimit } = require("express-rate-limit");
const { body, validationResult } = require("express-validator");
const db = require("./db");
const { firebaseAuth } = require("./firebase");

const app = express();

// Render proxy support
app.set("trust proxy", 1);

const PORT = Number(process.env.PORT) || 3002;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
    console.error("JWT_SECRET environment variable is missing!");
    process.exit(1);
}

// CORS Security Configuration
app.use(cors({
    origin: false,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"]
}));

// JSON body size limit
app.use(express.json({
    limit: "10kb"
}));

app.use(express.static("public"));

// General API Rate Limiter
const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 300,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        success: false,
        message: "Too many requests. Please try again later."
    }
});


// Authentication Rate Limiter
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,

    // Maximum 20 authentication requests per IP
    limit: 20,

    standardHeaders: "draft-8",
    legacyHeaders: false,

    skipSuccessfulRequests: false,
    skipFailedRequests: false,

    handler: (req, res) => {
        console.log("AUTH RATE LIMIT REACHED");
        console.log("Client IP:", req.ip);

        return res.status(429).json({
            success: false,
            message: "Too many authentication attempts. Please try again after 15 minutes."
        });
    }
});


// Apply general limiter to all APIs
app.use(generalLimiter);

// Input Validation Error Handler
const handleValidationErrors = (req, res, next) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
        return res.status(400).json({
            success: false,
            message: "Invalid input data",
            errors: errors.array().map(error => ({
                field: error.path,
                message: error.msg
            }))
        });
    }

    next();
};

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


// ==========================================
// REGISTER WITH INPUT VALIDATION
// ==========================================

app.post(
    "/api/register",
    authLimiter,

    [
        body("name")
            .trim()
            .notEmpty()
            .withMessage("Name is required")
            .isLength({ min: 2, max: 100 })
            .withMessage("Name must be 2 to 100 characters"),

        body("email")
            .trim()
            .notEmpty()
            .withMessage("Email is required")
            .isEmail()
            .withMessage("Please enter a valid email")
            .normalizeEmail()
            .isLength({ max: 255 })
            .withMessage("Email is too long"),

        body("password")
            .isString()
            .withMessage("Password must be text")
            .isLength({ min: 8, max: 72 })
            .withMessage("Password must be 8 to 72 characters")
    ],

    handleValidationErrors,

    async (req, res) => {
        try {
            const { name, email, password } = req.body;

            const normalizedEmail = email.trim().toLowerCase();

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
                [
                    name.trim(),
                    normalizedEmail,
                    hashPassword
                ]
            );

            return res.status(201).json({
                success: true,
                message: "Register Successful"
            });

        } catch (error) {
            console.error(
                "Register Error:",
                error.code || "",
                error.message
            );

            return res.status(500).json({
                success: false,
                message: "Registration failed"
            });
        }
    }
);




// ==========================================
// EMAIL + PASSWORD LOGIN WITH VALIDATION
// ==========================================


app.post(
    "/api/social-login",
    authLimiter,

    [
        body("idToken")
            .notEmpty()
            .withMessage("Firebase ID Token required")
            .bail()
            .isString()
            .withMessage("Firebase ID Token must be text")
            .bail()
            .isJWT()
            .withMessage("Invalid Firebase ID Token format")
    ],

    handleValidationErrors,

    async (req, res) => {
        try {
            const { idToken } = req.body;

            // Verify Firebase ID Token
            const decodedToken =
                await firebaseAuth.verifyIdToken(idToken);

            const firebaseUid = decodedToken.uid;

            const email = decodedToken.email
                ? decodedToken.email.trim().toLowerCase()
                : null;

            const provider =
                decodedToken.firebase?.sign_in_provider;

            // Allow only Google and Facebook
            if (
                !["google.com", "facebook.com"].includes(provider)
            ) {
                return res.status(403).json({
                    success: false,
                    message: "Only Google and Facebook login allowed"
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
                user = users[0];

            } else {

                // Find existing account only if email exists
                let existingUsers = [];

                if (email) {
                    const [rows] = await db.query(
                        `SELECT id, name, email, firebase_uid
                         FROM users
                         WHERE email = ?`,
                        [email]
                    );

                    existingUsers = rows;
                }

                if (existingUsers.length > 0) {

                    const existingUser = existingUsers[0];

                    if (!decodedToken.email_verified) {
                        return res.status(409).json({
                            success: false,
                            message:
                                "Please verify your email before linking this account"
                        });
                    }

                    if (
                        existingUser.firebase_uid &&
                        existingUser.firebase_uid !== firebaseUid
                    ) {
                        return res.status(409).json({
                            success: false,
                            message:
                                "This email is linked to another social account"
                        });
                    }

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
                        decodedToken.name ||
                        (email ? email.split("@")[0] : null) ||
                        `User_${firebaseUid.substring(0, 8)}`
                    ).trim().substring(0, 100);

                    const [result] = await db.query(
                        `INSERT INTO users
                         (name, email, password, firebase_uid)
                         VALUES (?, ?, NULL, ?)`,
                        [name, email, firebaseUid]
                    );

                    user = {
                        id: result.insertId,
                        name,
                        email,
                        firebase_uid: firebaseUid
                    };
                }
            }

            // Generate NotesFlow JWT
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
    }
);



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