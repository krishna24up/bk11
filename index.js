// ================= LOAD ENV =================
require("dotenv").config();
app.get("/", (req, res) => {
    res.send("Backend Running Successfully ");
});
// ================= IMPORTS =================
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

// ================= APP INIT =================
const app = express();
app.use(express.json());
app.use(cors());

// ================= ENV CONFIG =================
const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET;

// ================= BASIC ROUTE =================
// For browser testing
app.get("/", (req, res) => {
    res.send("Backend Running Successfully 🚀");
});

// ================= DATABASE =================
mongoose.connect(MONGO_URI)
.then(() => console.log("MongoDB Connected"))
.catch(err => console.log("Mongo Error:", err));

// ================= MODEL =================
const studentSchema = new mongoose.Schema({
    name: {
        type: String,
        required: true
    },
    email: {
        type: String,
        required: true,
        unique: true
    },
    password: {
        type: String,
        required: true
    },
    course: {
        type: String,
        required: true
    }
});

const Student = mongoose.model("Student", studentSchema);

// ================= AUTH MIDDLEWARE =================
function authMiddleware(req, res, next) {
    const token = req.headers["authorization"];

    if (!token) {
        return res.status(401).json({ message: "Unauthorized: No Token" });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded; // contains user id
        next();
    } catch (err) {
        return res.status(401).json({ message: "Unauthorized: Invalid Token" });
    }
}

// ================= REGISTER =================
app.post("/api/register", async (req, res) => {
    try {
        const { name, email, password, course } = req.body;

        // Check duplicate email
        const existing = await Student.findOne({ email });
        if (existing) {
            return res.status(400).json({ message: "Email already exists" });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create user
        const user = new Student({
            name,
            email,
            password: hashedPassword,
            course
        });

        await user.save();

        res.status(201).json({ message: "Registration successful" });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ================= LOGIN =================
app.post("/api/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        // Check user
        const user = await Student.findOne({ email });
        if (!user) {
            return res.status(400).json({ message: "Invalid credentials" });
        }

        // Compare password
        const match = await bcrypt.compare(password, user.password);
        if (!match) {
            return res.status(400).json({ message: "Invalid credentials" });
        }

        // Generate JWT
        const token = jwt.sign(
            { id: user._id },
            JWT_SECRET,
            { expiresIn: "1d" }
        );

        res.json({
            message: "Login successful",
            token,
            user
        });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ================= UPDATE PASSWORD =================
app.put("/api/update-password", authMiddleware, async (req, res) => {
    try {
        const { oldPassword, newPassword } = req.body;

        const user = await Student.findById(req.user.id);

        // Verify old password
        const match = await bcrypt.compare(oldPassword, user.password);
        if (!match) {
            return res.status(400).json({ message: "Old password incorrect" });
        }

        // Hash new password
        user.password = await bcrypt.hash(newPassword, 10);
        await user.save();

        res.json({ message: "Password updated successfully" });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ================= UPDATE COURSE =================
app.put("/api/update-course", authMiddleware, async (req, res) => {
    try {
        const { course } = req.body;

        const user = await Student.findById(req.user.id);
        user.course = course;

        await user.save();

        res.json({ message: "Course updated successfully" });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ================= GET DASHBOARD (PROTECTED) =================
app.get("/api/dashboard", authMiddleware, async (req, res) => {
    try {
        const user = await Student.findById(req.user.id).select("-password");
        res.json(user);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ================= LOGOUT =================
// (Handled in frontend by removing token, but API added for completeness)
app.post("/api/logout", (req, res) => {
    res.json({ message: "Logout successful (client must delete token)" });
});

// ================= SERVER =================
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});