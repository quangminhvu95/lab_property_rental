require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

// ===== DB =====
mongoose.connect(process.env.MONGO_URI);

// ===== Models =====
const User = mongoose.model("User", {
  username: String,
  password: String,
  role: String
});

const Booking = mongoose.model("Booking", {
  user: String,
  equipment: String,
  start: Date,
  end: Date,
  status: String
});

// ===== Middleware =====
function auth(req, res, next) {
  const token = req.headers.authorization;
  if (!token) return res.sendStatus(401);

  try {
    req.user = jwt.verify(token, "secret");
    next();
  } catch {
    res.sendStatus(403);
  }
}

// ===== Register =====
app.post("/register", async (req, res) => {
  const hash = await bcrypt.hash(req.body.password, 10);
  const user = await User.create({
    username: req.body.username,
    password: hash,
    role: "student"
  });
  res.json(user);
});

// ===== Login =====
app.post("/login", async (req, res) => {
  const user = await User.findOne({ username: req.body.username });
  if (!user) return res.sendStatus(404);

  const ok = await bcrypt.compare(req.body.password, user.password);
  if (!ok) return res.sendStatus(401);

  const token = jwt.sign({ id: user._id, role: user.role }, "secret");
  res.json({ token });
});

// ===== Create Booking =====
app.post("/bookings", auth, async (req, res) => {
  const { equipment, start, end } = req.body;

  // check trùng lịch
  const conflict = await Booking.findOne({
    equipment,
    $or: [
      { start: { $lt: end }, end: { $gt: start } }
    ]
  });

  if (conflict) {
    return res.status(400).json({ error: "Trùng lịch" });
  }

  const booking = await Booking.create({
    user: req.user.id,
    equipment,
    start,
    end,
    status: "pending"
  });

  res.json(booking);
});

// ===== Admin approve =====
app.put("/bookings/:id", auth, async (req, res) => {
  if (req.user.role !== "admin") return res.sendStatus(403);

  await Booking.findByIdAndUpdate(req.params.id, {
    status: req.body.status
  });

  res.json({ success: true });
});

app.listen(3000, () => {
  console.log("🚀 Server đang chạy tại http://localhost:3000");
});

app.get("/", (req, res) => {
  res.send("Server OK");
});