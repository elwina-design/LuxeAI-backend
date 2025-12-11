require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const bodyParser = require('body-parser');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const cookieParser = require('cookie-parser');
const { v4: uuidv4 } = require('uuid');
const nodemailer = require("nodemailer");

const app = express();
const PORT = process.env.PORT || 3001;
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET || 'replace_this_in_prod';
const N8N_WEBHOOK_URL = process.env.N8N_WEBHOOK_URL || null;
const MAX_GUEST_MESSAGES = parseInt(process.env.MAX_GUEST_MESSAGES || '4', 10);

app.use(cors({
  origin: ['http://localhost:3000'],
  credentials: true,
}));
app.use(bodyParser.json());
app.use(cookieParser());

mongoose.connect(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(() => console.log('MongoDB connected'))
  .catch(err => {
    console.error('MongoDB connection error:', err.message);
    process.exit(1);
  });

const { Schema, model } = mongoose;

const counterSchema = new Schema({
  _id: { type: String, required: true }, 
  seq: { type: Number, default: 0 }
});
const Counter = model('Counter', counterSchema);

async function getNextSequence(name) {
  const ret = await Counter.findOneAndUpdate(
    { _id: name },
    { $inc: { seq: 1 } },
    { new: true, upsert: true }
  );
  return ret.seq;
}

const userSchema = new Schema({
  sessionId: { type: String, unique: true, required: true },
  email: { type: String, unique: true, default: null },
  createdAt: { type: Date, default: Date.now }
});
const User = model('User', userSchema);

const messageSchema = new Schema({
  sender: { type: String, enum: ['user', 'ai'], required: true },
  content: { type: String, required: true },
  timestamp: { type: Date, default: Date.now }
});

const chatSchema = new Schema({
  chatId: { type: Number, required: true, index: true, unique: true },
  sessionId: { type: String, required: true, index: true },
  title: { type: String, default: 'New Chat' },
  messages: [messageSchema],
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});
const Chat = model('Chat', chatSchema);

const otpSchema = new Schema ({
  email: { type: String, requeired: true },
  otp: { type: String, required: true },
  createdAt: {type: Date, default: Date.now, expires: 300 }
});
const OTP = model('OTP', otpSchema); 

function authMiddleware(req, res, next) {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  if (!token) {
    req.auth = null;
    return next();
  }
  try {
    const verified = jwt.verify(token, JWT_SECRET);
    req.auth = verified; 
    next();
  } catch (err) {
    req.auth = null;
    next();
  }
}

async function getTotalMessagesForSession(sessionId) {
  const chats = await Chat.find({ sessionId }).select('messages');
  return chats.reduce((acc, c) => acc + (c.messages?.length || 0), 0);
}

function updateChatTitleIfNeeded(chat, userMessage) {
  if ((chat.messages.length <= 2) && (chat.title === 'New Chat' || chat.title === 'Welcome Chat')) {
    const trimmed = userMessage.content.trim();
    chat.title = trimmed.substring(0, 50) + (trimmed.length > 50 ? '...' : '');
  }
}

app.get('/api/session', async (req, res) => {
  try {
    const headerSession = req.header('x-session-id') || req.cookies?.sessionId;
    if (headerSession) {
      const existing = await User.findOne({ sessionId: headerSession });
      if (existing) {
        return res.json({ sessionId: existing.sessionId, email: existing.email });
      }
    }

    const newSession = uuidv4();
    await User.create({ sessionId: newSession, email: null });

    res.cookie('sessionId', newSession, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production', 
      maxAge: 1000 * 60 * 60 * 24 * 30
    });

    res.json({ sessionId: newSession, email: null });
  } catch (err) {
    console.error('session error', err);
    res.status(500).json({ message: 'Failed to create session' });
  }
});
app.post('/api/logout', (req, res) => {
  res.clearCookie('sessionId', { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' });
  res.json({ message: 'Logged out' });
});

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST || 'smtp.gmail.com',
  port: Number(process.env.SMTP_PORT) || 465,
  secure: true, 
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS 
  }
});

app.post('/api/send-otp', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: "Email is required" });

    const otp = Math.floor(100000 + Math.random() * 900000).toString();

    await OTP.deleteMany({ email }); 
    await OTP.create({ email, otp });

    await transporter.sendMail({
      to: email,
      subject: "Login OTP from Luxeveda",
      text: `Hello, Your OTP is ${otp}. Valid for 5 minutes.`,
    });

    res.json({ message: "OTP sent" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Failed to send OTP" });
  }
});

app.post("/api/verify-otp", async (req, res) => {
  try {
    const { email, otp } = req.body;

    const record = await OTP.findOne({ email });
    if (!record || record.otp !== otp)
      return res.status(400).json({ message: "Invalid OTP" });

    await OTP.deleteMany({ email });

    let user = await User.findOne({ email });

    if (!user) {
      user = await User.create({
        email,
        sessionId: uuidv4(),
      });
    }

    const token = jwt.sign(
      { email: user.email, sessionId: user.sessionId },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      token,
      email: user.email,
      sessionId: user.sessionId
    });

  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Verification failed" });
  }
});

app.get('/api/chat/list', async (req, res) => {
  try {
    const sessionId = req.header('x-session-id') || req.cookies?.sessionId || null;
    if (!sessionId) return res.status(401).json({ message: 'Missing sessionId' });

    const chats = await Chat.find({ sessionId }).select('chatId title updatedAt createdAt').sort({ updatedAt: -1 });
    res.json(chats);
  } catch (err) {
    console.error('chat list error', err);
    res.status(500).json({ message: 'Failed to fetch chats' });
  }
});

app.get('/api/chat/:chatId', async (req, res) => {
  try {
    const sessionId = req.header('x-session-id') || req.cookies?.sessionId || null;
    if (!sessionId) return res.status(401).json({ message: 'Missing sessionId' });

    const chatId = parseInt(req.params.chatId, 10);
    if (!chatId) return res.status(400).json({ message: 'Invalid chatId' });

    const chat = await Chat.findOne({ chatId, sessionId });
    if (!chat) return res.status(404).json({ message: 'Chat not found' });

    res.json(chat.messages);
  } catch (err) {
    console.error('get chat error', err);
    res.status(500).json({ message: 'Failed to fetch chat' });
  }
});

app.post('/api/chat', authMiddleware, async (req, res) => {
  try {
    let sessionId = req.header('x-session-id') || req.cookies?.sessionId || req.body.sessionId;
    if (req.auth?.sessionId) sessionId = req.auth.sessionId;

    if (!sessionId) return res.status(401).json({ message: 'Missing sessionId' });

    const { chatId: incomingChatId, message } = req.body;
    if (!message) return res.status(400).json({ message: 'Message is required' });

    const userDoc = await User.findOne({ sessionId });
    if (!userDoc) return res.status(401).json({ message: 'Invalid session' });

    const isGuest = !userDoc.email;
    if (isGuest) {
      const totalMessages = await getTotalMessagesForSession(sessionId);
      if (Math.floor(totalMessages / 2) >= MAX_GUEST_MESSAGES) {
        return res.status(403).json({ message: `You’ve used all your free questions. Please sign up to continue chatting with me 😊.` });
      }
    }

    let chat;
    if (incomingChatId) {
      chat = await Chat.findOne({ chatId: incomingChatId, sessionId });
      if (!chat) return res.status(404).json({ message: 'Chat not found' });
    } else {
      const num = await getNextSequence('chatId');
      chat = new Chat({ chatId: num, sessionId, messages: [], title: 'New Chat' });
    }

    const userMessage = { sender: 'user', content: message };
    chat.messages.push(userMessage);
    updateChatTitleIfNeeded(chat, userMessage);
    await chat.save();

    let aiText = 'I am currently unable to respond.';

    if (N8N_WEBHOOK_URL) {
      try {
        const n8nResp = await axios.post(N8N_WEBHOOK_URL, {
          query: message,
          sessionId
        }, { timeout: 30_000 });

        aiText = n8nResp.data?.output || (n8nResp.data?.message || aiText);
      } catch (err) {
        console.error('n8n call error', err.message || err);
        aiText = 'AI service unavailable. Try again later.';
      }
    } else {
      aiText = `Echo: ${message}`;
    }

    const aiMessage = { sender: 'ai', content: aiText };
    chat.messages.push(aiMessage);
    chat.updatedAt = Date.now();
    await chat.save();

    res.json({ aiResponse: aiText, chatId: chat.chatId });
  } catch (err) {
    console.error('chat post error', err);
    res.status(500).json({ message: 'Failed to process message' });
  }
});

app.post('/api/chat/new', async (req, res) => {
  try {
    const sessionId = req.header('x-session-id') || req.cookies?.sessionId || req.body.sessionId;
    if (!sessionId) return res.status(401).json({ message: 'Missing sessionId' });

    const userDoc = await User.findOne({ sessionId });
    if (!userDoc) return res.status(401).json({ message: 'Invalid session' });

    const num = await getNextSequence('chatId');
    const newChat = new Chat({ chatId: num, sessionId, messages: [], title: 'New Chat' });
    await newChat.save();

    res.status(201).json({ message: 'New chat created', chatId: newChat.chatId, createdAt: newChat.createdAt });
  } catch (err) {
    console.error('create new chat error', err);
    res.status(500).json({ message: 'Failed to create chat' });
  }
});

app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});
