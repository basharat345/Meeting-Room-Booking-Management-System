require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const validator = require('validator');
const nodemailer = require('nodemailer');
const bcrypt = require('bcryptjs');
const moment = require('moment');
const crypto = require('crypto');
const path = require('path');

const app = express();

// ========================
// SECURITY & MIDDLEWARE
// ========================
app.use(helmet({ contentSecurityPolicy: false })); // Disabled CSP for inline EJS scripts/styles ease
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 200, standardHeaders: true, legacyHeaders: false });
app.use(limiter);

// Session Management with MongoDB Store
const sessionMiddleware = session({
  secret: process.env.SESSION_SECRET || 'corporate_booking_secret',
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({ mongoUrl: process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/meeting_booking', collectionName: 'sessions' })
});
app.use(sessionMiddleware);

// Manual CSRF Protection
app.use((req, res, next) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  res.locals.csrfToken = req.session.csrfToken;
  next();
});
function csrfProtect(req, res, next) {
  if (['POST', 'PUT', 'DELETE'].includes(req.method)) {
    if (req.body.csrfToken !== req.session.csrfToken) return res.status(403).json({ error: 'CSRF validation failed' });
  }
  next();
}

// ========================
// DATABASE CONNECTION
// ========================
mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/meeting_booking')
  .then(() => console.log('✅ MongoDB Connected'))
  .catch(err => console.error('❌ MongoDB Error:', err));

const BookingSchema = new mongoose.Schema({
  department: { type: String, required: true, trim: true },
  venue: { type: String, required: true },
  pod: { type: String, default: null },
  date: { type: String, required: true },
  startTime: { type: String, required: true },
  endTime: { type: String, required: true },
  purpose: { type: String, required: true, trim: true },
  participants: { type: Number, required: true, min: 1 },
  requestedBy: { type: String, required: true, trim: true },
  email: { type: String, required: true },
  phone: { type: String, required: true },
  notes: { type: String, default: '' },
  status: { type: String, default: 'Pending', enum: ['Pending', 'Approved', 'Rejected'] },
  createdAt: { type: Date, default: Date.now }
});
const Booking = mongoose.model('Booking', BookingSchema);

// ========================
// EMAIL CONFIGURATION
// ========================
let transporter;
async function sendEmail(mailOptions) {
  if (!transporter) {
    if (process.env.SMTP_HOST) {
      transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: process.env.SMTP_PORT || 587, auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
    } else {
      const testAccount = await nodemailer.createTestAccount(); // Fallback for immediate testing
      transporter = nodemailer.createTransport({ host: 'smtp.ethereal.email', port: 587, auth: { user: testAccount.user, pass: testAccount.pass } });
      console.log('📧 Using Ethereal test account for emails');
    }
  }
  return transporter.sendMail(mailOptions);
}

// ========================
// ADMIN AUTHENTICATION
// ========================
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS_HASH = bcrypt.hashSync(process.env.ADMIN_PASS || 'admin123', 10);

function isAdmin(req, res, next) {
  if (req.session && req.session.isAdmin) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

// ========================
// ROUTES & REST APIs
// ========================
app.get('/', (req, res) => {
  res.render('index', { isAdmin: req.session.isAdmin, csrfToken: req.session.csrfToken });
});

// Create Booking (User)
app.post('/api/bookings', csrfProtect, async (req, res) => {
  try {
    const { department, venue, pod, date, startTime, endTime, purpose, participants, requestedBy, email, phone, notes } = req.body;
    
    // Validation
    if (!department || !venue || !date || !startTime || !endTime || !purpose || !participants || !requestedBy || !email || !phone)
      return res.status(400).json({ error: 'All required fields must be filled' });
    if (!validator.isEmail(email)) return res.status(400).json({ error: 'Invalid email format' });
    if (!validator.isMobilePhone(phone, 'any')) return res.status(400).json({ error: 'Invalid phone number' });
    if (moment(date).isBefore(moment().startOf('day'))) return res.status(400).json({ error: 'Date cannot be in the past' });
    if (startTime >= endTime) return res.status(400).json({ error: 'End Time must be greater than Start Time' });
    if (participants <= 0) return res.status(400).json({ error: 'Participants must be positive' });

    // Duplicate Prevention (Same venue, pod, date, overlapping time)
    const conflict = await Booking.findOne({
      venue, pod: pod || null, date,
      status: { $in: ['Pending', 'Approved'] },
      startTime: { $lt: endTime }, endTime: { $gt: startTime }
    });
    if (conflict) return res.status(409).json({ error: 'Selected room is already booked during the selected time. Please choose another room or time.' });

    const booking = new Booking({
      department: validator.escape(department), venue, pod: pod || null, date,
      startTime, endTime, purpose: validator.escape(purpose),
      participants, requestedBy: validator.escape(requestedBy),
      email, phone, notes: validator.escape(notes || '')
    });
    await booking.save();

    // Professional HTML Email
    const emailHtml = `
      <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; border: 1px solid #ddd; padding: 20px; border-radius: 10px;">
        <h2 style="background: linear-gradient(135deg, #4b6cb7, #182848); color: white; padding: 15px; text-align: center; border-radius: 5px;">Company Meeting Room Booking</h2>
        <p>A new booking request has been received:</p>
        <table style="width: 100%; border-collapse: collapse; margin-top: 10px;">
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Department</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.department}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Venue</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.venue} ${booking.pod ? '(' + booking.pod + ')' : ''}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Date</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.date}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Start Time</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.startTime}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">End Time</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.endTime}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Purpose</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.purpose}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Participants</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.participants}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Requested By</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.requestedBy}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Email</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.email}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Phone</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.phone}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #ddd; background: #f9f9f9; font-weight: bold;">Notes</td><td style="padding: 8px; border: 1px solid #ddd;">${booking.notes || 'N/A'}</td></tr>
        </table>
        <p style="margin-top: 20px; font-size: 12px; color: #777; text-align: center;">© Company Name. All rights reserved.</p>
      </div>`;

    await sendEmail({ from: '"System" <no-reply@company.com>', to: 'admin@company.com', subject: 'Meeting Room Booking Request', html: emailHtml });

    res.status(201).json({ message: 'Booking request has been sent successfully. The Administration Team will review your request and confirm availability via email.' });
  } catch (err) {
    res.status(500).json({ error: 'Server error processing booking' });
  }
});

// Availability Checker
app.get('/api/availability', async (req, res) => {
  try {
    const { venue, pod, date, startTime, endTime } = req.query;
    if (!venue || !date || !startTime || !endTime) return res.json({ available: true });
    const conflict = await Booking.findOne({ venue, pod: pod || null, date, status: { $in: ['Pending', 'Approved'] }, startTime: { $lt: endTime }, endTime: { $gt: startTime } });
    res.json({ available: !conflict });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Admin Login
app.post('/admin/login', csrfProtect, (req, res) => {
  const { username, password } = req.body;
  if (username === ADMIN_USER && bcrypt.compareSync(password, ADMIN_PASS_HASH)) {
    req.session.isAdmin = true;
    return res.json({ success: true });
  }
  res.status(401).json({ error: 'Invalid credentials' });
});

app.post('/admin/logout', (req, res) => {
  req.session.isAdmin = false;
  res.json({ success: true });
});

// Admin Dashboard Data & Stats
app.get('/api/admin/bookings', isAdmin, async (req, res) => {
  try {
    const filter = {};
    if (req.query.date) filter.date = req.query.date;
    if (req.query.department) filter.department = new RegExp(req.query.department, 'i');
    if (req.query.venue) filter.venue = req.query.venue;
    if (req.query.status) filter.status = req.query.status;

    const bookings = await Booking.find(filter).sort({ date: 1, startTime: 1 });
    const all = await Booking.find();
    
    const stats = {
      total: all.length,
      pending: all.filter(b => b.status === 'Pending').length,
      approved: all.filter(b => b.status === 'Approved').length,
      rejected: all.filter(b => b.status === 'Rejected').length,
      today: all.filter(b => b.date === moment().format('YYYY-MM-DD')).length,
      monthly: all.filter(b => b.date.startsWith(moment().format('YYYY-MM'))).length,
      mostBooked: Object.entries(all.reduce((acc, b) => { acc[b.venue] = (acc[b.venue] || 0) + 1; return acc; }, {})).sort((a,b)=>b[1]-a[1])[0]?.[0] || 'N/A'
    };
    res.json({ bookings, stats });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Admin Update Status
app.put('/api/admin/bookings/:id/status', isAdmin, csrfProtect, async (req, res) => {
  try {
    await Booking.findByIdAndUpdate(req.params.id, { status: req.body.status });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Admin Delete
app.delete('/api/admin/bookings/:id', isAdmin, csrfProtect, async (req, res) => {
  try {
    await Booking.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Server Start
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
