const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();

// Middleware
app.use(cors());
app.use(express.json());

// MongoDB Connection
mongoose.connect(process.env.MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('MongoDB Connected'))
.catch(err => console.log('MongoDB Error:', err));

// User Schema
const userSchema = new mongoose.Schema({
  fullName: { type: String, required: true },
  email: { type: String },
  phone: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  isPhoneVerified: { type: Boolean, default: false },
  userType: { type: String, enum: ['groom', 'bride'] },
  createdAt: { type: Date, default: Date.now }
});

// Profile Schema
const profileSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  name: { type: String, required: true },
  dob: { type: Date },
  age: { type: Number },
  qualifications: { type: String, required: true },
  complexion: { type: String, required: true },
  height: { type: String, required: true },
  occupation: { type: String, required: true },
  hobbies: { type: String },
  sect: { type: String, required: true },
  fatherName: { type: String, required: true },
  fatherOccupation: { type: String },
  motherName: { type: String, required: true },
  motherOccupation: { type: String },
  brothersCount: { type: Number, default: 0 },
  sistersCount: { type: Number, default: 0 },
  siblingsDetails: { type: String },
  additionalInfo: { type: String },
  createdAt: { type: Date, default: Date.now }
});

// Partner Preferences Schema
const preferencesSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  preferredComplexion: { type: String },
  preferredHeightMin: { type: String },
  preferredHeightMax: { type: String },
  preferredQualifications: { type: String },
  preferredSect: { type: String },
  preferredOtherRequirements: { type: String },
  createdAt: { type: Date, default: Date.now }
});

// OTP Storage Schema (In production, use Redis or similar)
const otpSchema = new mongoose.Schema({
  phone: { type: String, required: true },
  otp: { type: String, required: true },
  createdAt: { type: Date, default: Date.now, expires: 300 } // 5 minutes expiry
});

const User = mongoose.model('User', userSchema);
const Profile = mongoose.model('Profile', profileSchema);
const Preferences = mongoose.model('Preferences', preferencesSchema);
const OTP = mongoose.model('OTP', otpSchema);

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this';

// Middleware to verify JWT
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Invalid token' });
    }
    req.user = user;
    next();
  });
};

// Routes

// Send OTP
app.post('/api/auth/send-otp', async (req, res) => {
  try {
    const { phone } = req.body;

    if (!phone) {
      return res.status(400).json({ message: 'Phone number is required' });
    }

    // Generate 6-digit OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString();

    // Delete any existing OTP for this phone
    await OTP.deleteMany({ phone });

    // Save new OTP
    await OTP.create({ phone, otp });

    // In production, integrate with SMS service (Twilio, AWS SNS, etc.)
    console.log(`OTP for ${phone}: ${otp}`);
    
    // For development, return OTP (REMOVE IN PRODUCTION!)
    res.json({ 
      message: 'OTP sent successfully',
      otp: process.env.NODE_ENV === 'development' ? otp : undefined 
    });
  } catch (error) {
    console.error('Send OTP Error:', error);
    res.status(500).json({ message: 'Error sending OTP' });
  }
});

// Verify OTP
app.post('/api/auth/verify-otp', async (req, res) => {
  try {
    const { phone, otp } = req.body;

    if (!phone || !otp) {
      return res.status(400).json({ message: 'Phone and OTP are required' });
    }

    // Find OTP
    const otpRecord = await OTP.findOne({ phone, otp });

    if (!otpRecord) {
      return res.status(400).json({ message: 'Invalid or expired OTP' });
    }

    // Delete OTP after verification
    await OTP.deleteOne({ _id: otpRecord._id });

    res.json({ message: 'OTP verified successfully', verified: true });
  } catch (error) {
    console.error('Verify OTP Error:', error);
    res.status(500).json({ message: 'Error verifying OTP' });
  }
});

// Signup
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { fullName, email, phone, password, otpVerified } = req.body;

    // Validation
    if (!fullName || !phone || !password) {
      return res.status(400).json({ message: 'Full name, phone, and password are required' });
    }

    if (password.length < 8) {
      return res.status(400).json({ message: 'Password must be at least 8 characters' });
    }

    // Check if user exists
    const existingUser = await User.findOne({ phone });
    if (existingUser) {
      return res.status(400).json({ message: 'Phone number already registered' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const user = await User.create({
      fullName,
      email,
      phone,
      password: hashedPassword,
      isPhoneVerified: otpVerified || false
    });

    // Generate JWT
    const token = jwt.sign(
      { userId: user._id, phone: user.phone },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.status(201).json({
      message: 'User created successfully',
      token,
      userId: user._id
    });
  } catch (error) {
    console.error('Signup Error:', error);
    res.status(500).json({ message: 'Error creating user' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { phone, password } = req.body;

    if (!phone || !password) {
      return res.status(400).json({ message: 'Phone and password are required' });
    }

    // Find user
    const user = await User.findOne({ phone });
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    // Check password
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    // Generate JWT
    const token = jwt.sign(
      { userId: user._id, phone: user.phone },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      message: 'Login successful',
      token,
      userId: user._id,
      userType: user.userType
    });
  } catch (error) {
    console.error('Login Error:', error);
    res.status(500).json({ message: 'Error logging in' });
  }
});

// Update User Type
app.put('/api/auth/user-type', authenticateToken, async (req, res) => {
  try {
    const { userType } = req.body;

    if (!['groom', 'bride'].includes(userType)) {
      return res.status(400).json({ message: 'Invalid user type' });
    }

    await User.findByIdAndUpdate(req.user.userId, { userType });

    res.json({ message: 'User type updated successfully' });
  } catch (error) {
    console.error('Update User Type Error:', error);
    res.status(500).json({ message: 'Error updating user type' });
  }
});

// Create Profile
app.post('/api/profile', authenticateToken, async (req, res) => {
  try {
    const profileData = {
      userId: req.user.userId,
      ...req.body
    };

    // Check if profile exists
    const existingProfile = await Profile.findOne({ userId: req.user.userId });
    
    if (existingProfile) {
      // Update existing profile
      const updatedProfile = await Profile.findOneAndUpdate(
        { userId: req.user.userId },
        profileData,
        { new: true }
      );
      return res.json({ message: 'Profile updated successfully', profile: updatedProfile });
    }

    // Create new profile
    const profile = await Profile.create(profileData);
    res.status(201).json({ message: 'Profile created successfully', profile });
  } catch (error) {
    console.error('Create Profile Error:', error);
    res.status(500).json({ message: 'Error creating profile' });
  }
});

// Get Profile
app.get('/api/profile', authenticateToken, async (req, res) => {
  try {
    const profile = await Profile.findOne({ userId: req.user.userId });
    
    if (!profile) {
      return res.status(404).json({ message: 'Profile not found' });
    }

    res.json({ profile });
  } catch (error) {
    console.error('Get Profile Error:', error);
    res.status(500).json({ message: 'Error fetching profile' });
  }
});

// Create/Update Partner Preferences
app.post('/api/preferences', authenticateToken, async (req, res) => {
  try {
    const preferencesData = {
      userId: req.user.userId,
      ...req.body
    };

    // Check if preferences exist
    const existingPreferences = await Preferences.findOne({ userId: req.user.userId });
    
    if (existingPreferences) {
      // Update existing preferences
      const updatedPreferences = await Preferences.findOneAndUpdate(
        { userId: req.user.userId },
        preferencesData,
        { new: true }
      );
      return res.json({ message: 'Preferences updated successfully', preferences: updatedPreferences });
    }

    // Create new preferences
    const preferences = await Preferences.create(preferencesData);
    res.status(201).json({ message: 'Preferences created successfully', preferences });
  } catch (error) {
    console.error('Create Preferences Error:', error);
    res.status(500).json({ message: 'Error creating preferences' });
  }
});

// Get Partner Preferences
app.get('/api/preferences', authenticateToken, async (req, res) => {
  try {
    const preferences = await Preferences.findOne({ userId: req.user.userId });
    
    if (!preferences) {
      return res.status(404).json({ message: 'Preferences not found' });
    }

    res.json({ preferences });
  } catch (error) {
    console.error('Get Preferences Error:', error);
    res.status(500).json({ message: 'Error fetching preferences' });
  }
});

// Get All Profiles (for matching)
app.get('/api/profiles', authenticateToken, async (req, res) => {
  try {
    const currentUser = await User.findById(req.user.userId);
    
    // Find opposite gender profiles
    const oppositeType = currentUser.userType === 'groom' ? 'bride' : 'groom';
    
    const users = await User.find({ userType: oppositeType }).select('_id');
    const userIds = users.map(u => u._id);
    
    const profiles = await Profile.find({ userId: { $in: userIds } })
      .populate('userId', 'fullName phone email userType');
    
    res.json({ profiles });
  } catch (error) {
    console.error('Get Profiles Error:', error);
    res.status(500).json({ message: 'Error fetching profiles' });
  }
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'OK', message: 'Server is running' });
});

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
