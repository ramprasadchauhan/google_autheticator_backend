import express from 'express';
import cors from 'cors';
import speakeasy from 'speakeasy';
import QRCode from 'qrcode';

const app = express();
const PORT = 5000;

// Middleware
app.use(cors());
app.use(express.json());

// Store secrets in memory (in production, use a database)
let userSecrets = {};

// Generate secret and QR code
app.post('/api/generate-secret', async (req, res) => {
    const { username } = req.body;
    if (!username) {
        return res.status(400).json({ error: 'Username is required' });
    }

    try {
        // Generate a secret key
        const secret = speakeasy.generateSecret({
            name: `GoogleAuthenticator (${username})`,
            issuer: 'MyApp'
        });

        // Store the secret
        userSecrets[username] = {
            secret: secret.base32,
            tempSecret: secret.base32
        };

        // Generate QR code as data URL
        const qrCodeUrl = await QRCode.toDataURL(secret.otpauth_url);

        res.json({
            secret: secret.base32,
            qrCode: qrCodeUrl,
            message: 'Secret generated successfully'
        });
    } catch (error) {
        console.error('Error generating secret:', error);
        res.status(500).json({ error: 'Failed to generate secret' });
    }
});

// Verify token
app.post('/api/verify-token', (req, res) => {
    const { username, token } = req.body;

    if (!username || !token) {
        return res.status(400).json({ error: 'Username and token are required' });
    }

    const userSecret = userSecrets[username];

    if (!userSecret) {
        return res.status(404).json({ error: 'User not found. Please generate a secret first.' });
    }

    // Verify the token
    const verified = speakeasy.totp.verify({
        secret: userSecret.secret,
        encoding: 'base32',
        token: token,
        window: 1
    });

    if (verified) {
        // Promote temp secret to permanent
        if (userSecret.tempSecret) {
            userSecrets[username].secret = userSecret.tempSecret;
            delete userSecrets[username].tempSecret;
        }

        res.json({
            verified: true,
            message: 'Token verified successfully!'
        });
    } else {
        res.json({
            verified: false,
            message: 'Invalid token. Please try again.'
        });
    }
});

// Get current token for a user
app.get('/api/get-token/:username', (req, res) => {
    const { username } = req.params;

    const userSecret = userSecrets[username];

    if (!userSecret) {
        return res.status(404).json({ error: 'User not found' });
    }

    const token = speakeasy.totp({
        secret: userSecret.secret,
        encoding: 'base32'
    });

    res.json({ token });
});

// Start server
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});
