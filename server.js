import 'dotenv/config';
import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET;

// Псевдо-база користувачів 
const users = [
    { id: 1, email: 'admin@example.com', password: 'admin123', role: 'admin' },
    { id: 2, email: 'user@example.com', password: 'user123', role: 'user' }
];

// --- MIDDLEWARES ---

// Middleware requireAuth
const requireAuth = (req, res, next) => {
    const header = req.headers.authorization || '';
    const [type, token] = header.split(' ');

    if (type !== 'Bearer' || !token) {
        return res.status(401).json({ error: 'Missing or invalid token format' });
    }

    try {
        // Валідація токена 
        req.user = jwt.verify(token, SECRET);
        next();
    } catch (error) {
        // Помилка валідації
        res.status(401).json({ error: 'Invalid or expired token' });
    }
};

// Middleware checkRole
const checkRole = (roles) => (req, res, next) => {
    const userRole = req.user?.role;
    
    if (!userRole || !roles.includes(userRole)) {
        return res.status(403).json({ error: 'Forbidden' });
    }
    next();
};

// --- МАРШРУТИ ---

//  Крок 1 /  Крок 2: POST /login 
app.post('/login', (req, res) => {
    const { email, password } = req.body || {};
    const user = users.find(x => x.email === email && x.password === password);

    if (!user) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Генерація JWT
    const payload = {
        sub: user.id, 
        role: user.role 
    };

    const token = jwt.sign(payload, SECRET, { expiresIn: '15m' }); 
    res.json({
        access_token: token,
        token_type: 'Bearer',
        expires_in: 900 
    });
});

//  Крок 2: GET /profile 
app.get('/profile', requireAuth, (req, res) => {
    res.json({
        user_id: req.user.sub, 
        role: req.user.role,
        message: 'Access granted. This is your profile data.'
    });
});

// Крок 3: DELETE /users/:id 
app.delete('/users/:id', 
    requireAuth, 
    checkRole(['admin']), 
    (req, res) => {
        res.json({ 
            message: `User ${req.params.id} deleted (demo). Role: ${req.user.role}`
        });
    }
);

// Обробка 404
app.use((req, res) => {
    res.status(404).json({ error: 'Not found' });
});

app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));