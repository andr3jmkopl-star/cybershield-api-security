const express = require('express');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

app.use(helmet({
    contentSecurityPolicy: false
}));

const allowedOrigins = ['http://localhost:3000', 'https://cybershield.ru'];

const corsOptions = {
    origin: function (origin, callback) {
        if (!origin) return callback(null, true);
        if (allowedOrigins.indexOf(origin) !== -1) {
            callback(null, true);
        } else {
            callback(new Error('Доступ запрещен политикой CORS'));
        }
    },
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key'],
    credentials: true,
    maxAge: 86400
};

app.use(cors(corsOptions));

const globalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: { error: 'Слишком много запросов', message: 'Повторите через 15 минут' },
    standardHeaders: true,
    legacyHeaders: false
});

const strictLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: { error: 'Превышен лимит попыток', message: 'Подождите 15 минут' },
    skipSuccessfulRequests: true
});

const contactLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 3,
    message: { error: 'Лимит сообщений исчерпан', message: 'Не более 3 сообщений в час' }
});

app.use('/api/', globalLimiter);
app.use('/api/auth/login', strictLimiter);
app.use('/api/contact', contactLimiter);

app.get('/api/public/info', (req, res) => {
    res.json({
        status: 'success',
        data: {
            company: 'CyberShield',
            version: '1.0.0',
            features: ['Rate Limiting', 'CORS Protection', 'Helmet Security']
        },
        timestamp: new Date().toISOString()
    });
});

app.get('/api/security/stats', (req, res) => {
    const apiKey = req.headers['x-api-key'];
    if (!apiKey || apiKey !== 'cybershield-secure-key-2024') {
        return res.status(401).json({ error: 'Недействительный API ключ' });
    }
    res.json({
        status: 'success',
        data: {
            attacksBlocked: 15423,
            activeThreats: 12,
            protectedEndpoints: 47,
            last24Hours: { rateLimitHits: 892, corsBlocks: 45 }
        }
    });
});

app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    if (username === 'admin@cybershield.ru' && password === 'SecurePass123!') {
        res.json({ status: 'success', token: 'demo_token_12345', user: { name: 'Admin', role: 'administrator' } });
    } else {
        res.status(401).json({ error: 'Ошибка авторизации', message: 'Неверные учетные данные' });
    }
});

app.post('/api/contact', (req, res) => {
    const { name, email, message } = req.body;
    if (!name || !email || !message) {
        return res.status(400).json({ error: 'Неверный запрос', message: 'Все поля обязательны' });
    }
    console.log(`Новое сообщение от ${name} (${email}): ${message}`);
    res.json({ status: 'success', message: 'Ваше сообщение отправлено. Мы свяжемся с вами.' });
});

app.get('/api/test/rate-limit', globalLimiter, (req, res) => {
    res.json({ message: 'Лимит не превышен', remaining: req.rateLimit.remaining });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Сервер запущен на http://localhost:${PORT}`);
    console.log('Активные защиты:');
    console.log('- Rate Limiting: 100 запросов / 15 минут');
    console.log('- CORS: только доверенные домены');
    console.log('- Strict Limiter для логина: 5 попыток');
    console.log('- Contact Limiter: 3 сообщения в час');
});