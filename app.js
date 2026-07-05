require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const db = require('./config/db');
const authAdmin = require('./middleware/authAdmin');
const nodemailer = require('nodemailer');



const app = express();

app.disable('x-powered-by');
app.set('trust proxy', 'loopback');

const allowedOrigins = new Set([
  'https://justinepalloleduc-avocat.fr',
  'https://www.justinepalloleduc-avocat.fr',
]);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.has(origin)) {
      return callback(null, true);
    }
    return callback(null, false);
  },
}));
app.use(express.json({ limit: '64kb' }));

function rateLimit({ windowMs, max }) {
  const hits = new Map();

  return (req, res, next) => {
    const now = Date.now();
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const bucket = hits.get(key) || [];
    const recent = bucket.filter((timestamp) => now - timestamp < windowMs);

    if (recent.length >= max) {
      return res.status(429).json({
        success: false,
        message: 'Trop de tentatives. Merci de reessayer plus tard.',
      });
    }

    recent.push(now);
    hits.set(key, recent);
    next();
  };
}

const contactLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 8 });
const adminLoginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });
const analyticsLimiter = rateLimit({ windowMs: 60 * 1000, max: 120 });

const uploadDir = path.join(__dirname, 'uploads', 'articles');

if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1e9);
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `article-${uniqueSuffix}${ext}`);
  },
});

const allowedImageTypes = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/gif',
]);

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 465),
  secure: process.env.SMTP_SECURE === 'true',
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

app.post('/api/contact', contactLimiter, async (req, res) => {
  const { lastname, firstname, email, phone, subject, message, consent } = req.body;

  if (!lastname || !firstname || !email || !subject || !message || !consent) {
    return res.status(400).json({
      success: false,
      message: 'Merci de renseigner tous les champs obligatoires.'
    });
  }

  const cleanEmail = String(email).trim();
  const cleanSubject = String(subject).replace(/[\r\n]+/g, ' ').trim().slice(0, 180);

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return res.status(400).json({
      success: false,
      message: 'Adresse email invalide.'
    });
  }

  try {
    await transporter.sendMail({
      from: process.env.CONTACT_FROM || process.env.SMTP_USER,
      to: process.env.CONTACT_TO,
      replyTo: cleanEmail,
      subject: `[Contact site] ${cleanSubject}`,
      text: [
        `Nom : ${lastname}`,
        `Prénom : ${firstname}`,
        `Email : ${email}`,
        `Téléphone : ${phone || 'Non renseigné'}`,
        '',
        message,
      ].join('\n'),
    });

    res.json({
      success: true,
      message: 'Votre message a bien été envoyé.'
    });
  } catch (error) {
    console.error('Erreur envoi contact :', error);
    res.status(500).json({
      success: false,
      message: 'Impossible d’envoyer le message pour le moment.'
    });
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: 3 * 1024 * 1024,
    files: 1,
    fields: 12,
    fieldSize: 512 * 1024,
  },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const validExtension = ['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(ext);

    if (!allowedImageTypes.has(file.mimetype) || !validExtension) {
      return cb(new Error('Type de fichier non autorise'));
    }

    cb(null, true);
  },
});

app.use('/uploads', express.static(path.join(__dirname, 'uploads'), {
  dotfiles: 'deny',
  immutable: true,
  maxAge: '30d',
  setHeaders(res) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
  },
}));

function slugify(text) {
  return text
    .toString()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9\s-]/g, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-');
}

function getDeviceFromUserAgent(userAgent = '') {
  const ua = userAgent.toLowerCase();
  if (/tablet|ipad/.test(ua)) return 'tablet';
  if (/mobile|android|iphone|ipod/.test(ua)) return 'mobile';
  return 'desktop';
}

app.get('/', (req, res) => {
  res.json({ message: 'API Justine OK' });
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.get('/api/test', (req, res) => {
  return res.status(404).json({
    success: false,
    message: 'Route introuvable'
  });
});

app.post('/api/analytics', analyticsLimiter, async (req, res) => {
  try {
    const allowedEvents = new Set([
      'page_view',
      'article_view',
      'contact_click',
      'contact_submit_success',
    ]);

    const { event_name, page, article_slug, referrer, device } = req.body;
    const eventName = String(event_name || '').trim();

    if (!allowedEvents.has(eventName)) {
      return res.status(400).json({
        success: false,
        message: 'Événement analytics invalide'
      });
    }

    const userAgent = req.get('user-agent') || '';
    const detectedDevice = device || getDeviceFromUserAgent(userAgent);

    await db.execute(
      `
      INSERT INTO analytics_events
        (event_name, page, article_slug, referrer, device, user_agent)
      VALUES (?, ?, ?, ?, ?, ?)
      `,
      [
        eventName,
        page || null,
        article_slug || null,
        referrer || null,
        detectedDevice || null,
        userAgent || null
      ]
    );

    res.status(204).send();
  } catch (error) {
    console.error('Erreur analytics :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

app.post('/api/admin/login', adminLoginLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Email et mot de passe requis'
      });
    }

    const [rows] = await db.execute(
      'SELECT * FROM admins WHERE email = ? LIMIT 1',
      [email]
    );

    if (rows.length === 0) {
      return res.status(401).json({
        success: false,
        message: 'Identifiants invalides'
      });
    }

    const admin = rows[0];
    const isMatch = await bcrypt.compare(password, admin.password_hash);

    if (!isMatch) {
      return res.status(401).json({
        success: false,
        message: 'Identifiants invalides'
      });
    }

    const token = jwt.sign(
      {
        id: admin.id,
        email: admin.email,
        role: admin.role
      },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      token,
      admin: {
        id: admin.id,
        email: admin.email,
        role: admin.role
      }
    });
  } catch (error) {
    console.error('Erreur login admin :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

app.get('/api/admin/me', authAdmin, async (req, res) => {
  res.json({
    success: true,
    admin: req.admin
  });
});

app.get('/api/admin/articles', authAdmin, async (req, res) => {
  try {
    const [rows] = await db.execute(
      'SELECT * FROM articles ORDER BY created_at DESC'
    );

    res.json({
      success: true,
      articles: rows.map((article) => ({
        ...article,
        image_url: article.image_url || null
      }))
    });
  } catch (error) {
    console.error('Erreur liste admin articles :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

const ANALYTICS_PERIODS = {
  '1h': { sql: '1 HOUR', label: '1 heure' },
  '24h': { sql: '24 HOUR', label: '24 heures' },
  '7d': { sql: '7 DAY', label: '7 jours' },
  '30d': { sql: '30 DAY', label: '30 jours' },
  '6m': { sql: '6 MONTH', label: '6 mois' },
  '1y': { sql: '1 YEAR', label: '1 an' },
};

app.get('/api/admin/analytics', authAdmin, async (req, res) => {
  try {
    const requestedPeriod = String(req.query.period || '30d');
    const period = ANALYTICS_PERIODS[requestedPeriod] ? requestedPeriod : '30d';
    const interval = ANALYTICS_PERIODS[period].sql;
    const periodFilter = `created_at >= DATE_SUB(NOW(), INTERVAL ${interval})`;

    const [summaryRows] = await db.execute(
      `
      SELECT
        COUNT(*) AS total_events,
        SUM(event_name = 'page_view') AS page_views,
        SUM(event_name = 'article_view') AS article_views,
        SUM(event_name = 'contact_click') AS contact_clicks,
        SUM(event_name = 'contact_submit_success') AS contact_submits
      FROM analytics_events
      WHERE ${periodFilter}
      `
    );

    const [topPages] = await db.execute(
      `
      SELECT page, COUNT(*) AS views
      FROM analytics_events
      WHERE event_name = 'page_view'
        AND page IS NOT NULL
        AND ${periodFilter}
      GROUP BY page
      ORDER BY views DESC
      LIMIT 10
      `
    );

    const [topArticles] = await db.execute(
      `
      SELECT article_slug, COUNT(*) AS views
      FROM analytics_events
      WHERE event_name = 'article_view'
        AND article_slug IS NOT NULL
        AND ${periodFilter}
      GROUP BY article_slug
      ORDER BY views DESC
      LIMIT 10
      `
    );

    const [devices] = await db.execute(
      `
      SELECT device, COUNT(*) AS total
      FROM analytics_events
      WHERE device IS NOT NULL
        AND ${periodFilter}
      GROUP BY device
      ORDER BY total DESC
      `
    );

    const [referrers] = await db.execute(
      `
      SELECT referrer, COUNT(*) AS total
      FROM analytics_events
      WHERE referrer IS NOT NULL
        AND referrer != ''
        AND ${periodFilter}
      GROUP BY referrer
      ORDER BY total DESC
      LIMIT 10
      `
    );

    res.json({
      success: true,
      period,
      period_label: ANALYTICS_PERIODS[period].label,
      available_periods: Object.entries(ANALYTICS_PERIODS).map(([value, config]) => ({
        value,
        label: config.label,
      })),
      summary: summaryRows[0] || {},
      top_pages: topPages,
      top_articles: topArticles,
      devices,
      referrers
    });
  } catch (error) {
    console.error('Erreur stats analytics :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

app.post('/api/admin/articles', authAdmin, (req, res, next) => {
  upload.single('image')(req, res, (error) => {
    if (!error) return next();

    return res.status(400).json({
      success: false,
      message: error.message || 'Upload invalide',
    });
  });
}, async (req, res) => {
  try {
    const { title, excerpt, content, status } = req.body;

    if (!title || !content) {
      return res.status(400).json({
        success: false,
        message: 'Titre et contenu obligatoires'
      });
    }

    let slug = slugify(title);

    const [existing] = await db.execute(
      'SELECT id FROM articles WHERE slug = ? LIMIT 1',
      [slug]
    );

    if (existing.length > 0) {
      slug = `${slug}-${Date.now()}`;
    }

    const finalStatus = status === 'published' ? 'published' : 'draft';

    let imageUrl = null;
    if (req.file) {
      imageUrl = `/uploads/articles/${req.file.filename}`;
    }

    const [result] = await db.execute(
      `
      INSERT INTO articles (title, slug, excerpt, content, status, image_url)
      VALUES (?, ?, ?, ?, ?, ?)
      `,
      [title, slug, excerpt || null, content, finalStatus, imageUrl]
    );

    res.status(201).json({
      success: true,
      message: 'Article créé',
      id: result.insertId,
      slug,
      image_url: imageUrl
    });
  } catch (error) {
    console.error('Erreur création article :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

app.delete('/api/admin/articles/:id', authAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const [result] = await db.execute(
      'DELETE FROM articles WHERE id = ?',
      [id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({
        success: false,
        message: 'Article introuvable'
      });
    }

    res.json({
      success: true,
      message: 'Article supprimé'
    });
  } catch (error) {
    console.error('Erreur suppression article :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

app.get('/api/articles', async (req, res) => {
  try {
    const [rows] = await db.execute(
      `
      SELECT id, title, slug, excerpt, content, image_url, created_at, updated_at
      FROM articles
      WHERE status = 'published'
      ORDER BY created_at DESC
      `
    );

    res.json({
      success: true,
      articles: rows.map((article) => ({
        ...article,
        image_url: article.image_url || null
      }))
    });
  } catch (error) {
    console.error('Erreur articles publics :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

app.get('/api/articles/:slug', async (req, res) => {
  try {
    const { slug } = req.params;

    const [rows] = await db.execute(
      `
      SELECT id, title, slug, excerpt, content, image_url, created_at, updated_at
      FROM articles
      WHERE slug = ? AND status = 'published'
      LIMIT 1
      `,
      [slug]
    );

    if (rows.length === 0) {
      return res.status(404).json({
        success: false,
        message: 'Article introuvable'
      });
    }

    res.json({
      success: true,
      article: rows[0]
    });
  } catch (error) {
    console.error('Erreur détail article :', error);
    res.status(500).json({
      success: false,
      message: 'Erreur serveur'
    });
  }
});

const PORT = process.env.PORT || 3001;
const HOST = process.env.HOST || '127.0.0.1';

app.listen(PORT, HOST, () => {
  console.log(`Serveur lance sur ${HOST}:${PORT}`);
});
