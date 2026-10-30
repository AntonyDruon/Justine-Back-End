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

// --- Filtre des stats : robots et visites de la maison (ajouté le 16/10/2026) ---
const BOT_UA_REGEX = /bot|crawl|spider|slurp|headless|inspectiontool|collector|lighthouse|pagespeed|preview|scrap|python|curl|wget|axios|node-fetch|go-http|java\/|httpclient|phantom|puppeteer|playwright|selenium|facebookexternalhit|embedly|whatsapp|monitor|uptime/i;
function isLikelyBot(userAgent) {
  if (!userAgent || userAgent.length < 30) return true;
  if (BOT_UA_REGEX.test(userAgent)) return true;
  // Navigateurs Chrome très anciens (< 110) : quasi toujours des robots qui imitent un navigateur
  const chrome = userAgent.match(/Chrome\/(\d+)\./);
  if (chrome && Number(chrome[1]) < 110 && !/Android|iPhone|iPad/.test(userAgent)) return true;
  return false;
}
const excludedIps = new Set(
  String(process.env.ANALYTICS_EXCLUDED_IPS || '').split(',').map((ip) => ip.trim()).filter(Boolean)
);
let homeIp = null;
async function refreshHomeIp() {
  try {
    const r = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(5000) });
    const ip = (await r.text()).trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) homeIp = ip;
  } catch (e) { /* on garde la dernière valeur connue */ }
}
refreshHomeIp();
setInterval(refreshHomeIp, 60 * 60 * 1000).unref();
function isExcludedIp(ip) {
  const clean = String(ip || '').replace(/^::ffff:/, '');
  if (!clean) return false;
  if (clean === homeIp || excludedIps.has(clean)) return true;
  return /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$)/.test(clean);
}

const ANALYTICS_EVENTS = new Set([
  'visit_start',
  'page_view',
  'article_view',
  'article_progress',
  'article_click',
  'engagement',
  'contact_click',
  'email_click',
  'phone_click',
  'linkedin_click',
  'outbound_click',
  'contact_submit_success',
]);

const OWN_HOST_REGEX = /(^|\.)justinepalloleduc-avocat\.fr$/i;

function normalizeSource(referrer, utmSource) {
  const utm = String(utmSource || '').trim().toLowerCase();
  if (utm) {
    if (/linkedin|lnkd/.test(utm)) return 'LinkedIn';
    if (/google/.test(utm)) return 'Google';
    if (/bing/.test(utm)) return 'Bing';
    if (/mail|newsletter/.test(utm)) return 'Email';
    return utm.slice(0, 40);
  }
  const ref = String(referrer || '').trim().toLowerCase();
  if (!ref) return 'Accès direct';
  let host = ref;
  try {
    host = new URL(ref).hostname || ref;
  } catch (error) {
    host = ref.replace(/^[a-z-]+:\/\//, '').split('/')[0];
  }
  host = host.replace(/^www\./, '');
  if (/linkedin|lnkd\.in/.test(ref)) return 'LinkedIn';
  if (/(^|\.)google\./.test(host) || ref.includes('com.google')) return 'Google';
  if (/(^|\.)bing\.com$/.test(host)) return 'Bing';
  if (/qwant|duckduckgo|ecosia|yahoo|yandex|startpage|brave/.test(host)) return 'Autre moteur';
  if (/chatgpt|openai|perplexity|claude\.ai|gemini|copilot|mistral/.test(host)) return 'Assistant IA';
  if (/facebook|instagram|^t\.co$|twitter|x\.com|whatsapp|threads/.test(host)) return 'Réseaux sociaux';
  if (/mail|outlook|gmail/.test(host)) return 'Email';
  if (OWN_HOST_REGEX.test(host)) return 'Interne';
  return host.slice(0, 60);
}

function cleanText(value, max) {
  if (value === undefined || value === null) return null;
  const text = String(value).replace(/\s+/g, ' ').trim();
  return text ? text.slice(0, max) : null;
}

app.post('/api/analytics', analyticsLimiter, async (req, res) => {
  try {
    const {
      event_name,
      page,
      article_slug,
      referrer,
      device,
      session_id,
      value,
      target,
      utm_source,
    } = req.body || {};
    const eventName = String(event_name || '').trim();

    if (!ANALYTICS_EVENTS.has(eventName)) {
      return res.status(400).json({
        success: false,
        message: 'Événement analytics invalide'
      });
    }

    const userAgent = req.get('user-agent') || '';

    if (isLikelyBot(userAgent) || isExcludedIp(req.ip)) {
      return res.status(204).send();
    }

    const detectedDevice = ['mobile', 'tablet', 'desktop'].includes(device)
      ? device
      : getDeviceFromUserAgent(userAgent);
    const sessionId = /^[a-z0-9-]{8,40}$/i.test(String(session_id || '')) ? String(session_id) : null;
    let numericValue = Number.parseInt(value, 10);
    numericValue = Number.isFinite(numericValue) ? Math.min(Math.max(numericValue, 0), 3600) : null;
    const cleanReferrer = cleanText(referrer, 500);

    await db.execute(
      `
      INSERT INTO analytics_events
        (event_name, page, article_slug, referrer, source, device, user_agent, session_id, value, target)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `,
      [
        eventName,
        cleanText(page, 255),
        cleanText(article_slug, 255),
        cleanReferrer,
        normalizeSource(cleanReferrer, utm_source),
        detectedDevice || null,
        userAgent || null,
        sessionId,
        numericValue,
        cleanText(target, 255)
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
    const contactEvents = `('contact_click', 'email_click', 'phone_click')`;
    const firstEventJoin = `
      FROM analytics_events e
      JOIN (
        SELECT session_id, MIN(id) AS first_id
        FROM analytics_events
        WHERE session_id IS NOT NULL AND ${periodFilter}
        GROUP BY session_id
      ) f ON e.id = f.first_id
    `;

    const [[summary]] = await db.query(
      `
      SELECT
        COUNT(*) AS total_events,
        COUNT(DISTINCT session_id) AS visits,
        SUM(event_name = 'page_view') AS page_views,
        SUM(event_name = 'article_view') AS article_views,
        COUNT(DISTINCT CASE WHEN event_name = 'article_view' THEN session_id END) AS article_visits,
        SUM(event_name IN ${contactEvents}) AS contact_clicks,
        COUNT(DISTINCT CASE WHEN event_name IN ${contactEvents} THEN session_id END) AS contact_visits,
        SUM(event_name = 'contact_submit_success') AS contact_submits,
        COUNT(DISTINCT CASE WHEN event_name = 'contact_submit_success' THEN session_id END) AS submit_visits,
        COALESCE(SUM(CASE WHEN event_name = 'engagement' THEN value END), 0) AS engaged_seconds,
        COUNT(DISTINCT CASE WHEN event_name = 'engagement' THEN session_id END) AS engaged_visits
      FROM analytics_events
      WHERE ${periodFilter}
      `
    );

    const [daily] = await db.query(
      `
      SELECT DATE_FORMAT(created_at, '%Y-%m-%d') AS day, COUNT(DISTINCT session_id) AS visits
      FROM analytics_events
      WHERE ${periodFilter}
      GROUP BY day
      ORDER BY day
      `
    );

    const [sources] = await db.query(
      `SELECT COALESCE(e.source, 'Accès direct') AS source, COUNT(*) AS visits ${firstEventJoin}
       GROUP BY source ORDER BY visits DESC LIMIT 12`
    );

    const [landings] = await db.query(
      `SELECT e.page, COUNT(*) AS visits ${firstEventJoin}
       GROUP BY e.page ORDER BY visits DESC LIMIT 10`
    );

    const [devices] = await db.query(
      `SELECT e.device, COUNT(*) AS total ${firstEventJoin}
       GROUP BY e.device ORDER BY total DESC`
    );

    const [topPages] = await db.query(
      `
      SELECT page, COUNT(DISTINCT session_id) AS visits, COUNT(*) AS views
      FROM analytics_events
      WHERE event_name = 'page_view' AND page IS NOT NULL AND ${periodFilter}
      GROUP BY page
      ORDER BY visits DESC, views DESC
      LIMIT 15
      `
    );

    const [topArticles] = await db.query(
      `
      SELECT
        article_slug,
        SUM(event_name = 'article_view') AS views,
        COUNT(DISTINCT CASE WHEN event_name = 'article_view' THEN session_id END) AS visits,
        COALESCE(SUM(CASE WHEN event_name = 'engagement' THEN value END), 0) AS seconds,
        COUNT(DISTINCT CASE WHEN event_name = 'engagement' THEN session_id END) AS timed_visits,
        COUNT(DISTINCT CASE WHEN event_name = 'article_progress' AND value >= 50 THEN session_id END) AS half_read,
        COUNT(DISTINCT CASE WHEN event_name = 'article_progress' AND value >= 100 THEN session_id END) AS full_read
      FROM analytics_events
      WHERE article_slug IS NOT NULL AND ${periodFilter}
      GROUP BY article_slug
      HAVING views > 0
      ORDER BY visits DESC, views DESC
      LIMIT 20
      `
    );

    const [clicks] = await db.query(
      `
      SELECT event_name, target, COUNT(*) AS total, COUNT(DISTINCT session_id) AS visits
      FROM analytics_events
      WHERE event_name IN ('contact_click', 'email_click', 'phone_click', 'linkedin_click', 'outbound_click', 'article_click')
        AND ${periodFilter}
      GROUP BY event_name, target
      ORDER BY total DESC
      LIMIT 25
      `
    );

    const [[tracking]] = await db.query(
      `SELECT DATE_FORMAT(MIN(created_at), '%Y-%m-%d') AS engagement_since
       FROM analytics_events WHERE event_name = 'engagement'`
    );

    res.json({
      success: true,
      period,
      period_label: ANALYTICS_PERIODS[period].label,
      available_periods: Object.entries(ANALYTICS_PERIODS).map(([value, config]) => ({
        value,
        label: config.label,
      })),
      summary: summary || {},
      daily,
      sources,
      landings,
      devices,
      top_pages: topPages,
      top_articles: topArticles,
      clicks,
      engagement_since: tracking?.engagement_since || null,
      // Ancien format conservé pour compatibilité
      referrers: sources.map((row) => ({ referrer: row.source, total: row.visits })),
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
