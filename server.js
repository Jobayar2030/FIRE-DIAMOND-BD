const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const GOOGLE_CLIENT_ID = (process.env['GOOGLE-CLIENT-ID'] || process.env.GOOGLE_CLIENT_ID || '').trim();
const GOOGLE_CLIENT_SECRET = (process.env['GOOGLE-CLIENT-SECRET'] || process.env.GOOGLE_CLIENT_SECRET || '').trim();

// ===== UddoktaPay (Add Money) =====
const UDDOKTAPAY_API_KEY = (process.env.UDDOKTAPAY_API_KEY || '').trim();
const UDDOKTAPAY_BASE_URL = (process.env.UDDOKTAPAY_BASE_URL || '').trim().replace(/\/$/, ''); // Fire Diamond: নতুন UddoktaPay/Paymently base URL env-এ বসাতে হবে
// ===== নিজস্ব SMS অটো পেমেন্ট (FIRE SMS Pay) =====
// ফোনের SMS forwarder app এই key দিয়ে সার্ভারে money-received SMS পাঠায়।
// Key শুধু Render Environment-এ (FIRE_SMS_KEY) — কোডে/লগে কখনো নয়, একই key app-এ বসাতে হয়।
const FIRE_SMS_KEY = (process.env.FIRE_SMS_KEY || '').trim();
// ===== EPS (Easy Payment System) Live Payment =====
// Merchant approval-এর পর EPS-এর দেওয়া মানগুলো শুধু Render Environment-এ বসাতে হয়;
// কোডে/লগে/admin-এ কোনো secret মান কখনো দেখানো হয় না।
const EPS_USERNAME = (process.env.EPS_USERNAME || '').trim();
const EPS_PASSWORD = (process.env.EPS_PASSWORD || '').trim();
const EPS_MERCHANT_ID = (process.env.EPS_MERCHANT_ID || '').trim();
const EPS_STORE_ID = (process.env.EPS_STORE_ID || '').trim();
const EPS_HASH_KEY = (process.env.EPS_HASH_KEY || '').trim();
const EPS_SANDBOX = String(process.env.EPS_SANDBOX || '').trim() === '1';
const EPS_API_BASE = (process.env.EPS_API_BASE_URL || (EPS_SANDBOX ? 'https://sandboxpgapi.eps.com.bd' : 'https://pgapi.eps.com.bd')).trim().replace(/\/$/, '');
// ===== KS Pay (নিজের gateway) =====
// API key + webhook secret শুধু Render Environment-এ; কোডে/লগে/admin-এ মান কখনো নয়।
const KSPAY_BASE_URL = (process.env.KSPAY_BASE_URL || 'https://ks-pay.onrender.com').trim().replace(/\/$/, '');
const KSPAY_API_KEY = (process.env.KSPAY_API_KEY || '').trim();
const KSPAY_WEBHOOK_SECRET = (process.env.KSPAY_WEBHOOK_SECRET || '').trim();
const SITE_URL = ((process.env.SITE_URL || 'https://firediamondbd.bond').trim().replace(/\/$/, '').includes('onrender.com') ? 'https://firediamondbd.bond' : (process.env.SITE_URL || 'https://firediamondbd.bond').trim().replace(/\/$/, '')); // canonical custom domain
const AM_MIN = 10;
const AM_MAX = 100000;

const GH_TOKEN = process.env['FFX-G'] || process.env.FFX_G || '';
const GH_REPO = (process.env['FFX-REPO'] || process.env.FFX_REPO || process.env.RENDER_GIT_REPO_SLUG || '').trim();
const GH_BRANCH = (process.env['FFX-BRANCH'] || process.env.FFX_BRANCH || 'fire-diamond-data').trim();
const GH_API = (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/$/, '');
const GH_DIR = 'fire-diamond-data';
const USE_GH = !!GH_TOKEN;
// ===== Durable data-save (encrypted blob, KS Pay-এর মতো) =====
// FFX_G (GitHub token) না থাকলে admin edit/user/order/report Render-এর
// ephemeral disk-এ হারিয়ে যায়। তাই পুরো data AES-256-GCM encrypt করে
// anonymous Telegraph page-এ (chunk করে) রাখা হয়; restart-এ ফিরে আসে।
// Env: FIRE_DATA_ID = "telegraphToken|manifestPagePath" (parent Render-এ বসাবে,
// user-কে copy করতে হয় না)। Encryption key: FIRE_DATA_KEY (>=24 অক্ষর) থাকলে
// সেটা, নাহলে existing FFX_PASS থেকে derive — তাই শুধু FIRE_DATA_ID-ই যথেষ্ট।
// সতর্কতা: FIRE_DATA_KEY ছাড়া FFX_PASS বদলালে পুরনো blob আর decrypt হবে না
// (তখন overwrite না করে fail-safe থামবে)। কোনো secret মান log হয় না।
const FIRE_DATA_ID = (process.env.FIRE_DATA_ID || '').trim();
const FIRE_DATA_KEY = (process.env.FIRE_DATA_KEY || '').trim();
const FIRE_DATA_API = (process.env.FIRE_DATA_API || 'https://api.telegra.ph').trim().replace(/\/$/, '');

const PORT = process.env.PORT || 3000;
const ROOT_DIR = __dirname;

const ADMIN_PASSWORD = process.env['FFX-PASS'] || process.env.FFX_PASS || '';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT_DIR, 'data'));
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const CONFIG_FILE = path.join(DATA_DIR, 'config.json');
const SESSION_MS = 365 * 24 * 60 * 60 * 1000; // login stays 1 year, refreshed on visit
const MAX_UPLOAD_BYTES = 3 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.ico': 'image/x-icon'
};

const BLOCKED_NAMES = new Set(['server.js', 'package.json', 'package-lock.json', 'admin.html']);

// ===== Speed: compression helpers (Node built-ins only) =====
function pickEncoding(req) {
  const ae = (req && req.headers && req.headers['accept-encoding']) || '';
  if (/\bbr\b/.test(ae)) return 'br';
  if (/\bgzip\b/.test(ae)) return 'gzip';
  return null;
}
function compressBuf(buf, enc, quality) {
  try {
    if (enc === 'br') return zlib.brotliCompressSync(buf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: quality || 5 } });
    if (enc === 'gzip') return zlib.gzipSync(buf, { level: 6 });
  } catch (e) { return null; }
  return null;
}
const TEXT_EXTS = new Set(['.html', '.js', '.css', '.json', '.svg', '.txt', '.xml']);

const DEFAULT_PACKAGES = [
  { label: '200 FF LIKE- প্রতিদিন ১ আইডিতে ১বার', name: '200 FF LIKE', price: 30 },
  { label: '3000 FF LIKE- 15 দিন এ পাবেন', name: '3000 FF LIKE', price: 450 },
  { label: '6000 FF LIKE- 30 দিন এ পাবেন', name: '6000 FF LIKE', price: 900 },
  { label: '12000 FF LIKE- 60 দিন এ পাবেন', name: '12000 FF LIKE', price: 1800 }
];

const DEFAULT_BANNERS = ['default:Banner 1.jpg', 'default:Banner 2.jpg', 'default:Banner 3.jpg'];
const DEFAULT_QUICK = [
  { label: 'Telegram', url: '' },
  { label: 'Join Group', url: '' },
  { label: 'YouTube', url: '' }
];
const MAX_BANNERS = 10;

const PRODUCTS = [
  { key: 'ff',  view: 'ffView',  hash: 'ff-likes',         grid: 'pkGrid',    img: 'ffBanner' },
  { key: 'uid', view: 'uidView', hash: 'uid-topup',        grid: 'uidPkGrid', img: 'uid' },
  { key: 'wm',  view: 'wmView',  hash: 'weekly-monthly',   grid: 'wmPkGrid',  img: 'wm' },
  { key: 'wl',  view: 'wlView',  hash: 'weekly-lite',      grid: 'wlPkGrid',  img: 'wl' },
  { key: 'lu',  view: 'luView',  hash: 'level-up-pass',    grid: 'luPkGrid',  img: 'lu' },
  { key: 'in',  view: 'inView',  hash: 'indonesia-server', grid: 'inPkGrid',  img: 'in' },
  { key: 'up', view: 'upView', hash: 'unipin', grid: 'upPkGrid', img: 'up' },
  { key: 'ef',  view: 'efView',  hash: 'e-football',       grid: 'efPkGrid',  img: 'ef' },
  { key: 'tk',  view: 'tkView',  hash: 'tiktok-coin',      grid: 'tkPkGrid',  img: 'tk' },
  { key: 'imo', view: 'imoView', hash: 'imo-diamonds',      grid: 'imoPkGrid', img: 'imo' },
  { key: 'pm', view: 'pmView', hash: 'pubg-mobile', grid: 'pmPkGrid', img: 'pm' },
  { key: 'cod', view: 'codView', hash: 'call-of-duty', grid: 'codPkGrid', img: 'cod' },
  { key: 'fc', view: 'fcView', hash: 'fc-mobile', grid: 'fcPkGrid', img: 'fc' },
  { key: 'df', view: 'dfView', hash: 'delta-force', grid: 'dfPkGrid', img: 'df' },
  { key: 'ml', view: 'mlView', hash: 'mobile-legends', grid: 'mlPkGrid', img: 'ml' },
  { key: 'rb', view: 'rbView', hash: 'roblox', grid: 'rbPkGrid', img: 'rb' },
  { key: 'ms', view: 'msView', hash: 'garena-shells', grid: 'msPkGrid', img: 'ms' },
  { key: 'yp', view: 'ypView', hash: 'youtube-premium', grid: 'ypPkGrid', img: 'yp' },
  { key: 'cn', view: 'cnView', hash: 'canva-pro', grid: 'cnPkGrid', img: 'cn' },
  { key: 'cg', view: 'cgView', hash: 'chatgpt-plus', grid: 'cgPkGrid', img: 'cg' },
  { key: 'tf', view: 'tfView', hash: 'tiktok-followers', grid: 'tfPkGrid', img: 'tf' },
  { key: 'tl', view: 'tlView', hash: 'tiktok-likes', grid: 'tlPkGrid', img: 'tl' },
  { key: 'fbf', view: 'fbfView', hash: 'facebook-followers', grid: 'fbfPkGrid', img: 'fbf' },
  { key: 'fbl', view: 'fblView', hash: 'facebook-likes', grid: 'fblPkGrid', img: 'fbl' },
];

const IMAGES = {
  logo:     { file: 'Main logo.jpg',          prefix: 'logo' },
  ffBanner: { file: 'FF LIKES.jpg',           prefix: 'ff-banner' },
  uid:      { file: 'UID TOPUP (BD).jpg',     prefix: 'img-uid' },
  wm:       { file: 'WEEKLYMONTHLY.jpg',      prefix: 'img-wm' },
  wl:       { file: 'WEEKLY LITE.jpg',        prefix: 'img-wl' },
  lu:       { file: 'LEVEL UP PASS.jpg',      prefix: 'img-lu' },
  in:       { file: 'INDONESIA SERVER.jpg',   prefix: 'img-in' },
  ef:       { file: 'E FOOTBALL.jpg',         prefix: 'img-ef' },
  tk:       { file: 'TIKTOK COIN.jpg',        prefix: 'img-tk' },
  imo:      { file: 'IMO DIAMONDS.jpg',       prefix: 'img-imo' },
  up:       { file: 'UNIPIN.jpg',         prefix: 'img-up' },
  pm: { file: 'PUBG MOBILE.jpg', prefix: 'img-pm' },
  cod: { file: 'CALL OF DUTY.jpg', prefix: 'img-cod' },
  fc: { file: 'FC MOBILE.jpg', prefix: 'img-fc' },
  df: { file: 'DELTA FORCE.jpg', prefix: 'img-df' },
  ml: { file: 'Main logo.jpg', prefix: 'img-ml' },
  rb: { file: 'Main logo.jpg', prefix: 'img-rb' },
  ms: { file: 'MALWISA SHELL.jpg', prefix: 'img-ms' },
  yp: { file: 'YOUTUBE PREMIUM.jpg', prefix: 'img-yp' },
  cn: { file: 'CANVA PRO.jpg', prefix: 'img-cn' },
  cg: { file: 'CHATGPT PLUS.jpg', prefix: 'img-cg' },
  tf: { file: 'TIKTOK FOLLOWERS.jpg', prefix: 'img-tf' },
  tl: { file: 'TIKTOK LIKES.jpg', prefix: 'img-tl' },
  fbf: { file: 'FACEBOOK FOLLOWERS.jpg', prefix: 'img-fbf' },
  fbl: { file: 'FACEBOOK LIKES.jpg', prefix: 'img-fbl' },
  pop:      { file: 'Notification.jpg',       prefix: 'img-pop' },
  // Support-bot logo: no default file on disk — when unset the site shows
  // the 🔥 emoji. Stored in config.images.botLogo via the normal admin
  // image-upload flow (kind 'botLogo'); 'file' is a unique placeholder
  // name that never appears in FFX.html, so homepage image replacement
  // cannot touch the header/product images.
  botLogo:  { file: 'bot-logo-none.png',      prefix: 'bot-logo' }
};
const IMG_KEYS = Object.keys(IMAGES);

const TEXTS = [
  { id: 'siteName', label: 'Website name', def: 'Nickname', max: 40 },
  { id: 'sec1', label: 'Home section title (top)', def: 'FREE FIRE TOPUP', max: 60, wrap: ['<em>', '</em>'] },
  { id: 'pop', label: 'Popup message', def: 'সবথেকে কম দামে টপ করার জন্য সেরা ওয়েবসাইট\n১০০% বিশ্বস্ত ও দ্রুত ডেলিভারিতে\nঅর্ডার করুন নিশ্চিন্তে 🥰', max: 400, multi: true },
  { id: 'hours', label: 'Support hours', def: 'সকাল ৮টা থেকে রাত ১২টা', max: 60 },
  { id: 'warn', label: 'Footer warning', def: '১৮ বছরের নিচে অভিভাবকের অনুমতি ছাড়া অর্ডার করা সম্পূর্ণ নিষিদ্ধ।', max: 300, multi: true },
  { id: 'dlTitle', label: 'App download title', def: 'DOWNLOAD OUR MOBILE APP', max: 60 },
  { id: 'playUrl', label: 'Google Play link', def: '', max: 300, url: true },
  { id: 'sec2', label: 'Home section title (games)', def: 'GAMES & MORE', max: 60 },
  { id: 'footerAbout', label: 'Footer about text', def: 'বাংলাদেশে দ্রুত ও নিরাপদ গেম টপ-আপ, গিফট কার্ড ও প্রিমিয়াম সাবস্ক্রিপশন সার্ভিস। অর্ডার বা পেমেন্টে সমস্যা হলে নিচের কন্টাক্টে মেসেজ দিন।', max: 300, multi: true },
  { id: 'contactPhone', label: 'Footer WhatsApp / Phone', def: '01XXX-XXXXXX', max: 30 },
  { id: 'contactTelegram', label: 'Footer Telegram username', def: '@firediamondbd', max: 40 },
  { id: 'contactEmail', label: 'Footer email', def: 'support@firediamondbd.com', max: 80 },
  { id: 'botName', label: 'Support bot name', def: 'Fire Bot', max: 40 },
  { id: 'botWelcome', label: 'Support bot welcome message', def: 'আসসালামু আলাইকুম! আমি Fire Bot 🔥 দাম, অর্ডার, পেমেন্ট বা ডেলিভারি নিয়ে যেকোনো প্রশ্ন করুন।', max: 300, multi: true },
  // Admin-taught bot Q&A, one per line: "শব্দ, আরেক শব্দ | উত্তর"
  // e.g. "ডেলিভারি সময়, কতক্ষণ লাগবে | সাধারণত ৫ মিনিটে ডেলিভারি হয়।"
  { id: 'botFaq', label: 'Support bot নিজের প্রশ্ন-উত্তর (প্রতি লাইনে: শব্দ, শব্দ | উত্তর)', def: '', max: 6000, multi: true }
];

function emptyCfg() { return { logo: null, ffBanner: null, banners: null, quick: null, images: null, prod: null, texts: null, paymentMethods: null }; }
let config = emptyCfg();
function imgGet(c, k) { return (k === 'logo' || k === 'ffBanner') ? c[k] : ((c.images && c.images[k]) || null); }
function imgSet(next, k, v) {
  if (k === 'logo' || k === 'ffBanner') { next[k] = v; return; }
  const m = Object.assign({}, next.images || {});
  if (v) m[k] = v; else delete m[k];
  next.images = Object.keys(m).length ? m : null;
}
function uploadedFiles(c) {
  const out = [c.logo, c.ffBanner].concat(Array.isArray(c.banners) ? c.banners : []);
  if (c.images && typeof c.images === 'object') Object.keys(c.images).forEach(function (k) { out.push(c.images[k]); });
  return out.filter(isUploaded);
}
let renderCache = null;
let cfgVersion = 0;

const SAFE_FILE = /^[a-z0-9._-]+$/i;

function sanitizePackages(list) {
  if (!Array.isArray(list)) throw new Error('প্যাকেজ লিস্ট ঠিক নেই');
  if (list.length < 1) throw new Error('কমপক্ষে ১টি প্যাকেজ রাখতে হবে');
  if (list.length > 40) throw new Error('সর্বোচ্চ ৪০টি প্যাকেজ রাখা যাবে');
  return list.map(function (p, i) {
    const label = String((p && p.label) || '').trim().slice(0, 140);
    let name = String((p && p.name) || '').trim().slice(0, 100);
    const price = Number(p && p.price);
    if (!label) throw new Error('প্যাকেজ ' + (i + 1) + ': নাম/বিবরণ ফাঁকা');
    if (!Number.isFinite(price) || price < 0 || price > 10000000) throw new Error('প্যাকেজ ' + (i + 1) + ': প্রাইস ঠিক নেই');
    if (!name) name = label;
    return { label: label, name: name, price: Math.round(price * 100) / 100 };
  });
}

function sanitizeProd(c) {
  const o = {};
  if (!c || typeof c !== 'object') return o;
  ['name', 'title', 'pill'].forEach(function (k) { if (typeof c[k] === 'string' && c[k].trim()) o[k] = c[k].trim().slice(0, 80); });
  if (c.packages) o.packages = sanitizePackages(c.packages);
  if (c.hidden === true) o.hidden = true;
  if (Array.isArray(c.rules)) o.rules = c.rules.map(function (x) { return String(x == null ? '' : x).trim().slice(0, 300); }).filter(Boolean).slice(0, 20);
  return o;
}

function sanitizeBanners(list) {
  if (!Array.isArray(list)) throw new Error('ব্যানার লিস্ট ঠিক নেই');
  if (list.length < 1) throw new Error('কমপক্ষে ১টি ব্যানার রাখতে হবে');
  if (list.length > MAX_BANNERS) throw new Error('সর্বোচ্চ ' + MAX_BANNERS + 'টি ব্যানার রাখা যাবে');
  return list.map(function (e) {
    e = String(e);
    if (DEFAULT_BANNERS.indexOf(e) !== -1 || SAFE_FILE.test(e)) return e;
    throw new Error('ব্যানারের নাম ঠিক নেই');
  });
}

function cleanUrl(u) {
  u = String(u == null ? '' : u).trim().slice(0, 300);
  if (!u) return '';
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  if (!/^https?:\/\/[^\s<>"']+$/i.test(u)) throw new Error('লিংক ঠিক নেই');
  return u;
}

function sanitizeQuick(list) {
  if (!Array.isArray(list) || list.length !== 3) throw new Error('বাটনের তথ্য ঠিক নেই');
  return list.map(function (q, i) {
    return {
      label: String((q && q.label) || '').trim().slice(0, 30) || DEFAULT_QUICK[i].label,
      url: cleanUrl(q && q.url)
    };
  });
}

function bannerSrc(e) {
  return e.indexOf('default:') === 0 ? '/' + encodeURI(e.slice(8)) : '/uploads/' + e;
}
function bannerList() { return config.banners || DEFAULT_BANNERS; }
function isUploaded(e) { return typeof e === 'string' && e.indexOf('default:') !== 0 && SAFE_FILE.test(e); }

function loadLocal() {
  config = emptyCfg();
  try {
    const j = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
    if (typeof j.logo === 'string' && SAFE_FILE.test(j.logo) && fs.existsSync(path.join(UPLOAD_DIR, j.logo))) config.logo = j.logo;
    if (typeof j.ffBanner === 'string' && SAFE_FILE.test(j.ffBanner) && fs.existsSync(path.join(UPLOAD_DIR, j.ffBanner))) config.ffBanner = j.ffBanner;
    if (j.images && typeof j.images === 'object') {
      const im = {};
      IMG_KEYS.forEach(function (k) {
        const n = j.images[k];
        if (k !== 'logo' && k !== 'ffBanner' && typeof n === 'string' && SAFE_FILE.test(n) && fs.existsSync(path.join(UPLOAD_DIR, n))) im[k] = n;
      });
      if (Object.keys(im).length) config.images = im;
    }
    const pr = {};
    if (j.prod && typeof j.prod === 'object') {
      PRODUCTS.forEach(function (p) {
        if (!j.prod[p.key]) return;
        try { const c = sanitizeProd(j.prod[p.key]); if (Object.keys(c).length) pr[p.key] = c; } catch (e) {}
      });
    }
    if (j.ffPackages) { try { pr.ff = Object.assign({}, pr.ff, { packages: sanitizePackages(j.ffPackages) }); } catch (e) {} }
    if (Object.keys(pr).length) config.prod = pr;
    if (j.texts && typeof j.texts === 'object') {
      const tx = {};
      TEXTS.forEach(function (t) { if (typeof j.texts[t.id] === 'string' && j.texts[t.id].trim()) tx[t.id] = j.texts[t.id].trim().slice(0, t.max); });
      if (Object.keys(tx).length) config.texts = tx;
    }
    if (j.banners) {
      const b = sanitizeBanners(j.banners).filter(function (e) { return !isUploaded(e) || fs.existsSync(path.join(UPLOAD_DIR, e)); });
      config.banners = b.length ? b : null;
    }
    if (j.quick) config.quick = sanitizeQuick(j.quick);
    if (Array.isArray(j.paymentMethods)) {
      const pm = sanitizePaymentMethods(j.paymentMethods);
      if (pm) config.paymentMethods = pm;
    }
  } catch (e) {}
  cfgVersion++;
  renderCache = null;
}

function writeLocalConfig(obj) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  const tmp = CONFIG_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
  fs.renameSync(tmp, CONFIG_FILE);
}

// ===== Google লগইন করা ইউজারদের রেকর্ড (অ্যাডমিনে দেখানোর জন্য) =====
const USERS_FILE = path.join(DATA_DIR, 'users.json');
let users = [];
function loadUsers() {
  users = [];
  try {
    const j = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    if (Array.isArray(j.users)) users = j.users.filter(function (u) { return u && typeof u.sub === 'string'; }).slice(0, 500);
  } catch (e) {}
}
function saveUsersLocal() { scheduleBlobPush();
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(USERS_FILE + '.tmp', JSON.stringify({ users: users }, null, 2));
    fs.renameSync(USERS_FILE + '.tmp', USERS_FILE);
  } catch (e) {}
}
function recordUser(info) {
  if (!info || !info.sub) return;
  const now = Date.now();
  let u = users.filter(function (x) { return x.sub === info.sub; })[0];
  if (!u && info.email) u = users.filter(function (x) { return (x.email || '').toLowerCase() === String(info.email).toLowerCase(); })[0];
  if (u) {
    if (!u.sub) u.sub = info.sub;
    u.name = info.name || u.name; u.email = info.email || u.email; u.picture = info.picture || u.picture;
    u.lastSeen = now; u.logins = (u.logins || 0) + 1;
  } else {
    users.unshift({ sub: info.sub, name: info.name || '', email: info.email || '', picture: info.picture || '', firstSeen: now, lastSeen: now, logins: 1 });
    if (users.length > 500) users.length = 500;
  }
  mergeDuplicateUsers(); // stub/duplicate record-এর আটকানো balance আসল account-এ
  saveUsersLocal();
  if (USE_GH && storage.ok) {
    enqueue(function () { return ghPut(GH_DIR + '/users.json', Buffer.from(JSON.stringify({ users: users }, null, 2)), 'Update users'); }).catch(function () {});
  }
}
function saveUsersRemote() {
  if (USE_GH && storage.ok) {
    enqueue(function () { return ghPut(GH_DIR + '/users.json', Buffer.from(JSON.stringify({ users: users }, null, 2)), 'Update users'); }).catch(function () {});
  }
}

// ===== Add Money পেমেন্টের লেজার (UddoktaPay) =====
const PAYMENTS_FILE = path.join(DATA_DIR, 'payments.json');
let payments = [];
function loadPayments() {
  payments = [];
  try {
    const j = JSON.parse(fs.readFileSync(PAYMENTS_FILE, 'utf8'));
    if (Array.isArray(j.payments)) payments = j.payments.filter(function (p) { return p && typeof p.invoice_id === 'string'; }).slice(0, 1000);
  } catch (e) {}
}
function savePaymentsLocal() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(PAYMENTS_FILE + '.tmp', JSON.stringify({ payments: payments }, null, 2));
    fs.renameSync(PAYMENTS_FILE + '.tmp', PAYMENTS_FILE);
  } catch (e) {}
}
function savePaymentsRemote() {
  if (USE_GH && storage.ok) {
    enqueue(function () { return ghPut(GH_DIR + '/payments.json', Buffer.from(JSON.stringify({ payments: payments }, null, 2)), 'Update payments'); }).catch(function () {});
  }
}
function savePayments() { savePaymentsLocal(); savePaymentsRemote(); scheduleBlobPush(); }
// একই email-এ একাধিক user record থাকতে পারে (আসল account + data হারিয়ে
// credit-এর জন্য বানানো stub, বা Google + username account)। টাকা যাতে ভুল
// record-এ আটকে না থাকে, সব lookup একটাই canonical account record ফেরত
// দেয়: password account > username > Google sub > stub। Duplicate record-এর
// balance canonical-এ merge হয়ে যায় (একবারই, অন্যটা 0 হয়ে থাকে)।
function userScore(u) {
  let s = 0;
  if (u.passHash) s += 8;
  if (u.username) s += 4;
  if (u.sub) s += 2;
  if ((u.logins || 0) > 0) s += 1;
  return s;
}
function canonicalOf(list) {
  if (!list.length) return null;
  return list.slice().sort(function (a, b) {
    const d = userScore(b) - userScore(a);
    if (d) return d;
    return (a.firstSeen || 0) - (b.firstSeen || 0);
  })[0];
}
function mergeDuplicateUsers() {
  let moved = 0;
  const groups = {};
  users.forEach(function (u) {
    const em = (u.email || '').trim().toLowerCase();
    if (em) (groups['e:' + em] = groups['e:' + em] || []).push(u);
    if (u.sub) (groups['s:' + u.sub] = groups['s:' + u.sub] || []).push(u);
  });
  Object.keys(groups).forEach(function (k) {
    const list = groups[k];
    if (list.length < 2) return;
    const canon = canonicalOf(list);
    list.forEach(function (u) {
      if (u === canon) return;
      const bal = userBalance(u);
      if (bal > 0) {
        canon.balance = Math.round((userBalance(canon) + bal) * 100) / 100;
        u.balance = 0;
        moved = Math.round((moved + bal) * 100) / 100;
      }
      if (!u.mergedInto) { u.mergedInto = canon.sub || canon.email || ''; u.mergedAt = Date.now(); }
    });
  });
  if (moved > 0) { saveUsersLocal(); saveUsersRemote(); scheduleBlobPush(300); }
  return moved;
}
function findUserBySub(sub) {
  if (!sub) return null;
  mergeDuplicateUsers();
  const u = users.filter(function (x) { return x.sub === sub; })[0] || null;
  if (u && u.email) return canonicalOf(users.filter(function (x) { return (x.email || '').toLowerCase() === u.email.toLowerCase(); })) || u;
  return u;
}
function findUserByEmail(email) {
  if (!email) return null;
  mergeDuplicateUsers();
  return canonicalOf(users.filter(function (x) { return (x.email || '').toLowerCase() === String(email).toLowerCase(); }));
}
// Session user: sub দিয়ে না পেলে email দিয়ে খোঁজা (data হারিয়ে credit-এর
// জন্য email-only stub তৈরি হলে balance যাতে সাথে সাথে দেখা যায়)।
function findSessionUser(sess) {
  if (!sess) return null;
  let u = findUserBySub(sess.sub);
  if (!u && sess.email) {
    u = findUserByEmail(sess.email);
    if (u && !u.sub && sess.sub) { u.sub = sess.sub; saveUsersLocal(); }
  }
  return u;
}
function userBalance(u) {
  if (!u) return 0;
  const b = Number(u.balance);
  return Number.isFinite(b) && b > 0 ? b : 0;
}
function publicPayment(p) {
  return {
    invoice_id: p.invoice_id || '', transaction_id: p.transaction_id || '',
    amount: p.amount || 0, method: p.method || '', method_id: p.method_id || '',
    source: p.source || 'uddoktapay', sender_number: p.sender_number || '',
    purpose: p.purpose || '', order_id: p.order_id || '',
    status: p.status || 'PENDING', date: p.date || 0,
    name: p.name || '', email: p.email || '', recredited: !!p.recredited_at
  };
}

// ===== অর্ডার সিস্টেম (Wallet Pay / Instant Pay) =====
// স্ট্যাটাস: AWAITING_PAYMENT (Instant Pay, টাকা বাকি) -> PROCESSING (টাকা পাওয়া গেছে,
// ম্যানুয়াল ডেলিভারি চলছে) -> COMPLETED / REJECTED।
const ORDERS_FILE = path.join(DATA_DIR, 'orders.json');
let orders = [];
function loadOrders() {
  orders = [];
  try {
    const j = JSON.parse(fs.readFileSync(ORDERS_FILE, 'utf8'));
    if (Array.isArray(j.orders)) orders = j.orders.filter(function (o) { return o && typeof o.id === 'string'; }).slice(0, 1000);
  } catch (e) {}
}
function saveOrdersLocal() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(ORDERS_FILE + '.tmp', JSON.stringify({ orders: orders }, null, 2));
    fs.renameSync(ORDERS_FILE + '.tmp', ORDERS_FILE);
  } catch (e) {}
}
function saveOrdersRemote() {
  if (USE_GH && storage.ok) {
    enqueue(function () { return ghPut(GH_DIR + '/orders.json', Buffer.from(JSON.stringify({ orders: orders }, null, 2)), 'Update orders'); }).catch(function () {});
  }
}
function saveOrders() { saveOrdersLocal(); saveOrdersRemote(); scheduleBlobPush(); }

// ===== Support bot reports (bot cannot solve -> admin sees it) =====
const SUPPORT_FILE = path.join(DATA_DIR, 'support-reports.json');
let supportReports = [];
function loadSupportReports() {
  supportReports = [];
  try {
    const j = JSON.parse(fs.readFileSync(SUPPORT_FILE, 'utf8'));
    if (Array.isArray(j.reports)) supportReports = j.reports.filter(function (r) { return r && typeof r.id === 'string'; }).slice(0, 500);
  } catch (e) {}
}
function saveSupportReports() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(SUPPORT_FILE + '.tmp', JSON.stringify({ reports: supportReports }, null, 2));
    fs.renameSync(SUPPORT_FILE + '.tmp', SUPPORT_FILE);
  } catch (e) {}
  if (USE_GH && storage.ok) {
    enqueue(function () { return ghPut(GH_DIR + '/support-reports.json', Buffer.from(JSON.stringify({ reports: supportReports }, null, 2)), 'Update support reports'); }).catch(function () {});
  }
  scheduleBlobPush();
}


// ===== SMS পেমেন্ট লেজার (claims + ফোন থেকে আসা money-received SMS) =====
// Claim: কাস্টমার TrxID জমা দেয় (Add Money / Instant Pay অর্ডার)।
// SMS: অ্যাডমিনের ফোনের app whitelist করা money-received SMS পাঠায়।
// দুটো যেকোনো ক্রমে আসতে পারে — amount + TrxID (+ মাধ্যম/প্রেরক) মিললেই অটো ক্রেডিট।
const SMS_FILE = path.join(DATA_DIR, 'sms-payments.json');
let smsClaims = [];
let smsInbox = [];
function loadSmsPayments() {
  smsClaims = []; smsInbox = [];
  try {
    const j = JSON.parse(fs.readFileSync(SMS_FILE, 'utf8'));
    if (Array.isArray(j.claims)) smsClaims = j.claims.filter(function (c) { return c && typeof c.id === 'string'; }).slice(0, 1000);
    if (Array.isArray(j.sms)) smsInbox = j.sms.filter(function (x) { return x && typeof x.id === 'string'; }).slice(0, 1000);
  } catch (e) {}
}
function saveSmsPayments() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(SMS_FILE + '.tmp', JSON.stringify({ claims: smsClaims, sms: smsInbox }, null, 2));
    fs.renameSync(SMS_FILE + '.tmp', SMS_FILE);
  } catch (e) {}
  if (USE_GH && storage.ok) {
    enqueue(function () { return ghPut(GH_DIR + '/sms-payments.json', Buffer.from(JSON.stringify({ claims: smsClaims, sms: smsInbox }, null, 2)), 'Update SMS payments'); }).catch(function () {});
  }
  scheduleBlobPush();
}


// ===== Firebase push (FCM) — Alert app-এ সাথে সাথে notification + voice =====
// Render Environment-এ FIREBASE_SERVICE_ACCOUNT বসাতে হয়: Firebase Console >
// Project settings > Service accounts > Generate new private key দিয়ে নামানো
// JSON file-এর পুরো লেখাটা (অথবা তার base64)। মান কোডে/লগে/chat-এ কখনো নয়।
// Env না থাকলে push বন্ধ থাকবে, site আগের মতোই চলবে (app polling backup আছে)।
const FIREBASE_SERVICE_ACCOUNT = (process.env.FIREBASE_SERVICE_ACCOUNT || '').trim();
const PUSH_TOKENS_FILE = path.join(DATA_DIR, 'push-tokens.json');
let pushTokens = []; // [{token, at}]
function loadPushTokens() {
  pushTokens = [];
  try {
    const j = JSON.parse(fs.readFileSync(PUSH_TOKENS_FILE, 'utf8'));
    if (Array.isArray(j.tokens)) pushTokens = j.tokens.filter(function (t) { return t && typeof t.token === 'string' && t.token.length > 20; }).slice(0, 20);
  } catch (e) {}
}
function savePushTokens() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(PUSH_TOKENS_FILE + '.tmp', JSON.stringify({ tokens: pushTokens }, null, 2));
    fs.renameSync(PUSH_TOKENS_FILE + '.tmp', PUSH_TOKENS_FILE);
  } catch (e) {}
  scheduleBlobPush();
}
function registerPushToken(token) {
  token = String(token || '').trim();
  if (token.length < 20 || token.length > 4096) return false;
  const found = pushTokens.filter(function (t) { return t.token === token; })[0];
  if (found) { found.at = Date.now(); }
  else { pushTokens.unshift({ token: token, at: Date.now() }); if (pushTokens.length > 20) pushTokens.length = 20; }
  savePushTokens();
  return true;
}
let fcmServiceAccount = null, fcmAccessToken = '', fcmAccessExp = 0;
function fcmAccount() {
  if (fcmServiceAccount !== null) return fcmServiceAccount;
  fcmServiceAccount = false;
  if (!FIREBASE_SERVICE_ACCOUNT) return false;
  try {
    let txt = FIREBASE_SERVICE_ACCOUNT;
    if (txt[0] !== '{') txt = Buffer.from(txt, 'base64').toString('utf8');
    const j = JSON.parse(txt);
    if (j && j.project_id && j.client_email && j.private_key) fcmServiceAccount = j;
  } catch (e) { console.log('[FCM] FIREBASE_SERVICE_ACCOUNT পড়া যায়নি'); }
  return fcmServiceAccount;
}
function b64url(buf) { return Buffer.from(buf).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_'); }
async function fcmToken() {
  if (fcmAccessToken && Date.now() < fcmAccessExp - 60000) return fcmAccessToken;
  const sa = fcmAccount();
  if (!sa) return '';
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64url(JSON.stringify({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/firebase.messaging', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const sig = crypto.createSign('RSA-SHA256').update(head + '.' + claim).sign(sa.private_key);
  const jwt = head + '.' + claim + '.' + b64url(sig);
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + encodeURIComponent(jwt),
    signal: AbortSignal.timeout(10000)
  });
  const j = await r.json().catch(function () { return null; });
  if (!r.ok || !j || !j.access_token) throw new Error('FCM auth হয়নি (' + r.status + ')');
  fcmAccessToken = j.access_token;
  fcmAccessExp = Date.now() + (Number(j.expires_in) || 3600) * 1000;
  return fcmAccessToken;
}
// data-only high-priority push: app-এর PushService notification + voice বাজায়।
// key = app-এর seen_keys-এর একই key, যাতে polling আবার alert না দেয়।
async function sendPush(data) {
  const sa = fcmAccount();
  if (!sa || !pushTokens.length) return;
  try {
    const at = await fcmToken();
    const dead = [];
    await Promise.all(pushTokens.map(async function (t) {
      try {
        const r = await fetch('https://fcm.googleapis.com/v1/projects/' + encodeURIComponent(sa.project_id) + '/messages:send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + at },
          body: JSON.stringify({ message: { token: t.token, data: data, android: { priority: 'HIGH', ttl: '3600s' } } }),
          signal: AbortSignal.timeout(10000)
        });
        if (r.status === 404 || r.status === 400) {
          const txt = await r.text().catch(function () { return ''; });
          if (/UNREGISTERED|INVALID_ARGUMENT|not a valid FCM/.test(txt)) dead.push(t.token);
        }
      } catch (e) {}
    }));
    if (dead.length) { pushTokens = pushTokens.filter(function (t) { return dead.indexOf(t.token) < 0; }); savePushTokens(); }
  } catch (e) { console.log('[FCM] push হয়নি: ' + String(e && e.message || e).slice(0, 120)); }
}
function pushAlert(key, title, body, voiceBn, voiceEn) {
  // fire-and-forget: order/payment response আটকাবে না
  sendPush({ key: String(key || ''), title: String(title || ''), body: String(body || ''), voice_bn: String(voiceBn || ''), voice_en: String(voiceEn || '') }).catch(function () {});
}

// সংবেদনশীল ফিল্ড (পাসওয়ার্ড / ব্যাকআপ কোড) AES-256-GCM দিয়ে এনক্রিপ্ট করে রাখা হয়।
// চাবি সার্ভারের নিজের secret env থেকে তৈরি — কোডে কোনো secret লেখা নেই, মান লগ হয় না।
function orderFieldKey() {
  const base = process.env['FFX-USER-SECRET'] || process.env.FFX_USER_SECRET || ADMIN_PASSWORD || '';
  return crypto.createHash('sha256').update('ffx-order-field-secret:' + base).digest();
}
function isSensitiveField(id, label) {
  const t = String(id || '') + ' ' + String(label || '');
  // 'codEm' (Gmail) যেন ভুলে 'code' মিলে না যায়, তাই শব্দের সীমানা দেখা হয়
  return /password|backup|secret|otp/i.test(t) ||
    /(^|[^a-z])pass([^a-z]|$)/i.test(t) ||
    /(^|[^a-z])code([^a-z]|$)/i.test(t) ||
    /(pw|bc\d)$/i.test(String(id || ''));
}
function encryptFieldValue(v) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', orderFieldKey(), iv);
  const enc = Buffer.concat([c.update(String(v), 'utf8'), c.final()]);
  return 'v1:' + iv.toString('base64') + ':' + c.getAuthTag().toString('base64') + ':' + enc.toString('base64');
}
function decryptFieldValue(v) {
  try {
    const parts = String(v || '').split(':');
    if (parts.length !== 4 || parts[0] !== 'v1') return '';
    const d = crypto.createDecipheriv('aes-256-gcm', orderFieldKey(), Buffer.from(parts[1], 'base64'));
    d.setAuthTag(Buffer.from(parts[2], 'base64'));
    return Buffer.concat([d.update(Buffer.from(parts[3], 'base64')), d.final()]).toString('utf8');
  } catch (e) { return ''; }
}
// ক্লায়েন্টের পাঠানো ফর্ম ফিল্ড যাচাই + সংবেদনশীলগুলো এনক্রিপ্ট (plaintext কখনো ডিস্কে/GitHub-এ যায় না)
function sanitizeOrderFields(list) {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 10).map(function (f) {
    const id = String((f && f.id) || '').trim().slice(0, 60);
    const label = String((f && f.label) || id).trim().slice(0, 80);
    const value = String((f && f.value) == null ? '' : f.value).slice(0, 500);
    if (!id && !label) return null;
    if (isSensitiveField(id, label)) return { id: id, label: label, enc: encryptFieldValue(value) };
    return { id: id, label: label, value: value };
  }).filter(Boolean);
}
function orderThumb(o) {
  const prod = PRODUCTS.filter(function (x) { return x.key === o.product_key; })[0];
  if (!prod || !IMAGES[prod.img]) return '';
  const f = imgGet(config, prod.img);
  return f ? '/uploads/' + f : '/' + IMAGES[prod.img].file;
}
function publicOrder(o, forAdmin) {
  const prod = PRODUCTS.filter(function (x) { return x.key === o.product_key; })[0];
  return {
    id: o.id, product_key: o.product_key || '', product: o.product || '',
    hash: prod ? prod.hash : '', thumb: orderThumb(o),
    history: Array.isArray(o.history) ? o.history : [{ status: 'placed', at: o.created_at || 0 }],
    package: o.package || '', price: o.price || 0, pay_method: o.pay_method || '',
    fields: (o.fields || []).map(function (f) {
      if (f.enc) return { id: f.id || '', label: f.label || '', value: forAdmin ? (decryptFieldValue(f.enc) || '(ডিক্রিপ্ট করা যায়নি)') : '••••••' };
      return { id: f.id || '', label: f.label || '', value: f.value || '' };
    }),
    status: o.status || 'PROCESSING', invoice_id: o.invoice_id || '',
    transaction_id: o.transaction_id || '',
    name: o.name || '', email: o.email || '', username: o.username || '',
    refunded: !!o.refunded,
    created_at: o.created_at || 0, updated_at: o.updated_at || o.created_at || 0,
    paid_at: o.paid_at || 0, completed_at: o.completed_at || 0,
    fft_status: o.fft_status || '', vertex_status: o.vertex_status || '', auto_supplier: o.auto_supplier || '', auto_note: forAdmin ? (o.auto_note || '') : ''
  };
}
// কার্যকর ক্যাটালগ: FFX.html-এর ডিফল্ট প্যাকেজ + অ্যাডমিনের বদলানো দাম (config.prod)
function effectiveProduct(key) {
  const prod = PRODUCTS.filter(function (x) { return x.key === key; })[0];
  if (!prod) return null;
  if (config.prod && config.prod[key] && config.prod[key].hidden) return null;
  const d = getDefaults()[key] || { name: '', title: '', packages: [] };
  const c = (config.prod || {})[key] || {};
  return {
    key: key,
    title: c.title || d.title || c.name || d.name || key,
    packages: fftMergedPackages(key, d.packages || [])
  };
}
function parseMetadata(v) {
  if (!v || !v.metadata) return {};
  if (typeof v.metadata === 'string') { try { return JSON.parse(v.metadata) || {}; } catch (e) { return {}; } }
  return v.metadata || {};
}
// Instant Pay-এর টাকা এলে অর্ডারকে PROCESSING করা (ওয়ালেটে ক্রেডিট নয়), idempotent।
// explicit=true শুধু /order/success রিটার্নে — তখন metadata না থাকলে ইউজার+অ্যামাউন্ট মিলিয়ে খোঁজা হয়।
function markOrderPaid(v, sess, explicit) {
  if (!v || !v.invoice_id) return null;
  const inv = String(v.invoice_id);
  const md = parseMetadata(v);
  let o = null;
  if (md.order_id) o = orders.filter(function (x) { return x.id === String(md.order_id); })[0] || null;
  if (!o) o = orders.filter(function (x) { return x.invoice_id && x.invoice_id === inv; })[0] || null;
  if (!o && explicit) {
    const amt = Number(v.amount);
    const sub = (sess && sess.sub) || md.sub || '';
    const email = String((sess && sess.email) || md.email || '').toLowerCase();
    o = orders.filter(function (x) {
      return x.status === 'AWAITING_PAYMENT' && Math.round(Number(x.price) || 0) === Math.round(amt || 0) &&
        ((sub && x.sub === sub) || (email && String(x.email || '').toLowerCase() === email)) &&
        Date.now() - (x.created_at || 0) < 24 * 60 * 60 * 1000;
    }).sort(function (a, b) { return b.created_at - a.created_at; })[0] || null;
  }
  if (!o) return null;
  if (o.status === 'PROCESSING' || o.status === 'COMPLETED') {
    if (!o.invoice_id) { o.invoice_id = inv; o.updated_at = Date.now(); saveOrders(); }
    if (o.status === 'PROCESSING') autoDeliver(o);
    return o; // আগেই paid — দ্বিতীয়বার কিছু হবে না
  }
  if (o.status !== 'AWAITING_PAYMENT') return o;
  const amt = Number(v.amount);
  if (Number.isFinite(amt) && amt > 0 && Math.round(amt) < Math.round(Number(o.price) || 0)) return null; // কম টাকা এলে paid নয়
  const tx = String(v.transaction_id || '');
  if (tx && (orders.some(function (x) { return x !== o && x.transaction_id === tx && (x.status === 'PROCESSING' || x.status === 'COMPLETED'); }) ||
      payments.some(function (x) { return x.status === 'COMPLETED' && String(x.transaction_id || '') === tx; }))) return o;
  o.status = 'PROCESSING';
  o.history = (Array.isArray(o.history) ? o.history : []).concat([{ status: 'paid', at: Date.now() }]);
  o.invoice_id = inv;
  o.transaction_id = tx;
  o.paid_at = Date.now();
  o.updated_at = Date.now();
  saveOrders();
  autoDeliver(o);
  return o;
}
function maskName(n) {
  const t = String(n || '').trim();
  if (!t) return 'কাস্টমার';
  if (t.length === 1) return t + '***';
  return t.slice(0, 1) + '***' + t.slice(-1);
}
function newOrderId() {
  for (let i = 0; i < 50; i++) {
    const id = 'ORD-' + String(100000 + Math.floor(Math.random() * 900000));
    if (!orders.some(function (x) { return x.id === id; })) return id;
  }
  return 'ORD-' + Date.now().toString().slice(-6);
}

// ===== FreFireTopup Reseller API অটো ডেলিভারি =====
// Key শুধু Render Environment-এ (FREFIRETOPUP_API_KEY); কোডে/লগে/অর্ডারে কখনো নয়।
// Key না থাকলে অটো ডেলিভারি বন্ধ — আগের মতোই ম্যানুয়াল ডেলিভারি চলবে।
const FREFIRETOPUP_API_KEY = (process.env.FREFIRETOPUP_API_KEY || '').trim();
const FREFIRETOPUP_API_BASE = (process.env.FREFIRETOPUP_API_BASE || 'https://frefiretopup.com/api/v1').trim().replace(/\/$/, '');
const FFT_POLL_MS = Math.max(50, Number(process.env.FREFIRETOPUP_POLL_MS) || 15000);
const FFT_POLL_MAX_MS = 5 * 60 * 1000;
const FFT_PRODUCTS = { uid: true, wm: true, wl: true, lu: true };
let fftProductsCache = { at: 0, list: null };
const fftInFlight = new Set();
const fftPolling = new Set();

function fftLog(orderId, msg) {
  console.log('[FreFireTopup ' + orderId + '] ' + msg);
}
async function fftApi(method, apiPath, payload, timeoutMs) {
  const r = await fetch(FREFIRETOPUP_API_BASE + apiPath, {
    method: method,
    headers: {
      'Authorization': 'Bearer ' + FREFIRETOPUP_API_KEY,
      'Content-Type': 'application/json',
      'Accept': 'application/json'
    },
    body: payload ? JSON.stringify(payload) : undefined,
    signal: AbortSignal.timeout(timeoutMs || 30000)
  });
  let j = null;
  try { j = await r.json(); } catch (e) { j = null; }
  if (!r.ok || !j || j.ok !== true) {
    const code = (j && j.error && j.error.code) || ('http_' + r.status);
    const err = new Error('FreFireTopup API error: ' + code);
    err.code = code;
    throw err;
  }
  return j.data;
}
async function fftGetProducts() {
  if (fftProductsCache.list && Date.now() - fftProductsCache.at < 10 * 60 * 1000) return fftProductsCache.list;
  const data = await fftApi('GET', '/products');
  const list = Array.isArray(data) ? data : [];
  fftProductsCache = { at: Date.now(), list: list };
  return list;
}
function fftNorm(s) {
  return String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}
// সাইটের প্যাকেজ নাম থেকে API প্যাকেজ মেলানো (নাম/amount দেখে; মিল না হলে null = ম্যানুয়াল)
function fftMatchPackage(order, list) {
  const name = fftNorm(order.package);
  const usable = list.filter(function (p) { return p && p.package_id && p.in_stock !== false; });
  function apiName(p) { return fftNorm((p.product_name || '') + ' ' + (p.name || '') + ' ' + (p.product || '')); }
  function multiplier(s) {
    const m = s.match(/(?:^| )(\d+) ?x(?: |$)/);
    return m ? Number(m[1]) : 1;
  }
  // Level Up Pass (Full / Level N)
  if (/level up/.test(name)) {
    const lvl = name.match(/level (\d+)/);
    return usable.filter(function (p) {
      const an = apiName(p);
      if (!/level up/.test(an)) return false;
      if (/full/.test(name)) return /full/.test(an);
      const al = an.match(/level (\d+)/);
      return !!(lvl && al && Number(al[1]) === Number(lvl[1]));
    })[0] || null;
  }
  // Weekly Lite (1X/2X/...)
  if (/weekly lite/.test(name)) {
    const want = multiplier(name);
    return usable.filter(function (p) {
      const an = apiName(p);
      return /weekly lite/.test(an) && multiplier(an) === want;
    })[0] || null;
  }
  // Weekly / Monthly (কম্বো হলে শুধু হুবহু কম্বো প্যাকেজ থাকলেই)
  if (/weekly|monthly/.test(name)) {
    const w = (name.match(/(\d+) ?x weekly/) || [])[1];
    const mo = (name.match(/(\d+) ?x monthly/) || [])[1];
    const wantW = /weekly/.test(name) ? Number(w || 1) : 0;
    const wantM = /monthly/.test(name) ? Number(mo || 1) : 0;
    return usable.filter(function (p) {
      const an = apiName(p);
      if (/weekly lite|level up|diamond/.test(an)) return false;
      const aw = (an.match(/(\d+) ?x weekly/) || [])[1];
      const am = (an.match(/(\d+) ?x monthly/) || [])[1];
      const gotW = /weekly/.test(an) ? Number(aw || 1) : 0;
      const gotM = /monthly/.test(an) ? Number(am || 1) : 0;
      return gotW === wantW && gotM === wantM && (gotW > 0 || gotM > 0);
    })[0] || null;
  }
  // Diamond প্যাক (amount মিলিয়ে)
  const dm = name.match(/(\d+) diamond/);
  if (dm) {
    const want = Number(dm[1]);
    return usable.filter(function (p) {
      const an = apiName(p);
      if (/level up|weekly|monthly/.test(an)) return false;
      if (Number(p.amount) === want) return true;
      const am = an.match(/(\d+) diamond/);
      return !!(am && Number(am[1]) === want);
    })[0] || null;
  }
  return null;
}
function fftPlayerId(order) {
  const fields = Array.isArray(order.fields) ? order.fields : [];
  for (const f of fields) {
    if (!f || f.enc) continue;
    const id = String(f.id || '');
    const label = String(f.label || '');
    const value = String(f.value || '').trim();
    if (!/^[A-Za-z0-9]{4,32}$/.test(value)) continue;
    if (/^(uidInp|wmInp|wlInp|luInp)$/.test(id) || /player|uid|গেমের আইডি/i.test(id + ' ' + label)) return value;
  }
  return '';
}
function fftNote(order, note, historyStatus) {
  if (order.auto_note === note) return;
  order.auto_note = note;
  if (historyStatus) {
    order.history = (Array.isArray(order.history) ? order.history : []).concat([{ status: historyStatus, at: Date.now() }]);
  }
  order.updated_at = Date.now();
  saveOrders();
}
function fftApplyStatus(order, data) {
  if (!data) return false;
  if (data.order_no && !order.fft_order_no) order.fft_order_no = String(data.order_no);
  const st = String(data.status || '').toLowerCase();
  if (st) order.fft_status = st;
  if (st === 'completed') {
    if (order.status === 'PROCESSING') {
      order.status = 'COMPLETED';
      order.completed_at = Date.now();
      order.auto_note = '';
      order.history = (Array.isArray(order.history) ? order.history : []).concat([{ status: 'completed', at: Date.now() }]);
      fftLog(order.id, 'auto-delivery completed');
    }
    order.updated_at = Date.now();
    saveOrders();
    return true;
  }
  if (st === 'failed' || st === 'refunded' || st === 'partial' || st === 'partial_refunded') {
    // কাস্টমারকে অটো রিফান্ড নয় — ম্যানুয়াল দেখার জন্য PROCESSING-এই থাকবে
    fftNote(order, 'FreFireTopup অটো ডেলিভারি ' + st + ' — ম্যানুয়ালি দেখুন', 'auto_failed');
    fftLog(order.id, 'auto-delivery ' + st + ' (manual handling)');
    return true;
  }
  order.updated_at = Date.now();
  saveOrders();
  return false;
}
function fftPoll(order, startedAt) {
  if (!FREFIRETOPUP_API_KEY || !order.fft_order_no || fftPolling.has(order.id)) return;
  fftPolling.add(order.id);
  const start = startedAt || Date.now();
  const tick = async function () {
    try {
      const data = await fftApi('GET', '/orders/' + encodeURIComponent(order.fft_order_no));
      if (fftApplyStatus(order, data)) { fftPolling.delete(order.id); return; }
    } catch (e) {
      fftLog(order.id, 'poll error ' + ((e && e.code) || 'network'));
    }
    if (order.status !== 'PROCESSING' || Date.now() - start > FFT_POLL_MAX_MS) {
      fftPolling.delete(order.id);
      return;
    }
    const t = setTimeout(tick, FFT_POLL_MS);
    if (t.unref) t.unref();
  };
  const t = setTimeout(tick, FFT_POLL_MS);
  if (t.unref) t.unref();
}
// পেমেন্ট পাওয়া অর্ডারে অটো ডেলিভারি চেষ্টা (async, HTTP রেসপন্স আটকায় না)
function fftAutoDeliver(order) {
  if (!FREFIRETOPUP_API_KEY || !order || order.status !== 'PROCESSING') return;
  if (!FFT_PRODUCTS[order.product_key]) return;
  if (order.fft_order_no) { fftPoll(order); return; }
  if (fftInFlight.has(order.id)) return;
  const playerId = fftPlayerId(order);
  if (!playerId) return;
  fftInFlight.add(order.id);
  (async function () {
    try {
      const list = await fftGetProducts();
      const pkg = fftMatchPackage(order, list);
      if (!pkg) {
        fftNote(order, 'FreFireTopup API-তে এই প্যাকেজ মেলেনি — ম্যানুয়াল ডেলিভারি', 'auto_skipped');
        fftLog(order.id, 'no matching API package (manual)');
        return;
      }
      const apiPrice = Number(pkg.price);
      if (!Number.isFinite(apiPrice) || apiPrice > Number(order.price)) {
        // লসে বিক্রি নয় — ম্যানুয়াল হাতে থাকবে
        fftNote(order, 'FreFireTopup অটো ডেলিভারি লসে পড়বে — ম্যানুয়ালি দেখুন', 'auto_skipped');
        fftLog(order.id, 'API price above site price (manual)');
        return;
      }
      const data = await fftApi('POST', '/orders', {
        package_id: pkg.package_id,
        player_id: playerId,
        reference: order.id
      });
      order.fft_price = apiPrice;
      order.auto_supplier = 'FreFireTopup';
      fftLog(order.id, 'API order placed, status ' + String((data && data.status) || 'processing'));
      if (!fftApplyStatus(order, data)) fftPoll(order);
    } catch (e) {
      const code = (e && e.code) || 'network';
      fftNote(order, 'FreFireTopup অটো ডেলিভারি হয়নি (' + code + ') — ম্যানুয়ালি দেখুন', 'auto_failed');
      fftLog(order.id, 'auto-delivery error ' + code);
    } finally {
      fftInFlight.delete(order.id);
    }
  })();
}
// সার্ভার চালুর পর অর্ধেক ডেলিভারির পোলিং আবার শুরু
function fftResumePolling() {
  if (!FREFIRETOPUP_API_KEY) return;
  orders.forEach(function (o) {
    if (o && o.status === 'PROCESSING' && o.fft_order_no) fftPoll(o);
  });
}


// ===== Vertex Bazaar Reseller API (দ্বিতীয়/সস্তা সাপ্লায়ার) =====
// Key শুধু Render Environment-এ (VERTEX_API_KEY); কোডে/লগে/ক্লায়েন্টে কখনো নয়।
// সস্তা হলে Vertex আগে; নিশ্চিত ব্যর্থ হলে FreFireTopup ফলব্যাক। Vertex
// processing থাকলে FreFireTopup অর্ডার নয় — ডাবল ডেলিভারি হবে না।
const VERTEX_API_KEY = (process.env.VERTEX_API_KEY || '').trim();
const VERTEX_API_BASE = (process.env.VERTEX_API_BASE || 'https://vertexbazaar.com').trim().replace(/\/$/, '');
const VERTEX_POLL_MS = Math.max(50, Number(process.env.VERTEX_POLL_MS) || FFT_POLL_MS);
let vertexCache = { at: 0, product: null, variations: null, rate: 0 };
const vertexPolling = new Set();
const autoInFlight = new Set();

function vertexLog(orderId, msg) { console.log('[Vertex ' + orderId + '] ' + msg); }
async function vertexApi(method, apiPath, payload, timeoutMs) {
  const r = await fetch(VERTEX_API_BASE + apiPath, {
    method: method,
    headers: { 'X-Api-Key': VERTEX_API_KEY, 'Content-Type': 'application/json', 'Accept': 'application/json' },
    body: payload ? JSON.stringify(payload) : undefined,
    signal: AbortSignal.timeout(timeoutMs || 30000)
  });
  let j = null;
  try { j = await r.json(); } catch (e) { j = null; }
  if (!r.ok || !j || j.ok !== true) {
    const code = (j && j.error && j.error.code) || ('http_' + r.status);
    const err = new Error('Vertex API error: ' + code);
    err.code = code;
    err.definite = !!(j && j.error && j.error.code); // সার্ভার স্পষ্ট refuse করেছে
    throw err;
  }
  return j.data;
}
function vertexList(data) {
  if (Array.isArray(data)) return data;
  if (!data || typeof data !== 'object') return [];
  for (const k of ['products', 'items', 'results', 'data']) if (Array.isArray(data[k])) return data[k];
  return [];
}
// Free Fire BD প্রোডাক্ট ডাইনামিকভাবে খোঁজা (ID হার্ডকোড নয়)
async function vertexGetCatalog() {
  if (vertexCache.product && Date.now() - vertexCache.at < 10 * 60 * 1000) return vertexCache;
  const data = await vertexApi('GET', '/api/v1/reseller/products?group=top_up&per_page=100&page=1');
  const list = vertexList(data);
  let best = null, bestScore = -1;
  for (const prod of list) {
    const n = fftNorm((prod.name || '') + ' ' + (prod.slug || ''));
    if (!/free fire/.test(n)) continue;
    if (/indo|indonesia|shell|unipin|like|voucher|pin/.test(n)) continue;
    let score = 0;
    if (/\bbd\b|bangladesh/.test(n)) score += 4;
    if (/diamond|uid|top up|topup/.test(n)) score += 2;
    if (prod.in_stock !== false) score += 1;
    if (score > bestScore) { bestScore = score; best = prod; }
  }
  if (!best) throw Object.assign(new Error('Vertex Free Fire product not found'), { code: 'PRODUCT_NOT_FOUND', definite: true });
  const detail = await vertexApi('GET', '/api/v1/reseller/products/' + encodeURIComponent(best.id));
  const d = (detail && detail.product) || detail || {};
  const variations = d.variations || d.packages || best.variations || [];
  let rate = Number(d.usdt_rate || (detail && detail.usdt_rate) || 0);
  if (!rate) {
    try { const w = await vertexApi('GET', '/api/v1/reseller/wallet'); rate = Number((w && w.usdt_rate) || 0); } catch (e) {}
  }
  vertexCache = { at: Date.now(), product: best, variations: variations, rate: rate };
  return vertexCache;
}
// অর্ডারের জন্য Vertex variation + BDT খরচ (মিল/rate না হলে null)
async function vertexQuote(order) {
  const cat = await vertexGetCatalog();
  if (!cat.rate) return null;
  const synthetic = (cat.variations || []).filter(function (v) { return v && v.in_stock !== false; }).map(function (v) {
    const label = String(v.label || v.name || '');
    const dm = fftNorm(label).match(/(\d+) diamond/);
    return { package_id: v.id, name: label, product_name: '', product: '', amount: dm ? Number(dm[1]) : 0, _v: v };
  });
  const hit = fftMatchPackage(order, synthetic);
  if (!hit) return null;
  const usdt = Number(hit._v.reseller_price_usdt != null ? hit._v.reseller_price_usdt : hit._v.price_usdt);
  if (!Number.isFinite(usdt) || usdt <= 0) return null;
  return { product_id: cat.product.id, variation_id: hit._v.id, costBdt: usdt * cat.rate };
}
function vertexApplyStatus(order, data) {
  const o = (data && data.order) || data || {};
  if (o.id && !order.vertex_order_id) order.vertex_order_id = String(o.id);
  const st = String(o.status || '').toLowerCase();
  if (st) order.vertex_status = st;
  if (st === 'completed' || st === 'complete' || st === 'delivered' || st === 'success') {
    if (order.status === 'PROCESSING') {
      order.status = 'COMPLETED';
      order.completed_at = Date.now();
      order.auto_note = '';
      order.history = (Array.isArray(order.history) ? order.history : []).concat([{ status: 'completed', at: Date.now() }]);
      vertexLog(order.id, 'auto-delivery completed');
    }
    order.updated_at = Date.now(); saveOrders();
    return 'completed';
  }
  if (st === 'failed' || st === 'refunded' || st === 'cancelled' || st === 'canceled' || st === 'rejected') {
    order.updated_at = Date.now(); saveOrders();
    vertexLog(order.id, 'auto-delivery ' + st + ' (fallback/manual)');
    return 'failed';
  }
  if (st === 'partial' || st === 'partial_refunded') {
    // আংশিক ডেলিভারি — ফলব্যাক নয়, ম্যানুয়াল
    fftNote(order, 'Vertex Bazaar অটো ডেলিভারি ' + st + ' — ম্যানুয়ালি দেখুন', 'auto_failed');
    return 'partial';
  }
  order.updated_at = Date.now(); saveOrders();
  return '';
}
function vertexPoll(order, startedAt) {
  if (!VERTEX_API_KEY || !order.vertex_order_id || vertexPolling.has(order.id)) return;
  vertexPolling.add(order.id);
  const start = startedAt || Date.now();
  const tick = async function () {
    try {
      const data = await vertexApi('GET', '/api/v1/reseller/orders/' + encodeURIComponent(order.vertex_order_id));
      const r = vertexApplyStatus(order, data);
      if (r === 'completed' || r === 'partial') { vertexPolling.delete(order.id); return; }
      if (r === 'failed') {
        vertexPolling.delete(order.id);
        if (order.status === 'PROCESSING' && !order.fft_order_no) fftAutoDeliver(order); // নিশ্চিত ব্যর্থ — ফলব্যাক
        return;
      }
    } catch (e) {
      vertexLog(order.id, 'poll error ' + ((e && e.code) || 'network'));
    }
    if (order.status !== 'PROCESSING' || Date.now() - start > FFT_POLL_MAX_MS) { vertexPolling.delete(order.id); return; }
    const t = setTimeout(tick, VERTEX_POLL_MS);
    if (t.unref) t.unref();
  };
  const t = setTimeout(tick, VERTEX_POLL_MS);
  if (t.unref) t.unref();
}
// true = Vertex অর্ডার তৈরি হয়েছে (processing/completed); false = নিশ্চিত হয়নি, ফলব্যাক চলবে
async function vertexTryDeliver(order, playerId, quote) {
  try {
    const data = await vertexApi('POST', '/api/v1/reseller/orders', {
      product_id: quote.product_id,
      variation_id: quote.variation_id,
      quantity: 1,
      client_ref: order.id,
      fields: { player_id: playerId }
    });
    order.auto_supplier = 'Vertex Bazaar';
    const r = vertexApplyStatus(order, data);
    vertexLog(order.id, 'API order placed, status ' + String(order.vertex_status || 'processing'));
    if (r === 'failed') return false;
    if (!r) vertexPoll(order);
    return true;
  } catch (e) {
    const code = (e && e.code) || 'network';
    vertexLog(order.id, 'auto-delivery error ' + code);
    if (e && e.definite) return false; // INSUFFICIENT_WALLET ইত্যাদি — চার্জ হয়নি
    // অস্পষ্ট (timeout/network): অর্ডার তৈরি হয়ে থাকতে পারে — ডাবল ডেলিভারি এড়াতে ফলব্যাক নয়
    fftNote(order, 'Vertex Bazaar অটো ডেলিভারির অবস্থা অস্পষ্ট (' + code + ') — ম্যানুয়ালি দেখুন', 'auto_failed');
    return true;
  }
}
// ===== সাপ্লায়ার বাছাই: সস্তা আগে, ব্যর্থ হলে ফলব্যাক =====
function autoDeliver(order) {
  if (!order || order.status !== 'PROCESSING') return;
  if (!FFT_PRODUCTS[order.product_key]) return;
  if (order.vertex_order_id && order.vertex_status !== 'failed' && order.vertex_status !== 'refunded') { vertexPoll(order); return; }
  if (order.fft_order_no) { fftPoll(order); return; }
  if (autoInFlight.has(order.id)) return;
  const playerId = fftPlayerId(order);
  if (!playerId) return;
  if (!VERTEX_API_KEY) { fftAutoDeliver(order); return; }
  autoInFlight.add(order.id);
  (async function () {
    try {
      let quote = null;
      try { quote = await vertexQuote(order); } catch (e) { vertexLog(order.id, 'quote error ' + ((e && e.code) || 'network')); }
      if (!quote || quote.costBdt > Number(order.price)) { fftAutoDeliver(order); return; }
      // FreFireTopup খরচের সাথে তুলনা (না পেলে Vertex-ই)
      let fftCost = null;
      if (FREFIRETOPUP_API_KEY) {
        try {
          const pkg = fftMatchPackage(order, await fftGetProducts());
          if (pkg && Number.isFinite(Number(pkg.price))) fftCost = Number(pkg.price);
        } catch (e) {}
      }
      if (fftCost != null && fftCost <= quote.costBdt && fftCost <= Number(order.price)) { fftAutoDeliver(order); return; }
      const placed = await vertexTryDeliver(order, playerId, quote);
      if (!placed && order.status === 'PROCESSING' && !order.fft_order_no) fftAutoDeliver(order);
    } finally {
      autoInFlight.delete(order.id);
    }
  })();
}
function vertexResumePolling() {
  if (!VERTEX_API_KEY) return;
  orders.forEach(function (o) {
    if (o && o.status === 'PROCESSING' && o.vertex_order_id &&
        o.vertex_status !== 'failed' && o.vertex_status !== 'refunded') vertexPoll(o);
  });
}

// ===== FreFireTopup প্যাকেজ/দাম অটো-সিঙ্ক =====
// API-তে নতুন প্যাকেজ এলে সাইটে নিজে নিজে দেখাবে; দাম = API দাম + মার্জিন,
// তবে অনুমোদিত দামের নিচে কখনো নয়। API কেনা দাম/key ক্লায়েন্টে যায় না —
// শুধু সাইটের বিক্রির দাম। Admin config-এ প্যাকেজ সেভ থাকলে সেটাই জিতবে।
const FFT_SYNC_FILE = path.join(DATA_DIR, 'fft-sync.json');
const FFT_SYNC_TTL_MS = 10 * 60 * 1000;
const FFT_PRICE_FLOOR = {
  '25 Diamond': 22, '50 Diamond': 40, '115 Diamond': 85, '240 Diamond': 165,
  '355 Diamond': 245, '480 Diamond': 325, '610 Diamond': 410, '1240 Diamond': 815,
  '2530 Diamond': 1600, '5060 Diamond': 3160, '10120 Diamond': 6280,
  'WEEKLY': 165, 'MONTHLY': 800, '1X Weekly Lite': 45
};
let fftSync = null;          // {at, ok, error, added, updated, removed, unavailable, packages:{uid:[...],...}}
let fftSyncLoaded = false;
let fftSyncInFlight = null;

function loadFftSync() {
  if (fftSyncLoaded) return;
  fftSyncLoaded = true;
  try {
    const j = JSON.parse(fs.readFileSync(FFT_SYNC_FILE, 'utf8'));
    if (j && typeof j === 'object' && j.packages) fftSync = j;
  } catch (e) {}
}
function saveFftSync() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(FFT_SYNC_FILE + '.tmp', JSON.stringify(fftSync, null, 2));
    fs.renameSync(FFT_SYNC_FILE + '.tmp', FFT_SYNC_FILE);
  } catch (e) {}
  if (USE_GH && typeof storage !== 'undefined' && storage.ok) {
    enqueue(function () { return ghPut(GH_DIR + '/fft-sync.json', Buffer.from(JSON.stringify(fftSync, null, 2)), 'Update FreFireTopup sync status'); }).catch(function () {});
  }
  if (typeof scheduleBlobPush === 'function') scheduleBlobPush();
}
function fftSitePrice(apiPrice, name, staticPrice) {
  const floor = Math.max(FFT_PRICE_FLOOR[name] || 0, Number(staticPrice) || 0);
  // জানা প্যাকেজে অনুমোদিত দামই থাকবে (খরচ বেড়ে গেলে অন্তত ৳২ লাভ);
  // নতুন প্যাকেজে API দাম + max(৳২, ~৬%) মার্জিন।
  if (floor) return Math.max(floor, Math.ceil(apiPrice) + 2);
  return Math.ceil(apiPrice + Math.max(2, Math.ceil(apiPrice * 0.06)));
}
// API প্যাকেজ -> সাইটের প্রোডাক্ট + ক্যানোনিকাল নাম (অটো ডেলিভারির ম্যাচার যেন মেলাতে পারে)
function fftClassify(p) {
  const an = fftNorm((p.product_name || '') + ' ' + (p.name || '') + ' ' + (p.product || ''));
  if (/indo|shell|unipin|voucher|like/.test(an)) return null;
  if (Array.isArray(p.requires) && p.requires.length && p.requires.indexOf('player_id') < 0) return null;
  function mult(word) {
    const a = an.match(new RegExp('(\\d+) ?x ' + word));
    const b = an.match(new RegExp(word + ' ?x ?(\\d+)'));
    return Number((a && a[1]) || (b && b[1]) || 1);
  }
  if (/level up/.test(an)) {
    if (/full/.test(an)) return [{ key: 'lu', name: 'Full Level Up (1270 Diamond)' }];
    const lvl = an.match(/level (\d+)/);
    if (lvl) return [{ key: 'lu', name: 'Level Up Package - Level ' + lvl[1] }];
    return null;
  }
  if (/weekly lite/.test(an)) return [{ key: 'wl', name: mult('weekly lite') + 'X Weekly Lite' }];
  if (/weekly|monthly/.test(an)) {
    const w = /weekly/.test(an) ? mult('weekly') : 0;
    const mo = /monthly/.test(an) ? mult('monthly') : 0;
    let name;
    if (w && mo) name = w + 'X WEEKLY+' + mo + 'X MONTHLY';
    else if (w) name = w > 1 ? w + 'X WEEKLY' : 'WEEKLY';
    else name = mo > 1 ? mo + 'X MONTHLY' : 'MONTHLY';
    const out = [{ key: 'wm', name: name }];
    if ((w === 1 && !mo) || (mo === 1 && !w)) out.push({ key: 'uid', name: name });
    return out;
  }
  const dm = an.match(/(\d+) diamond/);
  const amount = Number(p.amount) || (dm ? Number(dm[1]) : 0);
  if (amount > 0 && (/diamond/.test(an) || /uid|topup|top up/.test(an))) {
    return [{ key: 'uid', name: amount + ' Diamond' }];
  }
  return null;
}
function fftBuildSynced(list) {
  const defs = getDefaults();
  const packages = { uid: [], wm: [], wl: [], lu: [] };
  const unavailable = [];
  const seen = {};
  (Array.isArray(list) ? list : []).forEach(function (p) {
    if (!p || !p.package_id) return;
    const targets = fftClassify(p);
    if (!targets) return;
    const apiPrice = Number(p.price);
    if (!Number.isFinite(apiPrice) || apiPrice <= 0) return;
    targets.forEach(function (t) {
      const id = t.key + '|' + t.name;
      if (seen[id]) return;
      seen[id] = true;
      if (p.in_stock === false) { unavailable.push({ product: t.key, name: t.name }); return; }
      const stat = ((defs[t.key] || {}).packages || []).filter(function (x) { return x.name === t.name; })[0];
      packages[t.key].push({ name: t.name, label: t.name, price: fftSitePrice(apiPrice, t.name, stat && stat.price) });
    });
  });
  return { packages: packages, unavailable: unavailable };
}
async function fftDoSync() {
  loadFftSync();
  const prev = fftSync;
  try {
    const data = await fftApi('GET', '/products', null, 8000);
    const list = Array.isArray(data) ? data : [];
    fftProductsCache = { at: Date.now(), list: list };
    const built = fftBuildSynced(list);
    const defs = getDefaults();
    const added = [], updated = [], removed = [];
    Object.keys(built.packages).forEach(function (key) {
      const prevMap = {};
      ((prev && prev.packages && prev.packages[key]) || []).forEach(function (x) { prevMap[x.name] = x.price; });
      const staticMap = {};
      ((defs[key] || {}).packages || []).forEach(function (x) { staticMap[x.name] = x.price; });
      const nowNames = {};
      built.packages[key].forEach(function (x) {
        nowNames[x.name] = true;
        if (!(x.name in prevMap) && !(x.name in staticMap)) added.push({ product: key, name: x.name, price: x.price });
        else if ((x.name in prevMap) && prevMap[x.name] !== x.price) updated.push({ product: key, name: x.name, price: x.price, from: prevMap[x.name] });
        else if (!(x.name in prevMap) && (x.name in staticMap) && staticMap[x.name] !== x.price) updated.push({ product: key, name: x.name, price: x.price, from: staticMap[x.name] });
      });
      Object.keys(prevMap).forEach(function (name) {
        if (!nowNames[name]) removed.push({ product: key, name: name, price: prevMap[name] });
      });
    });
    const goneMap = {};
    ((prev && prev.gone) || []).concat(removed).forEach(function (x) { goneMap[x.product + '|' + x.name] = x; });
    Object.keys(built.packages).forEach(function (key) {
      built.packages[key].forEach(function (x) { delete goneMap[key + '|' + x.name]; });
    });
    fftSync = { at: Date.now(), ok: true, error: '', added: added, updated: updated, removed: removed, gone: Object.values(goneMap), unavailable: built.unavailable, packages: built.packages };
    saveFftSync();
    console.log('[FreFireTopup sync] ok, +' + added.length + ' added, ' + updated.length + ' updated, ' + removed.length + ' removed');
  } catch (e) {
    const code = (e && e.code) || 'network';
    fftSync = {
      at: Date.now(), ok: false, error: code, added: [], updated: [], removed: [],
      gone: (prev && prev.gone) || [],
      unavailable: (prev && prev.unavailable) || [],
      packages: (prev && prev.packages) || { uid: [], wm: [], wl: [], lu: [] }
    };
    saveFftSync();
    console.log('[FreFireTopup sync] failed: ' + code);
  }
  return fftSync;
}
// ক্যাশ ১০ মিনিট; মেয়াদ শেষ হলে নতুন সিঙ্ক (একসাথে একটাই)
function fftEnsureSync(force) {
  loadFftSync();
  if (!FREFIRETOPUP_API_KEY) return Promise.resolve(null);
  if (!force && fftSync && fftSync.ok && Date.now() - fftSync.at < FFT_SYNC_TTL_MS) return Promise.resolve(fftSync);
  if (!force && fftSync && !fftSync.ok && Date.now() - fftSync.at < 60 * 1000) return Promise.resolve(fftSync);
  if (!fftSyncInFlight) fftSyncInFlight = fftDoSync().finally(function () { fftSyncInFlight = null; });
  return fftSyncInFlight;
}
// কার্যকর প্যাকেজ: admin override > static + synced (synced দাম/নতুন প্যাকেজ জেতে,
// আগে synced ছিল কিন্তু এখন নেই এমন প্যাকেজ বাদ; static কম্বো/কম্পোজিট থাকে)
function fftMergedPackages(key, staticPackages) {
  const c = (config.prod || {})[key] || {};
  if (c.packages && c.packages.length) return c.packages;
  loadFftSync();
  const synced = (fftSync && fftSync.packages && fftSync.packages[key]) || [];
  if (!FFT_PRODUCTS[key] || !synced.length) return staticPackages;
  const syncedMap = {};
  synced.forEach(function (x) { syncedMap[x.name] = x; });
  const removedNames = {};
  ((fftSync && (fftSync.gone || fftSync.removed)) || []).forEach(function (x) { if (x.product === key) removedNames[x.name] = true; });
  const out = [];
  const used = {};
  (staticPackages || []).forEach(function (x) {
    if (removedNames[x.name] && !syncedMap[x.name]) return;
    if (syncedMap[x.name]) { out.push(syncedMap[x.name]); used[x.name] = true; }
    else out.push(x);
  });
  synced.forEach(function (x) { if (!used[x.name] && !out.some(function (y) { return y.name === x.name; })) out.push(x); });
  return out;
}
function fftSyncStatusView() {
  loadFftSync();
  if (!FREFIRETOPUP_API_KEY) return { configured: false, ok: false, error: 'no_api_key', at: 0, added: [], updated: [], removed: [], unavailable: [], counts: {} };
  if (!fftSync) return { configured: true, ok: false, error: 'not_synced_yet', at: 0, added: [], updated: [], removed: [], unavailable: [], counts: {} };
  const counts = {};
  Object.keys(fftSync.packages || {}).forEach(function (k) { counts[k] = (fftSync.packages[k] || []).length; });
  return {
    configured: true, ok: !!fftSync.ok, error: fftSync.error || '', at: fftSync.at || 0,
    added: fftSync.added || [], updated: fftSync.updated || [],
    removed: fftSync.removed || [], unavailable: fftSync.unavailable || [], counts: counts
  };
}

// ===== Admin দিয়ে বদলানো যায় এমন পেমেন্ট মাধ্যম =====
// Add Money পেজে আলাদা মাধ্যমের কার্ড দেখানো হয় না (ডিপোজিট ফ্লো):
// UddoktaPay মাধ্যম (bKash/Nagad/Rocket/Upay) একসাথে একটাই "UddoktaPay" গেটওয়ে
// কার্ড হয় — কাস্টমার টাকা লিখে Add Money চাপলে চেকআউট-v2 দিয়ে পেমেন্ট পেজে
// যায়, আর মেথড সিলেকশন ওই চেকআউটেই হয়; চেকআউটে কোন গেটওয়ে দেখাবে সেটা
// UddoktaPay ড্যাশবোর্ডে ঠিক হয়। Manual মাধ্যম নিজের আলাদা
// গেটওয়ে কার্ড পায়: কাস্টমার TrxID দেয়, অ্যাডমিন যাচাই করে Approve করে।
// প্রতিটি মাধ্যমের আসল লোগো ছবি repo-তেই থাকে (bkash.png, nagad.png, rocket.png, upay.png)।
const METHOD_LABELS = { bkash: 'bKash Live Payment', nagad: 'Nagad Personal', rocket: 'Rocket Personal', upay: 'Upay Personal', eps: 'EPS Live Payment', kspay: 'KS Pay' };
const METHOD_LOGOS = { bkash: '/bkash.png', nagad: '/nagad.png', rocket: '/rocket.png', upay: '/upay.png', eps: '', kspay: '' };
const DEFAULT_PAYMENT_METHODS = [
  { id: 'bkash', name: 'bKash', label: 'bKash Personal', type: 'sms', enabled: true, details: '01537545002', instructions: 'bKash অ্যাপ থেকে Send Money করুন, তারপর TrxID দিন', logo: '/bkash.png' },
  { id: 'nagad', name: 'Nagad', label: 'Nagad Personal', type: 'sms', enabled: true, details: '', instructions: 'Nagad অ্যাপ থেকে Send Money করুন, তারপর TrxID দিন', logo: '/nagad.png' },
  { id: 'rocket', name: 'Rocket', label: 'Rocket Personal', type: 'sms', enabled: true, details: '', instructions: 'Rocket অ্যাপ থেকে Send Money করুন, তারপর TrxID দিন', logo: '/rocket.png' },
  { id: 'upay', name: 'Upay', label: 'Upay Personal', type: 'sms', enabled: true, details: '', instructions: 'Upay অ্যাপ থেকে Send Money করুন, তারপর TrxID দিন', logo: '/upay.png' },
  { id: 'eps', name: 'EPS', label: 'EPS Live Payment', type: 'eps', enabled: true, details: '', instructions: 'EPS-এর পেজে কার্ড/মোবাইল ব্যাংকিং দিয়ে পেমেন্ট করুন', logo: '' },
  { id: 'kspay', name: 'KS Pay', label: 'KS Pay', type: 'kspay', enabled: true, details: '', instructions: 'KS Pay-এর পেজে bKash/Nagad/Rocket/Upay দিয়ে পেমেন্ট করুন', logo: '' },
];
const MAX_PAYMENT_METHODS = 20;
function getPaymentMethods() {
  const list = Array.isArray(config.paymentMethods)
    ? config.paymentMethods.map(function (m) { return Object.assign({}, m); })
    : DEFAULT_PAYMENT_METHODS.map(function (m) { return Object.assign({}, m); });
  // পুরনো সেভ করা তালিকায় EPS না থাকলেও EPS কার্ড থাকবে (admin থেকে বন্ধ করা যাবে)
  list.forEach(function (m) {
    // Default bKash receiving number (owner-authorised, public on site):
    // redeploy/restart-এ admin config মুছে গেলেও নম্বর থাকবে; admin-এ বসানো নম্বরই জিতবে।
    if (m.id === 'bkash' && m.type === 'sms' && !String(m.details || '').trim()) m.details = '01537545002';
  });
  if (!list.some(function (m) { return m.id === 'eps' || m.type === 'eps'; })) {
    list.push(Object.assign({}, DEFAULT_PAYMENT_METHODS.filter(function (m) { return m.id === 'eps'; })[0]));
  }
  // পুরনো সেভ করা তালিকায় KS Pay না থাকলেও কার্ড থাকবে (admin থেকে বন্ধ করা যাবে)
  if (!list.some(function (m) { return m.id === 'kspay' || m.type === 'kspay'; })) {
    list.push(Object.assign({}, DEFAULT_PAYMENT_METHODS.filter(function (m) { return m.id === 'kspay'; })[0]));
  }
  return list;
}
function slugMethodId(name, taken) {
  let base = String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'method';
  let id = base, n = 2;
  while (taken.indexOf(id) !== -1) { id = base + '-' + (n++); }
  return id;
}
function cleanPaymentMethod(m) {
  if (!m || typeof m !== 'object') throw new Error('পেমেন্ট মাধ্যমের তথ্য ঠিক নেই');
  const name = String(m.name || '').trim().slice(0, 60);
  if (!name) throw new Error('মাধ্যমের নাম দিন');
  const type = m.type === 'sms' ? 'sms' : m.type === 'eps' ? 'eps' : m.type === 'kspay' ? 'kspay' : m.type === 'uddoktapay' ? 'uddoktapay' : m.type === 'manual' ? 'manual' : null;
  if (!type) throw new Error('ধরন ঠিক নেই (sms / eps / kspay / uddoktapay / manual)');
  const id = String(m.id || '').trim().toLowerCase();
  if (id && !/^[a-z0-9][a-z0-9-]{0,39}$/.test(id)) throw new Error('আইডি ঠিক নেই');
  const logo = String(m.logo || '').trim();
  const label = String(m.label || '').trim().slice(0, 80) || name;
  return {
    id: id || null,
    name: name,
    label: label,
    type: type,
    enabled: m.enabled !== false,
    details: String(m.details || '').trim().slice(0, 500),
    instructions: String(m.instructions || '').trim().slice(0, 1000),
    logo: /^\/[A-Za-z0-9._-]+\.(png|jpg|jpeg|webp|svg)$/.test(logo) ? logo : ''
  };
}
// ডিসপ্লে লেবেল/লোগো যোগ করে (পুরনো সেভ করা তালিকাতেও নতুন লেবেল/লোগো দেখায়)
function withMethodDisplay(m) {
  const out = Object.assign({}, m);
  // Gateway কার্ডের নাম screenshot-এর মতো নির্দিষ্ট (bKash SMS হলেও কার্ডে Live Payment)
  if (METHOD_LABELS[out.id] && (out.id === 'eps' || !out.label || out.label === 'bKash Personal')) out.label = METHOD_LABELS[out.id];
  out.label = out.label || METHOD_LABELS[out.id] || out.name;
  out.logo = out.logo || METHOD_LOGOS[out.id] || '';
  if (out.type === 'eps' || out.id === 'eps') { out.type = 'eps'; out.configured = epsConfigured(); out.sandbox = EPS_SANDBOX; }
  if (out.type === 'kspay' || out.id === 'kspay') { out.type = 'kspay'; out.configured = ksPayConfigured(); out.webhook_configured = !!KSPAY_WEBHOOK_SECRET; }
  return out;
}
function sanitizePaymentMethods(list) {
  if (!Array.isArray(list)) return null;
  const out = [], seen = {};
  list.slice(0, MAX_PAYMENT_METHODS).forEach(function (m) {
    try {
      const c = cleanPaymentMethod(m);
      // পুরনো সেভ করা bKash/Nagad/Rocket/Upay (uddoktapay ধরন) এখন নিজস্ব SMS অটো পেমেন্টে চলবে
      if (c.type === 'uddoktapay' && ['bkash', 'nagad', 'rocket', 'upay'].indexOf(c.id) !== -1) c.type = 'sms';
      if (!c.id) c.id = slugMethodId(c.name, Object.keys(seen));
      if (seen[c.id]) return;
      seen[c.id] = 1;
      out.push(c);
    } catch (e) {}
  });
  return out;
}


// ===== EPS Live Payment: token, initialize, verify, credit =====
// EPS merchant account চালু না থাকলে (env ফাঁকা) কোনো fake success নয় —
// কার্ড দেখাবে, কিন্তু পেমেন্ট চাপলে পরিষ্কার বাংলা বার্তা আসবে।
function epsConfigured() {
  return !!(EPS_USERNAME && EPS_PASSWORD && EPS_MERCHANT_ID && EPS_STORE_ID && EPS_HASH_KEY);
}
function epsMethod() {
  return getPaymentMethods().filter(function (m) { return (m.id === 'eps' || m.type === 'eps') && m.enabled; })[0] || null;
}
function epsHash(value) {
  return crypto.createHmac('sha512', Buffer.from(EPS_HASH_KEY, 'utf8')).update(String(value), 'utf8').digest('base64');
}
async function epsFetch(method, apiPath, payload, headers) {
  let r;
  try {
    r = await fetch(EPS_API_BASE + apiPath, {
      method: method,
      headers: Object.assign({ 'Content-Type': 'application/json', 'Accept': 'application/json' }, headers || {}),
      body: payload ? JSON.stringify(payload) : undefined,
      signal: AbortSignal.timeout(15000)
    });
  } catch (e) {
    console.log('[EPS] fetch-error ' + apiPath + ': ' + ((e && e.message) || e));
    throw e;
  }
  let txt = '';
  try { txt = await r.text(); } catch (e) { txt = ''; }
  let j = null;
  try { j = txt ? JSON.parse(txt) : null; } catch (e) { j = null; }
  if (!r.ok || !j || typeof j !== 'object') {
    console.log('[EPS] HTTP ' + r.status + ' ' + apiPath + ': ' + String(txt || '').replace(/\s+/g, ' ').slice(0, 300));
    throw new Error('eps_failed_' + r.status);
  }
  return j;
}
async function epsGetToken() {
  const j = await epsFetch('POST', '/v1/Auth/GetToken',
    { userName: EPS_USERNAME, password: EPS_PASSWORD },
    { 'x-hash': epsHash(EPS_USERNAME) });
  const token = j.token || j.Token || j.accessToken || '';
  if (!token) throw new Error('eps_no_token');
  return token;
}
function newEpsMerchantTxnId() {
  for (let i = 0; i < 50; i++) {
    const id = String(Date.now()) + String(Math.floor(100 + Math.random() * 900));
    if (!payments.some(function (x) { return x.invoice_id === id; }) &&
        !orders.some(function (x) { return x.invoice_id === id; })) return id;
  }
  return String(Date.now()) + String(Math.floor(1000 + Math.random() * 9000));
}
async function epsInitialize(rec, sess, req, productName) {
  const token = await epsGetToken();
  const mtid = rec.invoice_id;
  const payload = {
    merchantId: EPS_MERCHANT_ID,
    storeId: EPS_STORE_ID,
    CustomerOrderId: rec.purpose === 'order' && rec.order_id ? rec.order_id : ('AM-' + mtid),
    merchantTransactionId: mtid,
    transactionTypeId: 1,
    financialEntityId: 0,
    transitionStatusId: 0,
    totalAmount: Number(rec.amount),
    ipAddress: clientIp(req),
    version: '1',
    successUrl: SITE_URL + '/eps/success?mtid=' + encodeURIComponent(mtid),
    failUrl: SITE_URL + '/eps/fail?mtid=' + encodeURIComponent(mtid),
    cancelUrl: SITE_URL + '/eps/cancel?mtid=' + encodeURIComponent(mtid),
    customerName: (sess && sess.name) || rec.name || 'Customer',
    customerEmail: (sess && sess.email) || rec.email || '',
    CustomerAddress: 'Dhaka',
    CustomerAddress2: '',
    CustomerCity: 'Dhaka',
    CustomerState: 'Dhaka',
    CustomerPostcode: '1200',
    CustomerCountry: 'BD',
    CustomerPhone: rec.customer_phone || '',
    ShipmentName: '', ShipmentAddress: '', ShipmentAddress2: '', ShipmentCity: '',
    ShipmentState: '', ShipmentPostcode: '', ShipmentCountry: '',
    ValueA: rec.purpose || '', ValueB: rec.order_id || '', ValueC: '', ValueD: '',
    ShippingMethod: 'NO',
    NoOfItem: '1',
    ProductName: productName || 'FireDiamondBD',
    ProductProfile: 'general',
    ProductCategory: 'Game Top Up',
    ProductList: [{ ProductName: productName || 'FireDiamondBD', NoOfItem: '1', ProductProfile: 'general', ProductCategory: 'Game Top Up', ProductPrice: String(rec.amount) }]
  };
  const j = await epsFetch('POST', '/v1/EPSEngine/InitializeEPS', payload,
    { 'x-hash': epsHash(mtid), 'Authorization': 'Bearer ' + token });
  const url = j.RedirectURL || j.redirectURL || j.RedirectUrl || j.paymentUrl || j.PaymentUrl || '';
  if (!url || typeof url !== 'string') {
    console.log('[EPS] initialize bad-shape: ' + String(j.ErrorMessage || j.errorMessage || j.ErrorCode || 'no RedirectURL').slice(0, 200));
    throw new Error('eps_no_redirect');
  }
  return url;
}
async function epsVerify(mtid) {
  const token = await epsGetToken();
  return epsFetch('GET', '/v1/EPSEngine/CheckMerchantTransactionStatus?merchantTransactionId=' + encodeURIComponent(mtid), null,
    { 'x-hash': epsHash(mtid), 'Authorization': 'Bearer ' + token });
}
function epsStatusOk(v) {
  const st = String((v && (v.Status || v.status || v.TransactionStatus || v.transactionStatus)) || '').trim().toLowerCase();
  return st === 'success' || st === 'successful' || st === 'completed' || st === 'paid';
}
// Verify হওয়া EPS পেমেন্ট প্রয়োগ — Add Money ওয়ালেট ক্রেডিট, Instant Pay অর্ডার PROCESSING। Idempotent।
function applyEpsPayment(rec, v) {
  if (!rec) return { ok: false };
  if (rec.status === 'COMPLETED') return { ok: true, already: true };
  const amt = Number(v && (v.TotalAmount != null ? v.TotalAmount : v.totalAmount != null ? v.totalAmount : v.amount));
  if (!Number.isFinite(amt) || Math.round(amt * 100) !== Math.round(Number(rec.amount) * 100)) {
    console.log('[EPS] amount mismatch for ' + rec.invoice_id);
    return { ok: false, error: 'amount_mismatch' };
  }
  const epsTx = String((v && (v.EpsTransactionId || v.EPSTransactionId || v.epsTransactionId || v.TransactionId)) || '');
  if (epsTx && payments.some(function (x) { return x !== rec && x.status === 'COMPLETED' && String(x.transaction_id || '') === epsTx; })) {
    rec.status = 'COMPLETED'; rec.transaction_id = epsTx; savePayments();
    return { ok: true, already: true };
  }
  if (rec.purpose === 'order') {
    const o = markOrderPaid({ invoice_id: rec.invoice_id, amount: amt, transaction_id: epsTx,
      metadata: { order_id: rec.order_id || '', purpose: 'order', sub: rec.sub || '', email: rec.email || '' } }, null, false);
    if (!o || (o.status !== 'PROCESSING' && o.status !== 'COMPLETED')) return { ok: false, error: 'order_not_paid' };
    rec.status = 'COMPLETED'; rec.transaction_id = epsTx; savePayments();
    return { ok: true, order: o };
  }
  const u = findUserBySub(rec.sub) || findUserByEmail(rec.email);
  if (!u) return { ok: false, error: 'user_not_found' };
  u.balance = Math.round((userBalance(u) + Number(rec.amount)) * 100) / 100;
  saveUsersLocal(); saveUsersRemote();
  rec.status = 'COMPLETED'; rec.transaction_id = epsTx; savePayments();
  return { ok: true, balance: u.balance };
}

// ===== KS Pay: create, verify, webhook, credit =====
// KSPAY_API_KEY না থাকলে KS Pay কার্ড দেখানো হয় না — আগের SMS gateway fallback চলবে।
function ksPayConfigured() { return !!KSPAY_API_KEY; }
function ksPayMethod() {
  return getPaymentMethods().filter(function (m) { return (m.id === 'kspay' || m.type === 'kspay') && m.enabled; })[0] || null;
}
async function ksPayFetch(method, apiPath, payload) {
  let r;
  try {
    r = await fetch(KSPAY_BASE_URL + apiPath, {
      method: method,
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'Authorization': 'Bearer ' + KSPAY_API_KEY },
      body: payload ? JSON.stringify(payload) : undefined,
      signal: AbortSignal.timeout(15000)
    });
  } catch (e) {
    console.log('[KS Pay] fetch-error ' + apiPath + ': ' + ((e && e.message) || e));
    throw e;
  }
  let txt = '';
  try { txt = await r.text(); } catch (e) { txt = ''; }
  let j = null;
  try { j = txt ? JSON.parse(txt) : null; } catch (e) { j = null; }
  if (!r.ok || !j || typeof j !== 'object') {
    console.log('[KS Pay] HTTP ' + r.status + ' ' + apiPath + ': ' + String(txt || '').replace(/\s+/g, ' ').slice(0, 300));
    throw new Error('kspay_failed_' + r.status);
  }
  return j;
}
function newKsPayRef(purpose, orderId) {
  const base = purpose === 'order' && orderId ? ('FIRE-' + orderId) : 'FIRE-AM';
  for (let i = 0; i < 50; i++) {
    const ref = base + '-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    if (!payments.some(function (x) { return x.ks_order_ref === ref; })) return ref;
  }
  return base + '-' + Date.now() + '-' + Math.floor(Math.random() * 100000);
}
// Completed KS Pay পেমেন্ট প্রয়োগ — Add Money ওয়ালেট ক্রেডিট, Instant Pay অর্ডার PROCESSING। Idempotent।
function applyKsPayPayment(rec, v) {
  if (!rec) return { ok: false };
  if (rec.status === 'COMPLETED') {
    const u0 = findUserBySub(rec.sub) || findUserByEmail(rec.email);
    return { ok: true, already: true, balance: userBalance(u0) };
  }
  const amt = Number(v && v.amount);
  if (!Number.isFinite(amt) || Math.round(amt * 100) !== Math.round(Number(rec.amount) * 100)) {
    console.log('[KS Pay] amount mismatch for ' + rec.invoice_id);
    return { ok: false, error: 'amount_mismatch' };
  }
  const tx = String((v && (v.trx_id || v.transaction_id)) || '');
  if (tx && payments.some(function (x) { return x !== rec && x.status === 'COMPLETED' && String(x.transaction_id || '') === tx; })) {
    // একই TrxID দিয়ে আগেই credit হয়েছে — এই record নীরবে COMPLETED করে
    // দিলে টাকা যোগ না হয়েও সফল দেখাত। Pending রেখে স্পষ্ট error দাও।
    console.log('[KS Pay] duplicate trx for ' + rec.invoice_id);
    return { ok: false, error: 'এই TrxID দিয়ে আগেই টাকা যোগ হয়েছে' };
  }
  if (rec.purpose === 'order') {
    const o = markOrderPaid({ invoice_id: rec.invoice_id, amount: amt, transaction_id: tx,
      metadata: { order_id: rec.order_id || '', purpose: 'order', sub: rec.sub || '', email: rec.email || '' } }, null, false);
    if (!o || (o.status !== 'PROCESSING' && o.status !== 'COMPLETED')) return { ok: false, error: 'order_not_paid' };
    rec.status = 'COMPLETED'; rec.transaction_id = tx;
    rec.sender_number = String((v && v.sender_number) || rec.sender_number || '');
    rec.ks_method = String((v && v.payment_method) || '');
    savePayments();
    if (o.status === 'PROCESSING') pushAlert('order:' + o.id + ':PROCESSING', '📦 Order ডেলিভারি বাকি',
      (o.product || '') + ' — ' + (o.package || '') + '\n৳' + (o.price || amt),
      'পেমেন্ট হয়ে গেছে। নতুন অর্ডার ডেলিভারি করুন। ' + (o.price || amt) + ' টাকা।',
      'Payment done. Please deliver the order. ' + (o.price || amt) + ' taka.');
    return { ok: true, order: o };
  }
  let u = findUserBySub(rec.sub) || findUserByEmail(rec.email);
  if (!u) {
    // User record হারিয়ে গেলেও (data-save blocked + restart) টাকা আটকে
    // থাকবে না: payment record-এর sub/email দিয়ে stub user বানিয়ে credit।
    // পরে login হলে recordUser email/sub মিলিয়ে আসল record-এ মিশিয়ে দেবে।
    if (!rec.sub && !rec.email) return { ok: false, error: 'user_not_found' };
    u = { sub: rec.sub || '', name: rec.name || '', email: rec.email || '', picture: '',
      firstSeen: Date.now(), lastSeen: Date.now(), logins: 0, balance: 0 };
    users.unshift(u);
    if (users.length > 500) users.length = 500;
  }
  u.balance = Math.round((userBalance(u) + Number(rec.amount)) * 100) / 100;
  saveUsersLocal(); saveUsersRemote();
  rec.status = 'COMPLETED'; rec.transaction_id = tx;
  rec.credited_to = u.sub || u.email || ''; rec.credited_at = Date.now();
  rec.sender_number = String((v && v.sender_number) || rec.sender_number || '');
  rec.ks_method = String((v && v.payment_method) || '');
  savePayments();
  scheduleBlobPush(300); // credit-এর পর দ্রুত durable save, response আটকায় না
  return { ok: true, balance: u.balance, credited: Number(rec.amount) };
}
function ksPayStatusOk(v) {
  const st = String((v && (v.payment_status || v.status)) || '').trim().toLowerCase();
  return st === 'completed' || st === 'success' || st === 'successful' || st === 'paid';
}
// Payment record হারিয়ে গেলে (data-save blocked অবস্থায় deploy/restart)
// KS Pay verify থেকে record আবার বানানো — নাহলে Confirm-এ 404 এসে wallet
// credit চিরতরে আটকে যেত। KS Pay-র customer_email দিয়েই wallet মেলে।
async function ensureKsPayRec(invoiceId) {
  let rec = payments.filter(function (x) { return x.invoice_id === invoiceId; })[0];
  if (rec) return { rec: rec, v: null };
  if (!ksPayConfigured()) return { rec: null, v: null, error: 'KS Pay configured না', code: 503 };
  let v;
  try { v = await ksPayFetch('GET', '/api/v1/payments/' + encodeURIComponent(invoiceId), null); }
  catch (e) {
    if (String(e && e.message || '').indexOf('kspay_failed_404') >= 0)
      return { rec: null, v: null, error: 'পেমেন্ট পাওয়া যায়নি', code: 404 };
    return { rec: null, v: null, error: 'KS Pay থেকে verify করা যায়নি, আবার চেষ্টা করুন', code: 502 };
  }
  if (!ksPayStatusOk(v)) return { rec: null, v: v, error: 'KS Pay-তে এই পেমেন্ট এখনো completed না — আগে KS Pay-তে Approve করুন', code: 400 };
  const ref = String(v.order_id || '');
  let purpose = 'add_money', orderId = '';
  if (ref.indexOf('FIRE-') === 0 && ref.indexOf('FIRE-AM-') !== 0) {
    // ref = FIRE-<orderId>-<...>; order থাকলেই order purpose, নাহলে wallet
    const m = ref.match(/^FIRE-(.+)-[A-Z0-9]+-[A-Z0-9]+$/);
    const oid = m ? m[1] : '';
    if (oid && orders.some(function (x) { return x.id === oid; })) { purpose = 'order'; orderId = oid; }
  }
  rec = { invoice_id: invoiceId, transaction_id: '', amount: Number(v.amount) || 0,
    method: 'KS Pay', method_id: 'kspay', source: 'kspay',
    sender_number: String(v.sender_number || ''), status: 'PENDING', date: Date.now(),
    purpose: purpose, order_id: orderId, ks_order_ref: ref, customer_phone: '',
    // customer_email দিয়ে আসল account মিললে তার sub-ই বসাও, যাতে credit
    // আর wallet balance একই record-এ থাকে (stub-এ আটকে না যায়)।
    sub: (function () { const cu = findUserByEmail(String(v.customer_email || '')); return cu ? (cu.sub || '') : ''; })(),
    email: String(v.customer_email || ''), name: String(v.customer_name || '') };
  payments.unshift(rec);
  if (payments.length > 1000) payments.length = 1000;
  savePayments();
  console.log('[KS Pay] record reconstructed for ' + invoiceId);
  return { rec: rec, v: v };
}

// ===== SMS অটো পেমেন্ট: নম্বর, SMS পার্সিং, ম্যাচিং, ক্রেডিট =====
// Claim-এর মেয়াদ ২৪ ঘণ্টা (এর মধ্যে SMS এলে অটো মিলবে)। ফোন থেকে আসা SMS ৭ দিন পর্যন্ত
// সংরক্ষিত থাকে, তাই SMS আগে এলে কাস্টমার ৭ দিনের মধ্যে claim করলেও মিলবে।
const SMS_CLAIM_TTL_MS = 24 * 60 * 60 * 1000;
const SMS_MATCH_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
function methodNumber(m) {
  const d = String((m && m.details) || '').replace(/[^0-9+]/g, '');
  const mm = d.match(/(?:\+?880|0)(1[3-9]\d{8})/);
  return mm ? '0' + mm[1] : '';
}
function smsMethodsReady() {
  return getPaymentMethods().filter(function (m) { return m.type === 'sms' && m.enabled && methodNumber(m); });
}
function bnToEnDigits(t) {
  return String(t || '').replace(/[০-৯]/g, function (c) { return '০১২৩৪৫৬৭৮৯'.indexOf(c); });
}
function normPhone(v) {
  const d = bnToEnDigits(v).replace(/[^0-9]/g, '');
  const mm = d.match(/(?:880)?(1[3-9]\d{8})$/);
  return mm ? '0' + mm[1] : '';
}
function normTrxId(v) { return String(v || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, ''); }
// money-received SMS পার্স করা (বাংলা + ইংরেজি)। OTP/পাঠানো/পেমেন্ট-আউট SMS কখনো গ্রহণ হয় না।
function parseMoneySms(senderId, rawText) {
  const text = bnToEnDigits(rawText).replace(/\s+/g, ' ').trim().slice(0, 1000);
  const sid = String(senderId || '').trim().slice(0, 40);
  const hay = (sid + ' ' + text).toLowerCase();
  let provider = '';
  if (/bkash/.test(hay)) provider = 'bkash';
  else if (/nagad/.test(hay)) provider = 'nagad';
  else if (/rocket|16216|dbbl|dutch-bangla/.test(hay)) provider = 'rocket';
  else if (/upay/.test(hay)) provider = 'upay';
  if (!provider) return null;
  if (/\botp\b|verification code|one[ -]?time|do not share|কাউকে বলবেন না|গোপন নম্বর/i.test(text)) return null;
  const received = /received|credited|জমা হয়েছে|জমা হইয়াছে|পেয়েছেন|পেয়েছেন|টাকা এসেছে/i.test(text);
  if (!received) return null;
  if (/you have sent|sent to|payment successful|paid to|cash ?out|পাঠিয়েছেন|পাঠাইয়াছেন|ক্যাশ আউট/i.test(text) && !/received|পেয়েছেন|পেয়েছেন/i.test(text)) return null;
  let trxid = '';
  const tm = text.match(/(?:TrxID|TxnID|Trx ID|Transaction ID|ট্রান্সাকশন আইডি|লেনদেন আইডি|টিএক্সএন আইডি)\s*[:\-]?\s*([A-Za-z0-9]{6,24})/i);
  if (tm) trxid = normTrxId(tm[1]);
  if (!trxid) return null;
  let amount = 0;
  const amtPatterns = [
    /received\s+(?:Tk\.?|BDT|টাকা)?\s*[:\-]?\s*([\d,]+(?:\.\d{1,2})?)/i,
    /(?:Tk\.?|BDT)\s*([\d,]+(?:\.\d{1,2})?)\s*(?:received|credited|জমা)/i,
    /(?:Amount|পরিমাণ)\s*[:\-]?\s*(?:Tk\.?|BDT|টাকা)?\s*([\d,]+(?:\.\d{1,2})?)/i,
    /([\d,]+(?:\.\d{1,2})?)\s*টাকা\s*(?:পেয়েছেন|পেয়েছেন|জমা)/,
    /(?:Money Received|টাকা পেয়েছেন|টাকা পেয়েছেন)[^0-9]{0,30}([\d,]+(?:\.\d{1,2})?)/i
  ];
  for (const re of amtPatterns) {
    const am = text.match(re);
    if (am) { amount = Number(String(am[1]).replace(/,/g, '')); if (amount > 0) break; }
  }
  if (!Number.isFinite(amount) || amount <= 0) return null;
  let senderNumber = '';
  const sm = text.match(/(?:from|Sender|প্রেরক)\s*[:\-]?\s*(\+?(?:880|0)?1[3-9]\d{8})/i) ||
             text.match(/(\+?(?:880|0)?1[3-9]\d{8})\s*(?:থেকে|হতে)/);
  if (sm) senderNumber = normPhone(sm[1]);
  return { provider: provider, amount: Math.round(amount * 100) / 100, trxid: trxid, sender_number: senderNumber, text: text };
}
function trxAlreadyCredited(trxid, exceptClaimId) {
  if (!trxid) return false;
  if (smsClaims.some(function (c) { return c.id !== exceptClaimId && c.status === 'COMPLETED' && c.trxid === trxid; })) return true;
  if (payments.some(function (x) { return x.status === 'COMPLETED' && normTrxId(x.transaction_id) === trxid; })) return true;
  if (orders.some(function (x) { return (x.status === 'PROCESSING' || x.status === 'COMPLETED') && normTrxId(x.transaction_id) === trxid; })) return true;
  return false;
}
// Claim সম্পন্ন করা — Add Money হলে ওয়ালেট ক্রেডিট, Instant Pay হলে অর্ডার PROCESSING। Idempotent।
function applySmsClaim(claim, via) {
  if (!claim) return { ok: false, error: 'claim নেই' };
  if (claim.status === 'COMPLETED') return { ok: true, already: true };
  if (claim.status === 'REJECTED') return { ok: false, error: 'এই claim বাতিল হয়েছে' };
  if (trxAlreadyCredited(claim.trxid, claim.id)) return { ok: false, error: 'এই TrxID দিয়ে আগেই টাকা যোগ হয়েছে' };
  if (claim.purpose === 'order') {
    const o = orders.filter(function (x) { return x.id === claim.order_id; })[0];
    if (!o) return { ok: false, error: 'অর্ডার পাওয়া যায়নি' };
    if (o.status === 'PROCESSING' || o.status === 'COMPLETED') {
      claim.status = 'COMPLETED'; claim.completed_at = Date.now(); claim.via = via || 'sms'; saveSmsPayments();
      return { ok: true, already: true };
    }
    if (o.status !== 'AWAITING_PAYMENT') return { ok: false, error: 'অর্ডারটি আর পেমেন্টের অপেক্ষায় নেই' };
    if (Math.round(Number(o.price) * 100) !== Math.round(Number(claim.amount) * 100)) return { ok: false, error: 'অ্যামাউন্ট মিলছে না' };
    o.status = 'PROCESSING';
    o.history = (Array.isArray(o.history) ? o.history : []).concat([{ status: 'paid', at: Date.now() }]);
    o.transaction_id = claim.trxid;
    o.invoice_id = claim.id;
    o.paid_at = Date.now();
    o.updated_at = Date.now();
    saveOrders();
    claim.status = 'COMPLETED'; claim.completed_at = Date.now(); claim.via = via || 'sms';
    saveSmsPayments();
    autoDeliver(o);
    return { ok: true };
  }
  const u = findUserBySub(claim.sub) || findUserByEmail(claim.email);
  if (!u) return { ok: false, error: 'ইউজার পাওয়া যায়নি' };
  u.balance = Math.round((userBalance(u) + Number(claim.amount)) * 100) / 100;
  saveUsersLocal(); saveUsersRemote();
  let p = payments.filter(function (x) { return x.invoice_id === claim.id; })[0];
  if (!p) {
    p = { invoice_id: claim.id, transaction_id: claim.trxid, amount: Number(claim.amount), method: claim.method || '', method_id: claim.method_id || '', source: 'sms', sender_number: claim.sender_number || '', status: 'COMPLETED', date: Date.now(), sub: claim.sub, email: claim.email || '', name: claim.name || '' };
    payments.unshift(p);
    if (payments.length > 1000) payments.length = 1000;
  } else { p.status = 'COMPLETED'; p.transaction_id = claim.trxid; }
  savePayments();
  claim.status = 'COMPLETED'; claim.completed_at = Date.now(); claim.via = via || 'sms';
  saveSmsPayments();
  return { ok: true, balance: u.balance };
}
// সংরক্ষিত SMS-এর সাথে claim মেলানো (SMS আগে বা পরে — দুই ক্রমই)
function tryMatchClaim(claim) {
  if (!claim || claim.status !== 'PENDING') return false;
  const now = Date.now();
  const sms = smsInbox.filter(function (x) {
    return x.status !== 'MATCHED' && x.trxid === claim.trxid &&
      Math.round(Number(x.amount) * 100) === Math.round(Number(claim.amount) * 100) &&
      (!x.provider || !claim.method_id || x.provider === claim.method_id) &&
      (!claim.sender_number || !x.sender_number || normPhone(claim.sender_number) === normPhone(x.sender_number)) &&
      (x.received_at || x.arrived_at || 0) >= claim.created_at - SMS_MATCH_WINDOW_MS &&
      (x.received_at || x.arrived_at || 0) <= Math.max(claim.expires_at || 0, now) &&
      now - (x.received_at || x.arrived_at || 0) <= SMS_MATCH_WINDOW_MS + SMS_CLAIM_TTL_MS;
  })[0];
  if (!sms) return false;
  const r = applySmsClaim(claim, 'sms');
  if (r.ok) {
    sms.status = 'MATCHED'; sms.matched_claim_id = claim.id; sms.matched_at = Date.now();
    if (!claim.sender_number && sms.sender_number) claim.sender_number = sms.sender_number;
    saveSmsPayments();
    return true;
  }
  return false;
}
function expireSmsClaims() {
  const now = Date.now();
  let changed = false;
  smsClaims.forEach(function (c) {
    if (c.status === 'PENDING' && c.expires_at && c.expires_at < now) { c.status = 'EXPIRED'; changed = true; }
  });
  if (changed) saveSmsPayments();
}
function publicSmsClaim(c) {
  return {
    id: c.id, purpose: c.purpose, order_id: c.order_id || '', method_id: c.method_id || '', method: c.method || '',
    amount: c.amount || 0, trxid: c.trxid || '', sender_number: c.sender_number || '',
    status: c.status || 'PENDING', created_at: c.created_at || 0, expires_at: c.expires_at || 0,
    completed_at: c.completed_at || 0, via: c.via || '', name: c.name || '', email: c.email || ''
  };
}
const smsRate = new Map();
function smsRateLimited(key, max, windowMs) {
  const now = Date.now();
  const arr = (smsRate.get(key) || []).filter(function (t) { return now - t < windowMs; });
  if (arr.length >= max) { smsRate.set(key, arr); return true; }
  arr.push(now); smsRate.set(key, arr);
  return false;
}

function uddoktaHeaders() {
  return {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
    'RT-UDDOKTAPAY-API-KEY': UDDOKTAPAY_API_KEY
  };
}
// UddoktaPay API-র ভুল শুধু Render লগে লেখে (HTTP status + ছোট message); API key বা header কোনোদিন লগ হয় না
function logUddoktaError(where, status, snippet) {
  try {
    var s = String(snippet || '').replace(/\s+/g, ' ').slice(0, 300);
    console.log('[UddoktaPay ' + where + '] HTTP ' + status + (s ? ': ' + s : ''));
  } catch (e) {}
}
async function uddoktaPost(path, payload, where) {
  var r;
  try {
    r = await fetch(UDDOKTAPAY_BASE_URL + path, {
      method: 'POST', headers: uddoktaHeaders(), body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000)
    });
  } catch (e) {
    logUddoktaError(where, 'fetch-error', (e && e.message) || e);
    throw e;
  }
  var txt = '';
  try { txt = await r.text(); } catch (e) { txt = ''; }
  var j = null;
  try { j = txt ? JSON.parse(txt) : null; } catch (e) { j = null; }
  if (!r.ok || !j || typeof j !== 'object') {
    logUddoktaError(where, r.status, txt);
    throw new Error(where + ' failed: ' + r.status);
  }
  return j;
}
async function uddoktaCheckout(payload) {
  return uddoktaPost('/api/checkout-v2', payload, 'checkout');
}
async function uddoktaVerify(invoiceId) {
  return uddoktaPost('/api/verify-payment', { invoice_id: invoiceId }, 'verify');
}
// verify করা COMPLETED পেমেন্ট ওয়ালেটে যোগ করে (invoice_id + transaction_id দিয়ে idempotent)
function creditPayment(v, sess) {
  if (!v || !v.invoice_id) return null;
  // Instant Pay অর্ডারের পেমেন্ট হলে ওয়ালেটে টাকা যোগ হবে না — অর্ডার PROCESSING হবে
  const md0 = parseMetadata(v);
  if (md0.purpose === 'order' || md0.order_id || orders.some(function (x) { return x.invoice_id && x.invoice_id === String(v.invoice_id); })) {
    return markOrderPaid(v, sess, false);
  }
  const inv = String(v.invoice_id);
  let p = payments.filter(function (x) { return x.invoice_id === inv; })[0];
  if (p && p.status === 'COMPLETED') return p;
  let u = null;
  if (p) u = findUserBySub(p.sub) || findUserByEmail(p.email);
  if (!u && sess) u = findUserBySub(sess.sub);
  if (!u && v.metadata) {
    const md = typeof v.metadata === 'string' ? (function () { try { return JSON.parse(v.metadata); } catch (e) { return {}; } })() : v.metadata;
    if (md && md.email) u = findUserByEmail(md.email);
    if (!u && md && md.sub) u = findUserBySub(md.sub);
  }
  if (!p) {
    if (!u) return null;
    p = { invoice_id: inv, transaction_id: '', amount: Number(v.amount) || 0, method: '', sender_number: '', status: 'PENDING', date: Date.now(), sub: u.sub, email: u.email || '', name: u.name || '' };
    payments.unshift(p);
  }
  const amt = Number(v.amount);
  const creditAmt = Number.isFinite(amt) && amt > 0 ? amt : (p.amount || 0);
  // একই transaction_id দিয়ে আগেই ক্রেডিট হয়ে থাকলে আর যোগ করবে না
  const tx = String(v.transaction_id || p.transaction_id || '');
  if (tx && payments.some(function (x) { return x !== p && x.status === 'COMPLETED' && String(x.transaction_id || '') === tx; })) {
    p.status = 'COMPLETED'; p.transaction_id = tx; savePayments();
    return p;
  }
  if (u && creditAmt > 0) {
    u.balance = Math.round((userBalance(u) + creditAmt) * 100) / 100;
    saveUsersLocal();
    saveUsersRemote();
  }
  p.status = 'COMPLETED';
  p.amount = creditAmt;
  p.transaction_id = tx;
  p.method = v.payment_method || p.method || '';
  p.sender_number = v.sender_number || p.sender_number || '';
  savePayments();
  return p;
}

const storage = { mode: USE_GH ? 'github' : (FIRE_DATA_ID ? 'blob' : 'local'), ok: !USE_GH && !FIRE_DATA_ID, error: null, repo: GH_REPO, branch: GH_BRANCH, lastPush: null };
const shas = {};
let chain = Promise.resolve();
function enqueue(fn) { const run = chain.then(fn); chain = run.catch(function () {}); return run; }

function encPath(p) { return p.split('/').map(encodeURIComponent).join('/'); }
function contentsUrl(p) { return '/repos/' + GH_REPO + '/contents/' + encPath(p); }

async function gh(method, urlPath, body, accept) {
  const headers = {
    'Authorization': 'Bearer ' + GH_TOKEN,
    'Accept': accept || 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'ffx-admin'
  };
  if (body) headers['Content-Type'] = 'application/json';
  try {
    return await fetch(GH_API + urlPath, { method: method, headers: headers, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(20000) });
  } catch (e) {
    throw new Error('GitHub এর সাথে যোগাযোগ করা যাচ্ছে না, একটু পরে আবার চেষ্টা করুন');
  }
}

function ghErr(status) {
  if (status === 401) return new Error('GitHub টোকেন (FFX-G) ঠিক নেই বা মেয়াদ শেষ');
  if (status === 403) return new Error('GitHub: অনুমতি নেই বা রেট লিমিট। টোকেনে Contents → Read and write দিন');
  if (status === 404) return new Error('GitHub: repo (' + GH_REPO + ') পাওয়া যায়নি বা টোকেনের এই repo তে অ্যাক্সেস নেই');
  return new Error('GitHub সমস্যা (' + status + ')');
}

async function ensureBranch() {
  const b = await gh('GET', '/repos/' + GH_REPO + '/branches/' + encodeURIComponent(GH_BRANCH));
  if (b.ok) return;
  if (b.status !== 404) throw ghErr(b.status);

  const rp = await gh('GET', '/repos/' + GH_REPO);
  if (!rp.ok) throw ghErr(rp.status);
  const def = (await rp.json()).default_branch;
  const ref = await gh('GET', '/repos/' + GH_REPO + '/git/ref/heads/' + encodeURIComponent(def));
  if (!ref.ok) throw ghErr(ref.status);
  const sha = (await ref.json()).object.sha;
  const mk = await gh('POST', '/repos/' + GH_REPO + '/git/refs', { ref: 'refs/heads/' + GH_BRANCH, sha: sha });
  if (!mk.ok && mk.status !== 422) throw ghErr(mk.status);
}

async function ghPut(p, buf, msg) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const body = { message: msg, content: buf.toString('base64'), branch: GH_BRANCH };
    if (shas[p]) body.sha = shas[p];
    const r = await gh('PUT', contentsUrl(p), body);
    if (r.ok) { shas[p] = (await r.json()).content.sha; return; }
    if (attempt === 0 && (r.status === 409 || r.status === 422)) {
      const g = await gh('GET', contentsUrl(p) + '?ref=' + encodeURIComponent(GH_BRANCH));
      if (g.ok) shas[p] = (await g.json()).sha; else delete shas[p];
      continue;
    }
    throw ghErr(r.status);
  }
  throw new Error('GitHub এ সেভ করা যায়নি, আবার চেষ্টা করুন');
}

async function ghDelete(p, msg) {
  const g = await gh('GET', contentsUrl(p) + '?ref=' + encodeURIComponent(GH_BRANCH));
  if (g.status === 404) return;
  if (!g.ok) throw ghErr(g.status);
  const sha = (await g.json()).sha;
  const r = await gh('DELETE', contentsUrl(p), { message: msg, sha: sha, branch: GH_BRANCH });
  delete shas[p];
  if (!r.ok && r.status !== 404) throw ghErr(r.status);
}

async function ghDownload(p) {
  const r = await gh('GET', contentsUrl(p) + '?ref=' + encodeURIComponent(GH_BRANCH), null, 'application/vnd.github.raw+json');
  if (!r.ok) throw ghErr(r.status);
  return Buffer.from(await r.arrayBuffer());
}


// ===== Encrypted blob data-save (FIRE_DATA_ID) =====
const blobParts = FIRE_DATA_ID.split('|');
let blobToken = blobParts[0] || '';
let blobManifestPath = blobParts[1] || '';
let blobMigratedId = null; // token নষ্ট হলে নতুন store-এর id (admin Render-এ বসাবে)
const blobKeyMaterial = FIRE_DATA_KEY.length >= 24 ? FIRE_DATA_KEY : (ADMIN_PASSWORD || '');
const USE_BLOB = !USE_GH && !!blobToken && !!blobManifestPath && !!blobKeyMaterial && !(FIRE_DATA_KEY && FIRE_DATA_KEY.length < 24);
let blobReady = false;      // remote load সফল (বা খালি নিশ্চিত) হলেই push allowed
let blobBlocked = false;    // decrypt/manifest সমস্যা: নিজে থেকে overwrite নয়
let blobRecoverable = false; // blocked, কিন্তু admin Recover চাপলে backup রেখে reseed করা যাবে
let blobPrevBackup = null;  // recover-এর আগের corrupted blob-এর backup manifest {manifest, at}
let blobTimer = null, blobPushing = false, blobDirty = false, blobChunkPaths = [];
let blobAltChunkPaths = []; // আগের generation-এর chunk page — manifest এগুলোর দিকে
                            // ইশারা করে না, তাই push-এ এগুলোতেই লেখা হয় (double-buffer):
                            // অর্ধেক push-এ থামলেও live chunk অক্ষত থাকে, SHA মিল ভাঙে না
let blobKeyCache = null;
function blobKey() {
  // scrypt প্রতিবার চালালে event loop ~100ms আটকে থাকে — একবারই হিসাব
  if (!blobKeyCache) blobKeyCache = crypto.scryptSync(blobKeyMaterial, 'fire-diamond-data-v1', 32);
  return blobKeyCache;
}
function blobEncrypt(plain) {
  // gzip আগে: uploads base64 আকারে থাকে, gzip-এ blob ~25% ছোট হয় —
  // ছবি বেশি বসালে 15MB cap-এ আটকে নীরবে save fail হওয়া কমে।
  const gz = zlib.gzipSync(Buffer.from(plain, 'utf8'), { level: 6 });
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', blobKey(), iv);
  const data = Buffer.concat([c.update(gz), c.final()]);
  return JSON.stringify({ v: 2, iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: data.toString('base64') });
}
function blobDecrypt(text) {
  const o = JSON.parse(text);
  const d = crypto.createDecipheriv('aes-256-gcm', blobKey(), Buffer.from(o.iv, 'base64'));
  d.setAuthTag(Buffer.from(o.tag, 'base64'));
  const raw = Buffer.concat([d.update(Buffer.from(o.data, 'base64')), d.final()]);
  if (raw.length > 2 && raw[0] === 0x1f && raw[1] === 0x8b) return zlib.gunzipSync(raw).toString('utf8');
  return raw.toString('utf8'); // পুরনো v1 blob (gzip ছাড়া)
}
function blobErrText(code, status) {
  // Telegraph API HTTP 200 দিয়েও {ok:false,error:"..."} পাঠায় — আগে সেই
  // error ফেলে দিয়ে শুধু "সাড়া দেয়নি (200)" দেখাত, আসল কারণ বোঝা যেত না।
  const c = String(code || '');
  if (/^FLOOD_WAIT_(\d+)$/.test(c)) return 'Data store একটু অপেক্ষা করতে বলছে (' + c.replace('FLOOD_WAIT_', '') + ' সেকেন্ড) — নিজে থেকে আবার চেষ্টা হবে';
  if (c === 'ACCESS_TOKEN_INVALID') return 'Data store-এর token ঠিক নেই (ACCESS_TOKEN_INVALID) — নতুন store বানিয়ে দেওয়া হবে, Admin-এর নির্দেশ মতো Render-এ নতুন FIRE_DATA_ID বসাতে হবে';
  if (c === 'PAGE_ACCESS_DENIED') return 'Data store-এর page-এ লেখার অনুমতি নেই (PAGE_ACCESS_DENIED) — নতুন store বানিয়ে দেওয়া হবে, Admin-এর নির্দেশ মতো Render-এ নতুন FIRE_DATA_ID বসাতে হবে';
  if (c === 'CONTENT_TOO_BIG') return 'Data store-এ একবারে এত বড় লেখা যায় না (CONTENT_TOO_BIG)';
  if (c === 'PAGE_NOT_FOUND') return 'Data store-এর page পাওয়া যায়নি (PAGE_NOT_FOUND)';
  if (c) return 'Data store error: ' + c;
  return 'Data store সাড়া দেয়নি (' + status + ')';
}
async function blobApi(method, apiPath, form, attempt) {
  attempt = attempt || 0;
  let r, txt = '';
  try {
    r = await fetch(FIRE_DATA_API + apiPath, {
      method: method,
      headers: { 'User-Agent': 'FIRE-DIAMOND-BD/1.0' },
      body: form ? new URLSearchParams(form) : undefined,
      signal: AbortSignal.timeout(20000)
    });
    txt = await r.text();
  } catch (e) {
    if (attempt < 2) {
      await new Promise(function (res) { setTimeout(res, 2000 * (attempt + 1)); });
      return blobApi(method, apiPath, form, attempt + 1);
    }
    throw new Error('Data store-এ যোগাযোগ হয়নি — আবার চেষ্টা হবে');
  }
  let j = null;
  try { j = txt ? JSON.parse(txt) : null; } catch (e) { j = null; }
  if (j && j.ok) return j.result;
  const code = j && j.error ? String(j.error) : '';
  const flood = code.match(/^FLOOD_WAIT_(\d+)$/);
  if (flood && attempt < 3) {
    // Flood limit: store যত সেকেন্ড বলেছে তত অপেক্ষা করে আবার — আগে
    // সাথে সাথে retry করে limit আরও বাড়িয়ে দিত, Recover বারবার ব্যর্থ হতো।
    const waitMs = Math.min((Number(flood[1]) + 1) * 1000, 70000);
    console.log('[data-save] flood wait ' + flood[1] + 's, অপেক্ষা করে আবার চেষ্টা');
    await new Promise(function (res) { setTimeout(res, waitMs); });
    return blobApi(method, apiPath, form, attempt + 1);
  }
  if ((!j || r.status >= 500) && attempt < 2) {
    await new Promise(function (res) { setTimeout(res, 2000 * (attempt + 1)); });
    return blobApi(method, apiPath, form, attempt + 1);
  }
  const err = new Error(blobErrText(code, r.status));
  err.blobCode = code;
  throw err;
}
// Token নষ্ট/অনুমতি না থাকলে নতুন Telegraph account + manifest page বানিয়ে
// সেখানে সরে যাওয়া। পুরনো chunk page গুলা public, পড়া যায় — backup/salvage
// সেখান থেকেই হয়। নতুন id Admin-এ দেখানো হয় Render-এ বসানোর জন্য,
// নাহলে restart-এ পুরনো (নষ্ট) id-তে ফিরে যাবে।
async function migrateBlobStore() {
  const acc = await blobApi('POST', '/createAccount', { short_name: 'fire-diamond', author_name: 'FireDiamondBD' });
  if (!acc || !acc.access_token) throw new Error('নতুন data store বানানো যায়নি');
  const page = await blobApi('POST', '/createPage', {
    access_token: acc.access_token, title: 'FIRE Data',
    content: JSON.stringify([{ tag: 'p', children: ['{}'] }]), return_content: 'false'
  });
  blobToken = acc.access_token;
  blobManifestPath = page.path;
  blobMigratedId = blobToken + '|' + blobManifestPath;
  blobChunkPaths = []; blobAltChunkPaths = [];
  console.log('[data-save] নতুন data store-এ সরে যাওয়া হয়েছে — Render-এ FIRE_DATA_ID বদলাতে হবে');
  return true;
}
let blobTokenChecked = false;
async function ensureBlobToken() {
  if (blobTokenChecked) return;
  try {
    await blobApi('POST', '/getAccountInfo', { access_token: blobToken, fields: '["short_name"]' });
    blobTokenChecked = true;
  } catch (e) {
    if (e && e.blobCode === 'ACCESS_TOKEN_INVALID') {
      await migrateBlobStore();
      blobTokenChecked = true;
    }
    // অন্য error (flood/network) হলে checked ধরা হয় না — পরে আবার দেখবে,
    // কিন্তু এখনকার কাজ আটকানো হয় না।
  }
}
function blobPageText(result) {
  const c = result && Array.isArray(result.content) && result.content[0];
  const ch = c && Array.isArray(c.children) ? c.children[0] : '';
  return typeof ch === 'string' ? ch : '';
}
function blobSnapshot() {
  const uploads = {};
  uploadedFiles(config).forEach(function (n) {
    try { uploads[n] = fs.readFileSync(path.join(UPLOAD_DIR, n)).toString('base64'); } catch (e) {}
  });
  return JSON.stringify({
    v: 1, at: new Date().toISOString(), config: config, users: users, payments: payments,
    orders: orders, supportReports: supportReports,
    sms: { claims: smsClaims, sms: smsInbox }, fftSync: fftSync, uploads: uploads, pushTokens: pushTokens
  });
}
let blobRetryTimer = null, blobRetryDelay = 30000;
async function pushBlob() {
  if (!USE_BLOB || !blobReady || blobBlocked) return;
  if (blobPushing) { blobDirty = true; return; }
  blobPushing = true;
  try {
    await ensureBlobToken();
    const enc = blobEncrypt(blobSnapshot());
    if (enc.length > 32 * 1024 * 1024) throw new Error('Data অনেক বড়, blob save হয়নি');
    const chunks = [];
    for (let i = 0; i < enc.length; i += 30000) chunks.push(enc.slice(i, i + 30000));
    const paths = new Array(chunks.length);
    // Double-buffer: live chunk page (blobChunkPaths) কখনো in-place overwrite
    // নয় — আগের generation-এর page-এ (blobAltChunkPaths) লেখা হয়, সব chunk
    // শেষ হলে manifest একবারে swap হয়। আগে live page-এই লেখা হতো, তাই
    // অর্ধেক push-এ থামলে (deploy/restart/network) পুরনো manifest-এর SHA-র
    // সাথে অর্ধেক-নতুন chunk মিলত না আর data-save চিরতরে blocked হয়ে যেত।
    const targetPaths = blobAltChunkPaths;
    // Chunk গুলা parallel (একসাথে 6টা) + প্রতিটায় 3 বার retry — আগে একটা
    // একটা করে যেত, ছবি বেশি হলে শত শত call-এর একটা fail হলেই পুরো
    // save নীরবে বাতিল হয়ে যেত, restart-এ ছবি হারিয়ে যেত।
    let nextIdx = 0;
    const worker = async function () {
      while (nextIdx < chunks.length) {
        const i = nextIdx++;
        const content = JSON.stringify([{ tag: 'p', children: [chunks[i]] }]);
        let lastErr = null;
        for (let attempt = 0; attempt < 3; attempt++) {
          try {
            if (targetPaths[i]) {
              await blobApi('POST', '/editPage/' + encodeURIComponent(targetPaths[i]),
                { access_token: blobToken, title: 'FIRE Data', content: content, return_content: 'false' });
              paths[i] = targetPaths[i];
            } else {
              const res = await blobApi('POST', '/createPage',
                { access_token: blobToken, title: 'FIRE Data', content: content, return_content: 'false' });
              paths[i] = res.path;
            }
            lastErr = null; break;
          } catch (e) {
            lastErr = e;
            if (attempt < 2) await new Promise(function (r) { setTimeout(r, 1500 * (attempt + 1)); });
          }
        }
        if (lastErr) throw lastErr;
      }
    };
    // একসাথে 3টা — 6টা parallel createPage-এ Telegraph flood limit ধরে
    // যেত, তখন পুরো save ব্যর্থ হতো।
    await Promise.all([worker(), worker(), worker()]);
    const manifestObj = { v: 2, app: 'fire-diamond', chunks: paths, altChunks: blobChunkPaths,
      sha: crypto.createHash('sha256').update(enc).digest('hex'), at: new Date().toISOString() };
    if (blobPrevBackup) manifestObj.prevBackup = blobPrevBackup;
    const manifest = JSON.stringify(manifestObj);
    try {
      await blobApi('POST', '/editPage/' + encodeURIComponent(blobManifestPath),
        { access_token: blobToken, title: 'FIRE Data', content: JSON.stringify([{ tag: 'p', children: [manifest] }]), return_content: 'false' });
    } catch (e) {
      if (e && e.blobCode === 'PAGE_ACCESS_DENIED' && !blobMigratedId) {
        // Manifest page অন্য account-এর — নতুন store বানিয়ে সেখানে লেখো।
        // Chunk page গুলা public, নতুন manifest সেগুলোর দিকেই ইশারা করবে।
        await migrateBlobStore();
        blobTokenChecked = true;
        await blobApi('POST', '/editPage/' + encodeURIComponent(blobManifestPath),
          { access_token: blobToken, title: 'FIRE Data', content: JSON.stringify([{ tag: 'p', children: [manifest] }]), return_content: 'false' });
      } else throw e;
    }
    blobAltChunkPaths = blobChunkPaths;
    blobChunkPaths = paths;
    storage.ok = true; storage.error = null; storage.lastPush = new Date().toISOString();
    blobRetryDelay = 30000;
    if (blobRetryTimer) { clearTimeout(blobRetryTimer); blobRetryTimer = null; }
  } catch (e) {
    storage.ok = false;
    storage.error = 'Data save হয়নি: ' + (e.message || e);
    console.error('[data-save]', storage.error);
    // নিজে থেকে আবার চেষ্টা — আগে পরের change পর্যন্ত অপেক্ষা করত, তার
    // আগেই restart হলে ছবি/data হারিয়ে যেত।
    if (!blobRetryTimer) {
      blobRetryTimer = setTimeout(function () { blobRetryTimer = null; pushBlob(); }, blobRetryDelay);
      if (blobRetryTimer.unref) blobRetryTimer.unref();
      blobRetryDelay = Math.min(blobRetryDelay * 2, 300000);
    }
  }
  blobPushing = false;
  if (blobDirty) { blobDirty = false; scheduleBlobPush(); }
}
function scheduleBlobPush(delayMs) {
  if (!USE_BLOB || !blobReady || blobBlocked) return;
  clearTimeout(blobTimer);
  blobTimer = setTimeout(pushBlob, delayMs === undefined ? 2500 : delayMs);
  if (blobTimer.unref) blobTimer.unref();
}
async function fetchChunkTexts(paths) {
  // parallel (একসাথে 8টা), order ঠিক রেখে — আগে একটা একটা করে আনত,
  // chunk বেশি হলে startup-এ অনেক সময় লাগত।
  const texts = new Array(paths.length);
  let nextIdx = 0;
  const worker = async function () {
    while (nextIdx < paths.length) {
      const i = nextIdx++;
      texts[i] = blobPageText(await blobApi('GET', '/getPage/' + encodeURIComponent(paths[i]) + '?return_content=true'));
    }
  };
  await Promise.all([worker(), worker(), worker(), worker(), worker(), worker(), worker(), worker()]);
  return texts;
}
function tryDecryptSnapshot(enc) {
  try {
    const snap = JSON.parse(blobDecrypt(enc));
    return (snap && typeof snap === 'object') ? snap : null;
  } catch (e) { return null; }
}
function applySnapshot(snap) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  const ups = snap.uploads && typeof snap.uploads === 'object' ? snap.uploads : {};
  Object.keys(ups).forEach(function (n) {
    if (SAFE_FILE.test(n) && typeof ups[n] === 'string') {
      fs.writeFileSync(path.join(UPLOAD_DIR, n), Buffer.from(ups[n], 'base64'));
    }
  });
  if (snap.config) writeLocalConfig(snap.config);
  const writeJson = function (file, obj) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(file + '.tmp', JSON.stringify(obj, null, 2));
    fs.renameSync(file + '.tmp', file);
  };
  writeJson(USERS_FILE, { users: Array.isArray(snap.users) ? snap.users : [] });
  writeJson(PAYMENTS_FILE, { payments: Array.isArray(snap.payments) ? snap.payments : [] });
  writeJson(ORDERS_FILE, { orders: Array.isArray(snap.orders) ? snap.orders : [] });
  writeJson(SUPPORT_FILE, { reports: Array.isArray(snap.supportReports) ? snap.supportReports : [] });
  writeJson(SMS_FILE, snap.sms && typeof snap.sms === 'object' ? snap.sms : { claims: [], sms: [] });
    if (Array.isArray(snap.pushTokens)) writeJson(PUSH_TOKENS_FILE, { tokens: snap.pushTokens });
  if (snap.fftSync) writeJson(FFT_SYNC_FILE, snap.fftSync);
  loadLocal(); loadUsers(); loadPayments(); loadOrders(); loadSupportReports(); loadSmsPayments();
  fftSyncLoaded = false; loadFftSync();
}
// ===== Salvage: corrupted blob থেকে যতটা data ফেরানো যায় =====
// Manifest-এর live chunk মিশে গেলেও আগের generation (altChunks) বা
// prevBackup-এর chunk অক্ষত থাকতে পারে। সব candidate চেষ্টা করা হয়;
// AES-GCM tag মিললেই data অক্ষত ধরা হয়।
async function trySnapFromPaths(paths) {
  if (!Array.isArray(paths) || !paths.length) return null;
  let enc;
  try { enc = (await fetchChunkTexts(paths)).join(''); } catch (e) { return null; }
  let snap = tryDecryptSnapshot(enc);
  if (snap) return snap;
  const cut = enc.indexOf('}');
  if (cut > 0 && cut < enc.length - 1) return tryDecryptSnapshot(enc.slice(0, cut + 1));
  return null;
}
async function salvageSnapshot(manifest) {
  if (!manifest) return null;
  const tries = [];
  if (Array.isArray(manifest.chunks)) tries.push(manifest.chunks);
  if (Array.isArray(manifest.altChunks)) tries.push(manifest.altChunks);
  // live + alt মিশিয়ে: ছোট generation-এর বাড়তি trailing chunk বাদ দিয়ে
  if (Array.isArray(manifest.chunks) && Array.isArray(manifest.altChunks) && manifest.altChunks.length) {
    tries.push(manifest.altChunks.concat(manifest.chunks.slice(manifest.altChunks.length)));
    tries.push(manifest.chunks.concat(manifest.altChunks.slice(manifest.chunks.length)));
  }
  for (const paths of tries) {
    const snap = await trySnapFromPaths(paths);
    if (snap) return snap;
  }
  const prev = manifest.prevBackup && typeof manifest.prevBackup === 'object' ? manifest.prevBackup : blobPrevBackup;
  if (prev && prev.manifest) {
    try {
      const bmText = blobPageText(await blobApi('GET', '/getPage/' + encodeURIComponent(prev.manifest) + '?return_content=true'));
      const bm = JSON.parse(bmText);
      let snap = await trySnapFromPaths(bm.chunks);
      if (snap) return snap;
      if (bm.origManifest) {
        const om = JSON.parse(bm.origManifest);
        snap = await trySnapFromPaths(om.chunks) || await trySnapFromPaths(om.altChunks);
        if (snap) return snap;
      }
    } catch (e) {}
  }
  return null;
}
// Snapshot-এর data এখনকার memory-র সাথে মেশানো — এখনকার নতুন data মুছে
// নয়। Wallet: snapshot balance-ই ভিত্তি, তার পরে credit হওয়া (snapshot-এ
// নেই এমন) completed Add Money যোগ হয় — double credit নয়।
function mergeSnapshot(snap) {
  const summary = { users: 0, payments: 0, orders: 0, balance: 0 };
  if (!snap || typeof snap !== 'object') return summary;
  try {
    fs.mkdirSync(UPLOAD_DIR, { recursive: true });
    const ups = snap.uploads && typeof snap.uploads === 'object' ? snap.uploads : {};
    Object.keys(ups).forEach(function (n) {
      if (SAFE_FILE.test(n) && typeof ups[n] === 'string' && !fs.existsSync(path.join(UPLOAD_DIR, n))) {
        fs.writeFileSync(path.join(UPLOAD_DIR, n), Buffer.from(ups[n], 'base64'));
      }
    });
  } catch (e) {}
  const cfgEmpty = !config.logo && !config.ffBanner && !config.images && !config.prod && !config.texts && !config.banners;
  if (cfgEmpty && snap.config) { writeLocalConfig(snap.config); loadLocal(); }
  const snapPayIds = {};
  (Array.isArray(snap.payments) ? snap.payments : []).forEach(function (p) {
    if (!p || !p.invoice_id) return;
    snapPayIds[p.invoice_id] = true;
    if (!payments.some(function (x) { return x.invoice_id === p.invoice_id; })) {
      payments.push(p); summary.payments++;
    }
  });
  (Array.isArray(snap.orders) ? snap.orders : []).forEach(function (o) {
    if (!o || !o.id) return;
    if (!orders.some(function (x) { return x.id === o.id; })) { orders.push(o); summary.orders++; }
  });
  (Array.isArray(snap.users) ? snap.users : []).forEach(function (su) {
    if (!su || (!su.sub && !su.email)) return;
    let u = (su.sub && users.filter(function (x) { return x.sub === su.sub; })[0]) ||
            (su.email && users.filter(function (x) { return (x.email || '').toLowerCase() === String(su.email).toLowerCase(); })[0]) || null;
    if (!u) { users.push(su); summary.users++; return; }
    // এখনকার record-এ snapshot-এর পরের credit থাকতে পারে: snapshot balance
    // + snapshot-এ নেই এমন completed Add Money (এই user-এর) = সঠিক balance।
    const extra = payments.filter(function (p) {
      return p.status === 'COMPLETED' && p.purpose !== 'order' && !snapPayIds[p.invoice_id] &&
        ((su.sub && p.sub === su.sub) || (su.email && (p.email || '').toLowerCase() === String(su.email).toLowerCase()));
    }).reduce(function (s, p) { return s + (Number(p.amount) || 0); }, 0);
    const restored = Math.round((userBalance(su) + extra) * 100) / 100;
    if (restored > userBalance(u)) u.balance = restored;
    if (!u.sub && su.sub) u.sub = su.sub;
    if (!u.name && su.name) u.name = su.name;
    if (!u.email && su.email) u.email = su.email;
    if (!u.passHash && su.passHash) { u.passHash = su.passHash; u.username = su.username || u.username; }
  });
  mergeDuplicateUsers();
  summary.balance = Math.round(users.reduce(function (s, u) { return s + userBalance(u); }, 0) * 100) / 100;
  saveUsersLocal(); savePaymentsLocal(); saveOrdersLocal();
  return summary;
}
// KS Pay-তে completed payment থেকে হারানো wallet/payment record ফিরিয়ে আনা।
// KS Pay-র list API লাগে (GET /api/v1/payments) — না থাকলে স্পষ্ট error।
async function restoreFromKsPay() {
  const summary = { checked: 0, restored: 0, credited: 0, skipped: 0, ordersMissing: 0 };
  if (!ksPayConfigured()) throw new Error('KS Pay configured না — wallet ফিরিয়ে আনা যাবে না');
  let list;
  try {
    list = await ksPayFetch('GET', '/api/v1/payments?status=completed&limit=200', null);
  } catch (e) {
    throw new Error('KS Pay থেকে payment list আনা যায়নি — KS Pay-র নতুন version deploy হয়েছে কিনা দেখুন, তারপর আবার চেষ্টা করুন');
  }
  const items = Array.isArray(list && list.payments) ? list.payments : [];
  for (const v of items) {
    const ref = String(v.order_id || '');
    if (ref.indexOf('FIRE-') !== 0) continue; // অন্য site-এর payment নয়
    summary.checked++;
    const inv = String(v.payment_id || '');
    if (!inv) continue;
    const existing = payments.filter(function (x) { return x.invoice_id === inv; })[0];
    if (existing && existing.status === 'COMPLETED') { summary.skipped++; continue; }
    const got = await ensureKsPayRec(inv);
    if (!got.rec) { summary.skipped++; continue; }
    const rec = got.rec;
    if (rec.status === 'COMPLETED') { summary.skipped++; continue; }
    const vv = got.v || v;
    const r = applyKsPayPayment(rec, {
      amount: vv.amount, trx_id: vv.trx_id || vv.transaction_id,
      sender_number: vv.sender_number, payment_method: vv.payment_method
    });
    if (r && r.ok) {
      rec.recovered_at = Date.now();
      savePayments();
      summary.restored++;
      if (r.credited) summary.credited = Math.round((summary.credited + r.credited) * 100) / 100;
      if (rec.purpose === 'order' && !orders.some(function (x) { return x.id === rec.order_id; })) summary.ordersMissing++;
    } else summary.skipped++;
  }
  scheduleBlobPush(300);
  return summary;
}
let restorePromise = null;
function restoreWalletData() {
  if (!restorePromise) {
    restorePromise = restoreWalletDataOnce().finally(function () { restorePromise = null; });
  }
  return restorePromise;
}
async function restoreWalletDataOnce() {
  const out = { salvage: null, kspay: null };
  if (USE_BLOB) {
    try {
      const manifestText = blobPageText(await blobApi('GET', '/getPage/' + encodeURIComponent(blobManifestPath) + '?return_content=true'));
      let manifest = null;
      try { manifest = JSON.parse(manifestText); } catch (e) {}
      if (manifest && manifest.prevBackup) blobPrevBackup = manifest.prevBackup;
      const snap = await salvageSnapshot(manifest);
      if (snap) out.salvage = mergeSnapshot(snap);
    } catch (e) { out.salvageError = e.message || String(e); }
  }
  out.kspay = await restoreFromKsPay();
  scheduleBlobPush(300);
  return out;
}
function blockBlob(error, recoverable) {
  blobBlocked = true;
  blobRecoverable = !!recoverable;
  storage.ok = false;
  storage.error = error;
  console.error('[data-save]', error);
  return 'blocked';
}
async function loadBlob() {
  // return: 'loaded' | 'empty' | 'blocked' | 'network'
  let manifestText;
  try {
    manifestText = blobPageText(await blobApi('GET', '/getPage/' + encodeURIComponent(blobManifestPath) + '?return_content=true'));
  } catch (e) { storage.error = 'Data store-এ যোগাযোগ হয়নি, আবার চেষ্টা হবে'; return 'network'; }
  if (!manifestText.startsWith('{')) { blobReady = true; storage.ok = true; storage.error = null; return 'empty'; } // নতুন store: local data seed হবে
  let manifest;
  try { manifest = JSON.parse(manifestText); } catch (e) { manifest = null; }
  if (manifest && manifest.app === 'fire-diamond' && manifest.recovering && Array.isArray(manifest.chunks) && !manifest.chunks.length) {
    // Recover শুরু হয়েছিল কিন্তু push শেষ হওয়ার আগেই restart — backup-এর
    // ঠিকানা manifest-এই আছে, এখনকার local data seed হয়ে save চালু হবে।
    blobPrevBackup = (manifest.prevBackup && typeof manifest.prevBackup === 'object') ? manifest.prevBackup : null;
    blobChunkPaths = []; blobAltChunkPaths = [];
    blobReady = true; storage.ok = true; storage.error = null;
    return 'empty';
  }
  if (!manifest || manifest.app !== 'fire-diamond' || !Array.isArray(manifest.chunks) || !manifest.chunks.length) {
    return blockBlob('Data store-এর manifest ঠিক নেই — Admin থেকে Recover চাপলে পুরনো data backup রেখে এখনকার site data দিয়ে save আবার চালু হবে', true);
  }
  if (manifest.prevBackup && typeof manifest.prevBackup === 'object') blobPrevBackup = manifest.prevBackup;
  let enc = '';
  try {
    enc = (await fetchChunkTexts(manifest.chunks)).join('');
  } catch (e) { storage.error = 'Data store-এ যোগাযোগ হয়নি, আবার চেষ্টা হবে'; return 'network'; }
  const shaOk = !manifest.sha || crypto.createHash('sha256').update(enc).digest('hex') === manifest.sha;
  let snap = tryDecryptSnapshot(enc);
  let salvaged = false;
  if (!snap && !shaOk) {
    // অর্ধেক save-এ chunk মিশে গেলে সাধারণত decrypt হয় না, কিন্তু manifest-এর
    // চেয়ে ছোট নতুন snapshot পুরোপুরি লেখা হয়ে থাকলে শেষে পুরনো chunk-এর
    // বাড়তি অংশ থাকে — প্রথম '}' পর্যন্তই আসল enc (base64-তে '}' থাকে না)।
    // AES-GCM tag মিললেই data অক্ষত, তাই salvage নিরাপদ।
    const cut = enc.indexOf('}');
    if (cut > 0 && cut < enc.length - 1) {
      snap = tryDecryptSnapshot(enc.slice(0, cut + 1));
      salvaged = !!snap;
    }
  }
  if (!snap) {
    // Live chunk মিশে গেলেও আগের generation (altChunks) / prevBackup
    // অক্ষত থাকতে পারে — blocked করার আগে সব salvage চেষ্টা।
    snap = await salvageSnapshot(manifest);
    if (snap) salvaged = true;
  }
  if (!snap) {
    if (!shaOk) return blockBlob('Saved data মিলছে না (অর্ধেক save?) — Admin থেকে Recover চাপলে পুরনো data backup রেখে এখনকার site data দিয়ে save আবার চালু হবে', true);
    return blockBlob('Saved data decrypt হয়নি (FFX_PASS/FIRE_DATA_KEY বদলেছে?) — Admin থেকে Recover চাপলে পুরনো data backup রেখে এখনকার site data দিয়ে save আবার চালু হবে', true);
  }
  if (!shaOk) salvaged = true; // SHA মিলেনি কিন্তু GCM decrypt হয়েছে = data অক্ষত
  try {
    applySnapshot(snap);
  } catch (e) {
    return blockBlob('Saved data বসানো যায়নি — overwrite বন্ধ রাখা হয়েছে', false);
  }
  blobChunkPaths = manifest.chunks.slice();
  // Boot-এর পর প্রথম push-এ alt generation reuse নয় (deploy overlap-এ পুরনো
  // instance একই alt page-এ লিখতে পারে) — fresh page তৈরি হবে, তারপর থেকে
  // নিজের আগের generation reuse হবে।
  blobAltChunkPaths = [];
  blobReady = true;
  storage.ok = true; storage.error = null;
  console.log('[data-save] saved data ফিরে এসেছে' + (salvaged ? ' (salvage করে)' : ''));
  if (salvaged) scheduleBlobPush(); // manifest/chunk আবার consistent করে লেখা
  return 'loaded';
}

let blobRecoverPromise = null;
function recoverBlob() {
  // Double click / দুইটা request একসাথে এলে Recover একবারই চলবে —
  // দুইবার backup/overwrite নয়, দুইজনই একই ফল পাবে।
  if (!blobRecoverPromise) {
    blobRecoverPromise = recoverBlobOnce().finally(function () { blobRecoverPromise = null; });
  }
  return blobRecoverPromise;
}
async function recoverBlobOnce() {
  // Admin-এর explicit Recover:
  // 1) আগে salvage — alt generation/prevBackup থেকে data ফিরলে memory-তে
  //    merge হয়, যাতে ফাঁকা memory দিয়ে পুরনো data overwrite না হয়।
  // 2) Corrupted blob-এর backup একটাই page-এ (manifest + chunk page-এর
  //    ঠিকানা)। আগে প্রতিটা chunk copy করে শত শত createPage parallel
  //    যেত — Telegraph flood limit ধরে Recover বারবার ব্যর্থ হতো। Chunk
  //    page গুলা public আর Recover-এর পর আর কখনো edit হয় না (নতুন push
  //    fresh page-এ যায়), তাই ঠিকানা রাখলেই backup অক্ষত থাকে।
  // 3) Manifest-এ recovering marker বসিয়ে এখনকার (merge করা) data push।
  if (!USE_BLOB) throw new Error('Data-save (blob) চালু নেই');
  if (!blobBlocked || !blobRecoverable) throw new Error('Recover দরকার নেই — data-save ঠিক আছে');
  const manifestText = blobPageText(await blobApi('GET', '/getPage/' + encodeURIComponent(blobManifestPath) + '?return_content=true'));
  let manifest = null;
  try { manifest = JSON.parse(manifestText); } catch (e) {}
  if (manifest && manifest.prevBackup) blobPrevBackup = manifest.prevBackup;
  const snap = await salvageSnapshot(manifest);
  if (snap) {
    const merged = mergeSnapshot(snap);
    console.log('[data-save] salvage থেকে data ফিরেছে: users+' + merged.users + ' payments+' + merged.payments + ' orders+' + merged.orders);
  }
  await ensureBlobToken();
  const backupManifest = JSON.stringify({ v: 2, app: 'fire-diamond-backup', at: new Date().toISOString(),
    origManifest: manifestText,
    chunks: (manifest && Array.isArray(manifest.chunks)) ? manifest.chunks : [],
    altChunks: (manifest && Array.isArray(manifest.altChunks)) ? manifest.altChunks : [] });
  const bm = await blobApi('POST', '/createPage',
    { access_token: blobToken, title: 'FIRE Data Backup', content: JSON.stringify([{ tag: 'p', children: [backupManifest] }]), return_content: 'false' });
  blobPrevBackup = { manifest: bm.path, at: new Date().toISOString() };
  const marker = JSON.stringify({ v: 2, app: 'fire-diamond', chunks: [], recovering: true,
    prevBackup: blobPrevBackup, at: new Date().toISOString() });
  try {
    await blobApi('POST', '/editPage/' + encodeURIComponent(blobManifestPath),
      { access_token: blobToken, title: 'FIRE Data', content: JSON.stringify([{ tag: 'p', children: [marker] }]), return_content: 'false' });
  } catch (e) {
    if (e && e.blobCode === 'PAGE_ACCESS_DENIED' && !blobMigratedId) {
      await migrateBlobStore();
      blobTokenChecked = true;
      await blobApi('POST', '/editPage/' + encodeURIComponent(blobManifestPath),
        { access_token: blobToken, title: 'FIRE Data', content: JSON.stringify([{ tag: 'p', children: [marker] }]), return_content: 'false' });
    } else throw e;
  }
  blobChunkPaths = []; blobAltChunkPaths = [];
  blobBlocked = false; blobRecoverable = false; blobReady = true;
  storage.error = null;
  console.log('[data-save] corrupted blob backup রেখে recover শুরু হয়েছে');
  await pushBlob();
  if (!storage.ok) scheduleBlobPush();
}
let retryTimer = null;
async function initStorage() {
  loadLocal();
  loadUsers();
  loadPayments();
  loadOrders();
  loadSupportReports();
  loadSmsPayments();
  loadPushTokens();
  loadFftSync();
  if (!USE_GH) {
    if (USE_BLOB) {
      const r = await loadBlob();
      if (r === 'empty') { scheduleBlobPush(); } // প্রথমবার: এখনকার local data seed
      else if (r === 'network' && !retryTimer) {
        retryTimer = setTimeout(function () { retryTimer = null; ready = initStorage(); }, 60000);
        if (retryTimer.unref) retryTimer.unref();
      }
    } else if (FIRE_DATA_ID) {
      storage.ok = false;
      storage.error = FIRE_DATA_KEY && FIRE_DATA_KEY.length < 24
        ? 'FIRE_DATA_KEY কমপক্ষে 24 অক্ষর দিন'
        : 'FIRE_DATA_ID ঠিক ফরম্যাটে নেই (token|path) বা FFX_PASS/FIRE_DATA_KEY নেই';
    }
    fftResumePolling(); vertexResumePolling(); fftEnsureSync(); return;
  }
  if (!GH_REPO) {
    storage.ok = false;
    storage.error = 'repo নাম পাওয়া যায়নি। Render Environment এ FFX-REPO = username/repo দিন';
    return;
  }
  try {
    await ensureBranch();
    const r = await gh('GET', contentsUrl(GH_DIR + '/config.json') + '?ref=' + encodeURIComponent(GH_BRANCH));
    if (r.ok) {
      const j = await r.json();
      shas[GH_DIR + '/config.json'] = j.sha;
      const remote = JSON.parse(Buffer.from(j.content, 'base64').toString('utf8'));
      fs.mkdirSync(UPLOAD_DIR, { recursive: true });
      const remoteFiles = uploadedFiles(remote);
      for (const n of remoteFiles) {
        if (typeof n === 'string' && SAFE_FILE.test(n) && !fs.existsSync(path.join(UPLOAD_DIR, n))) {
          fs.writeFileSync(path.join(UPLOAD_DIR, n), await ghDownload(GH_DIR + '/uploads/' + n));
        }
      }
      writeLocalConfig(remote);
      loadLocal();
    } else if (r.status === 404) {

      if (Object.keys(config).some(function (k) { return config[k]; })) {
        await enqueue(async function () {
          const localFiles = uploadedFiles(config);
          for (const n of localFiles) {
            await ghPut(GH_DIR + '/uploads/' + n, fs.readFileSync(path.join(UPLOAD_DIR, n)), 'Initial sync');
          }
          await ghPut(GH_DIR + '/config.json', Buffer.from(JSON.stringify(config, null, 2)), 'Initial sync');
        });
      }
    } else {
      throw ghErr(r.status);
    }
    try {
      const ur = await gh('GET', contentsUrl(GH_DIR + '/users.json') + '?ref=' + encodeURIComponent(GH_BRANCH));
      if (ur.ok) {
        const uj = await ur.json();
        shas[GH_DIR + '/users.json'] = uj.sha;
        fs.writeFileSync(USERS_FILE, Buffer.from(uj.content, 'base64').toString('utf8'));
        loadUsers();
      }
    } catch (e) {}
    try {
      const pr = await gh('GET', contentsUrl(GH_DIR + '/payments.json') + '?ref=' + encodeURIComponent(GH_BRANCH));
      if (pr.ok) {
        const pj = await pr.json();
        shas[GH_DIR + '/payments.json'] = pj.sha;
        fs.writeFileSync(PAYMENTS_FILE, Buffer.from(pj.content, 'base64').toString('utf8'));
        loadPayments();
      }
    } catch (e) {}
    try {
      const orr = await gh('GET', contentsUrl(GH_DIR + '/orders.json') + '?ref=' + encodeURIComponent(GH_BRANCH));
      if (orr.ok) {
        const oj = await orr.json();
        shas[GH_DIR + '/orders.json'] = oj.sha;
        fs.writeFileSync(ORDERS_FILE, Buffer.from(oj.content, 'base64').toString('utf8'));
        loadOrders();
      }
    } catch (e) {}
    try {
      const sr = await gh('GET', contentsUrl(GH_DIR + '/support-reports.json') + '?ref=' + encodeURIComponent(GH_BRANCH));
      if (sr.ok) {
        const sj = await sr.json();
        shas[GH_DIR + '/support-reports.json'] = sj.sha;
        fs.writeFileSync(SUPPORT_FILE, Buffer.from(sj.content, 'base64').toString('utf8'));
        loadSupportReports();
      }
    } catch (e) {}
    try {
      const smr = await gh('GET', contentsUrl(GH_DIR + '/sms-payments.json') + '?ref=' + encodeURIComponent(GH_BRANCH));
      if (smr.ok) {
        const smj = await smr.json();
        shas[GH_DIR + '/sms-payments.json'] = smj.sha;
        fs.writeFileSync(SMS_FILE, Buffer.from(smj.content, 'base64').toString('utf8'));
        loadSmsPayments();
      }
    } catch (e) {}
    try {
      const fr = await gh('GET', contentsUrl(GH_DIR + '/fft-sync.json') + '?ref=' + encodeURIComponent(GH_BRANCH));
      if (fr.ok) {
        const fj = await fr.json();
        shas[GH_DIR + '/fft-sync.json'] = fj.sha;
        fs.writeFileSync(FFT_SYNC_FILE, Buffer.from(fj.content, 'base64').toString('utf8'));
        fftSyncLoaded = false; loadFftSync();
      }
    } catch (e) {}
    storage.ok = true;
    storage.error = null;
    fftResumePolling();
    vertexResumePolling();
    fftEnsureSync();
  } catch (e) {
    storage.ok = false;
    storage.error = e.message || 'GitHub সংযোগ হয়নি';
    console.log('GitHub init error:', storage.error);
    if (!retryTimer) {
      retryTimer = setTimeout(function () { retryTimer = null; ready = initStorage(); }, 30000);
      retryTimer.unref();
    }
  }
}

async function commit(next, msg, add, del) {
  if (USE_GH && !storage.ok) throw new Error('GitHub এর সাথে এখনো সংযোগ হয়নি। উপরের "আবার চেষ্টা করুন" চাপুন।');
  if (USE_GH) {
    await enqueue(async function () {
      const done = [];
      try {
        for (const f of add) { await ghPut(GH_DIR + '/uploads/' + f.name, f.buf, msg); done.push(f.name); }
        await ghPut(GH_DIR + '/config.json', Buffer.from(JSON.stringify(next, null, 2)), msg);
      } catch (e) {
        for (const n of done) { try { await ghDelete(GH_DIR + '/uploads/' + n, 'Rollback'); } catch (_) {} }
        throw e;
      }
    });
  }
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  add.forEach(function (f) { fs.writeFileSync(path.join(UPLOAD_DIR, f.name), f.buf); });
  writeLocalConfig(next);
  config = next;
  cfgVersion++;
  renderCache = null;
  scheduleBlobPush();
  del.forEach(function (n) {
    removeUpload(n);
    if (USE_GH) enqueue(function () { return ghDelete(GH_DIR + '/uploads/' + n, 'Remove old image'); }).catch(function () {});
  });
}

let ready = initStorage();

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function packagesHtml(list) {
  return list.map(function (p) {
    return '        <button type="button" class="pk" data-name="' + esc(p.name) + '" data-price="' + esc(p.price) +
      '"><span>' + esc(p.label) + '</span><b>BDT ' + esc(p.price) + pkIcon(p.name) + '</b></button>';
  }).join('\n');
}

// Small inline SVG shown beside the price of coin/diamond packages.
// Kept identical to the static markup in FFX.html so admin-regenerated
// grids look the same as the shipped ones.
const COIN_SVG = '<svg class="pk-ic coin" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#35d6ff" stroke="#005fd1" stroke-width="1"/><circle cx="12" cy="12" r="6.5" fill="none" stroke="#0088ff" stroke-width="1.6"/><path d="M8 8.5 A 7.5 7.5 0 0 1 13 5.8" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" opacity=".8"/></svg>';
const GEM_SVG = '<svg class="pk-ic gem" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 L19 8 L12 22 L5 8 Z" fill="#38cfff"/><path d="M12 2 L19 8 L12 8 Z" fill="#e0f2fe"/><path d="M12 2 L5 8 L12 8 Z" fill="#7dd3fc"/><path d="M12 8 L19 8 L12 22 Z" fill="#00b7ff"/><path d="M12 8 L5 8 L12 22 Z" fill="#009dff"/></svg>';
function pkIcon(name) {
  if (/Coins/i.test(name || '')) return COIN_SVG;
  if (/Diamonds/i.test(name || '')) return GEM_SVG;
  return '';
}

function unesc(s) { return String(s).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&'); }
function stripTags(s) { return String(s).replace(/<[^>]+>/g, ''); }
function jsStr(s) { return JSON.stringify(String(s)).replace(/</g, '\\u003c'); }
function parseDefaults(html) {
  const out = {};
  PRODUCTS.forEach(function (p) {
    const d = { name: '', title: '', pill: '', packages: [], rules: [] };
    const cm = html.match(new RegExp('data-open="' + p.hash + '"[^>]*>[\\s\\S]*?<p>([\\s\\S]*?)</p>'));
    if (cm) d.name = unesc(stripTags(cm[1])).trim();
    const s = html.indexOf('<main class="wrap" id="' + p.view + '"');
    const e = s < 0 ? -1 : html.indexOf('</main>', s);
    if (s >= 0 && e > s) {
      const seg = html.slice(s, e);
      let m = seg.match(/<h1>([\s\S]*?)<\/h1>/); if (m) d.title = unesc(stripTags(m[1])).trim();
      m = seg.match(/<span class="pv-pill">(?:<svg[\s\S]*?<\/svg>)?([\s\S]*?)<\/span>/); if (m) d.pill = unesc(m[1]).trim();
      const gm = p.grid && seg.match(new RegExp('<div class="pk-grid" id="' + p.grid + '">([\\s\\S]*?)</div>'));
      if (gm) {
        const re = /<button[^>]*class="pk"[^>]*data-name="([^"]*)"[^>]*data-price="([^"]*)"[^>]*>\s*<span>([\s\S]*?)<\/span>/g; let b;
        while ((b = re.exec(gm[1]))) d.packages.push({ label: unesc(b[3]).trim(), name: unesc(b[1]), price: Number(b[2]) });
      }
      const rm = seg.match(/<ul class="rl">([\s\S]*?)<\/ul>/);
      if (rm) { const re = /<li>([\s\S]*?)<\/li>/g; let b; while ((b = re.exec(rm[1]))) d.rules.push(unesc(stripTags(b[1])).trim()); }
    }
    out[p.key] = d;
  });
  return out;
}
let defCache = { mtime: 0, v: null };
function getDefaults() {
  try {
    const f = path.join(ROOT_DIR, 'FFX.html');
    const st = fs.statSync(f);
    if (!defCache.v || defCache.mtime !== st.mtimeMs) defCache = { mtime: st.mtimeMs, v: parseDefaults(fs.readFileSync(f, 'utf8')) };
    return defCache.v;
  } catch (e) { return {}; }
}

function applyProducts(html) {
  const P = config.prod || {};
  PRODUCTS.forEach(function (p) {
    const c = P[p.key];
    if (!c) return;
    if (c.hidden) { html = html.replace(new RegExp('<a class="card" href="#' + p.hash + '"[\\s\\S]*?</a>'), ''); }
    if (c.name) html = html.replace(new RegExp('(data-open="' + p.hash + '"[^>]*>[\\s\\S]*?<p>)[\\s\\S]*?(</p>)'), function (m, a, b) { return a + esc(c.name) + b; });
    const s = html.indexOf('<main class="wrap" id="' + p.view + '"');
    const e = s < 0 ? -1 : html.indexOf('</main>', s);
    if (s < 0 || e < 0) return;
    let seg = html.slice(s, e);
    if (c.title) seg = seg.replace(/(<h1>)[\s\S]*?(<\/h1>)/, function (m, a, b) { return a + esc(c.title) + b; });
    if (c.pill) seg = seg.replace(/(<span class="pv-pill">(?:<svg[\s\S]*?<\/svg>)?)[\s\S]*?(<\/span>)/, function (m, a, b) { return a + esc(c.pill) + b; });
    if (c.packages && p.grid) seg = seg.replace(new RegExp('(<div class="pk-grid" id="' + p.grid + '">)[\\s\\S]*?(</div>)'), function (m, a, b) { return a + '\n' + packagesHtml(c.packages) + '\n      ' + b; });
    if (c.rules) seg = seg.replace(/(<ul class="rl">)[\s\S]*?(<\/ul>)/, function (m, a, b) { return a + '\n' + c.rules.map(function (r) { return '        <li>' + esc(r) + '</li>'; }).join('\n') + '\n      ' + b; });
    html = html.slice(0, s) + seg + html.slice(e);
  });
  return html;
}

function applyTexts(html, inj) {
  const T = config.texts || {};
  if (T.siteName === 'FIRE DIAMOND BD') T.siteName = 'FireDiamondBD';
  if (T.siteName) {
    const v = esc(T.siteName);
    html = html.split('<title>Nickname</title>').join('<title>' + v + '</title>')
      .split('data-site-name>Nickname<').join('data-site-name>' + v + '<')
      .split('alt="Nickname"').join('alt="' + v + '"')
      .split("(typeof website_name !== 'undefined'").join("(window.__SITE ? window.__SITE : typeof website_name !== 'undefined'");
    inj.push('window.__SITE = ' + jsStr(T.siteName) + ';');
  }
  if (T.pop) {
    html = html.split("(typeof notification_text !== 'undefined'").join("(window.__POP ? window.__POP : typeof notification_text !== 'undefined'");
    inj.push('window.__POP = ' + jsStr(T.pop) + ';');
    html = html.replace(/(<p id="popText">)[\s\S]*?(<\/p>)/, function (m, a, b) { return a + esc(T.pop).split(/\r?\n/).join('<br>') + b; });
  }
  TEXTS.forEach(function (t) {
    if (!T[t.id] || t.id === 'siteName' || t.id === 'pop' || t.id === 'playUrl' || t.id === 'sec2' || t.id === 'botName' || t.id === 'botWelcome' || t.id === 'botFaq') return;
    const w = t.wrap || ['>', '<'];
    html = html.split(w[0] + t.def + w[1]).join(w[0] + esc(T[t.id]) + w[1]);
  });
  if (T.hours) { html = html.split(TEXTS.filter(function (t) { return t.id === 'hours'; })[0].def).join(esc(T.hours)); html = html.split('সকাল ৮টা – রাত ১২টা').join(esc(T.hours)); }
  if (T.sec2) html = html.split('<em>GAMES &amp; MORE</em>').join('<em>' + esc(T.sec2) + '</em>');
  if (T.contactEmail) html = html.split('mailto:support@firediamondbd.com').join('mailto:' + esc(T.contactEmail));
  if (T.contactPhone && /^\+?[0-9\- ]{6,}$/.test(T.contactPhone)) html = html.replace('<a href="#" aria-label="WhatsApp / Phone">', '<a href="https://wa.me/' + T.contactPhone.replace(/[^0-9]/g, '').replace(/^0/, '880') + '" target="_blank" rel="noopener noreferrer" aria-label="WhatsApp / Phone">');
  const botLogoFile = imgGet(config, 'botLogo');
  // Live catalogue for the support bot: Admin-edited names/packages win,
  // hidden products are excluded, so bot prices always match the site.
  const botDefs = getDefaults(), botProd = config.prod || {};
  const botProducts = PRODUCTS.filter(function (p) { return !(botProd[p.key] && botProd[p.key].hidden); }).map(function (p) {
    const c = botProd[p.key] || {}, d = botDefs[p.key] || {};
    return {
      name: c.name || d.name || p.hash, hash: p.hash,
      packages: (c.packages || d.packages || []).map(function (pk) {
        return { label: pk.label || pk.name || '', name: pk.name || pk.label || '', price: Number(pk.price) || 0 };
      })
    };
  });
  inj.push('window.__BOT = ' + JSON.stringify({
    name: T.botName || 'Fire Bot', welcome: T.botWelcome || '',
    logo: (botLogoFile && fs.existsSync(path.join(UPLOAD_DIR, botLogoFile))) ? '/uploads/' + botLogoFile : '',
    faq: T.botFaq || '', products: botProducts,
    hours: T.hours || 'সকাল ৮টা থেকে রাত ১২টা',
    telegram: T.contactTelegram || '@firediamondbd', phone: T.contactPhone || '', email: T.contactEmail || 'support@firediamondbd.com'
  }).replace(/</g, '\\u003c') + ';');
  if (T.playUrl) html = html.replace('<a class="play" href="#">', '<a class="play" href="' + esc(T.playUrl) + '" target="_blank" rel="noopener noreferrer">');
  return html;
}

function applySiteConfig(html) {
  const inj = [];

  if (config.banners) {
    const slides = config.banners.map(function (e, i) {
      return '      <div class="slide"><img src="' + esc(bannerSrc(e)) + '" alt="Banner ' + (i + 1) + '" draggable="false" decoding="async"></div>';
    }).join('\n');
    const dots = config.banners.map(function (e, i) { return '<i' + (i === 0 ? ' class="on"' : '') + '></i>'; }).join('');
    html = html.replace(/(<div class="track" id="track">)[\s\S]*?(<\/div>\s*<div class="dots" id="dots">)[\s\S]*?(<\/div>)/, function (m, a, b, c) {
      return a + '\n' + slides + '\n    ' + b + dots + c;
    });
  }

  if (config.quick) {
    const icons = ['tg', 'grp', 'yt'], keys = ['telegram-channel', 'telegram-group', 'youtube-channel'], small = ['Support', 'Group', 'Channel'];
    const items = config.quick.map(function (x, i) {
      return '    <a class="q" href="#" data-link="' + keys[i] + '"><span class="ic"><svg class="f"><use href="#' + icons[i] + '"/></svg></span><span><small>' + small[i] + '</small><b>' + esc(x.label) + '</b></span></a>';
    }).join('\n');
    html = html.replace(/(<div class="quick">)[\s\S]*?(<\/div>)/, function (m, a, b) { return a + '\n' + items + '\n  ' + b; });
    const L = { tgCh: config.quick[0].url, tgGrp: config.quick[1].url, yt: config.quick[2].url };
    if (L.tgCh || L.tgGrp || L.yt) {
      inj.push('window.__LINKS = ' + JSON.stringify(L).replace(/</g, '\\u003c') + ';');
      html = html.split("bindLinks('[data-link=\"telegram-channel\"]', validTgCh);").join("bindLinks('[data-link=\"telegram-channel\"]', (window.__LINKS && window.__LINKS.tgCh) || validTgCh);");
      html = html.split("bindLinks('[data-link=\"telegram-group\"]', validTgGrp);").join("bindLinks('[data-link=\"telegram-group\"]', (window.__LINKS && window.__LINKS.tgGrp) || validTgGrp);");
      html = html.split("bindLinks('[data-link=\"youtube-channel\"]', validYtCh);").join("bindLinks('[data-link=\"youtube-channel\"]', (window.__LINKS && window.__LINKS.yt) || validYtCh);");
    }
  }
  html = applyProducts(html);
  html = applyTexts(html, inj);
  if (inj.length) html = html.replace('window.ACCOUNT_CONFIG = window.ACCOUNT_CONFIG || {};', function (m) { return m + '\n' + inj.join('\n'); });
  return html;
}

// ===== SEO / Google indexing (FireDiamondBD) =====
// Fixed search title/meta, applied on every homepage render regardless of
// the admin siteName. The visible site name/logo in the page body (set by
// applyTexts from admin config) is intentionally left unchanged.
const SEO_TITLE = 'FireDiamondBD – Free Fire Diamond Top Up BD';
const SEO_DESC = 'Free Fire diamond top up Bangladesh — UID topup, weekly/monthly, UniPin, TikTok coin, IMO diamonds at FireDiamondBD. বিকাশ/নগদ পেমেন্ট, দ্রুত ডেলিভারি।';
function seoLogoUrl() {
  return (config.logo && SAFE_FILE.test(config.logo) && fs.existsSync(path.join(UPLOAD_DIR, config.logo)))
    ? SITE_URL + '/uploads/' + config.logo
    : SITE_URL + '/Main%20logo.jpg';
}
function applySeo(html) {
  const logo = seoLogoUrl();
  // Strip any existing title/SEO tags so the served head has exactly one set.
  html = html
    .replace(/<title>[\s\S]*?<\/title>/i, '')
    .replace(/<meta\s+[^>]*(?:name|property)\s*=\s*"(?:description|robots|og:[^"]*|twitter:[^"]*)"[^>]*>/gi, '')
    .replace(/<link\s+[^>]*rel\s*=\s*"canonical"[^>]*>/gi, '')
    .replace(/<link\s+[^>]*rel\s*=\s*"(?:icon|shortcut icon)"[^>]*>/gi, '')
    .replace(/<script\s+[^>]*type\s*=\s*"application\/ld\+json"[^>]*>[\s\S]*?<\/script>/gi, '');
  const ld = {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'WebSite',
        name: 'FireDiamondBD',
        alternateName: 'firediamondbd',
        url: SITE_URL + '/'
      },
      {
        '@type': 'Organization',
        name: 'FireDiamondBD',
        alternateName: 'firediamondbd',
        url: SITE_URL + '/',
        logo: logo
      }
    ]
  };
  const block = [
    '<title>' + esc(SEO_TITLE) + '</title>',
    '<meta name="description" content="' + esc(SEO_DESC) + '">',
    '<meta name="robots" content="index, follow">',
    '<link rel="canonical" href="' + SITE_URL + '/">',
    // Google Search favicon must be square (multiple of 48px); the admin
    // header logo is wide (512x171) so Google ignores it. Use the square
    // 512x512 app icon for search/tab only; visible header logo unchanged.
    '<link rel="icon" type="image/jpeg" sizes="512x512" href="' + SITE_URL + '/icon-512.jpg">',
    '<meta property="og:type" content="website">',
    '<meta property="og:site_name" content="FireDiamondBD">',
    '<meta property="og:title" content="' + esc(SEO_TITLE) + '">',
    '<meta property="og:description" content="' + esc(SEO_DESC) + '">',
    '<meta property="og:url" content="' + SITE_URL + '/">',
    '<meta property="og:image" content="' + esc(logo) + '">',
    '<meta name="twitter:card" content="summary_large_image">',
    '<meta name="twitter:title" content="' + esc(SEO_TITLE) + '">',
    '<meta name="twitter:description" content="' + esc(SEO_DESC) + '">',
    '<meta name="twitter:image" content="' + esc(logo) + '">',
    '<script type="application/ld+json">' + JSON.stringify(ld).replace(/</g, '\\u003c') + '</script>'
  ].join('\n');
  if (/<meta charset="UTF-8">/i.test(html)) {
    html = html.replace(/<meta charset="UTF-8">/i, function (m) { return m + '\n' + block; });
  } else {
    html = html.replace(/<head>/i, function (m) { return m + '\n' + block; });
  }
  // Client JS otherwise overwrites the tab/search title with the admin
  // siteName after load; keep the SEO title (visible branding untouched).
  html = html.split('document.title = siteName;').join('document.title = ' + jsStr(SEO_TITLE) + ';');
  return html;
}

function sendSeoText(req, res, contentType, bodyText) {
  const raw = Buffer.from(bodyText, 'utf8');
  const headers = {
    'Content-Type': contentType,
    'Cache-Control': 'public, max-age=3600',
    'Vary': 'Accept-Encoding'
  };
  let body = raw;
  const enc = pickEncoding(req);
  if (enc) {
    const comp = compressBuf(raw, enc, 6);
    if (comp && comp.length < raw.length) { headers['Content-Encoding'] = enc; body = comp; }
  }
  headers['Content-Length'] = body.length;
  res.writeHead(200, headers);
  if (req && req.method === 'HEAD') return res.end();
  res.end(body);
}
function sendRobots(req, res) {
  sendSeoText(req, res, 'text/plain; charset=utf-8',
    'User-agent: *\n' +
    'Allow: /\n' +
    'Disallow: /admin\n' +
    'Disallow: /api/\n' +
    '\n' +
    'Sitemap: ' + SITE_URL + '/sitemap.xml\n');
}
function sendSitemap(req, res) {
  const lastmod = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Dhaka' });
  sendSeoText(req, res, 'application/xml; charset=utf-8',
    '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    '  <url>\n' +
    '    <loc>' + SITE_URL + '/</loc>\n' +
    '    <lastmod>' + lastmod + '</lastmod>\n' +
    '    <changefreq>daily</changefreq>\n' +
    '    <priority>1.0</priority>\n' +
    '  </url>\n' +
    '</urlset>\n');
}

function sendLlms(req, res) {
  sendSeoText(req, res, 'text/plain; charset=utf-8',
    '# FireDiamondBD\n\n' +
    '> Free Fire diamond top up Bangladesh — UID topup, weekly/monthly, UniPin, TikTok coin, IMO diamonds.\n\n' +
    '## Site\n' +
    '- Homepage: ' + SITE_URL + '/\n' +
    '- Sitemap: ' + SITE_URL + '/sitemap.xml\n\n' +
    '## Services\n' +
    '- Free Fire UID Topup BD, Weekly/Monthly, Level Up Pass\n' +
    '- UniPin, TikTok Coin, IMO Diamonds, PUBG, COD, FC Mobile\n' +
    '- Payment: bKash/Nagad/Rocket/Upay via KS Pay Auto Payment\n');
}

function getHomePage(cb) {
  const file = path.join(ROOT_DIR, 'FFX.html');
  fs.stat(file, function (err, st) {
    if (err || !st.isFile()) return cb(null);
    if (renderCache && renderCache.mtime === st.mtimeMs && renderCache.cfgVersion === cfgVersion) return cb(renderCache);
    fs.readFile(file, 'utf8', function (e2, html) {
      if (e2) return cb(null);
      IMG_KEYS.forEach(function (k) {
        const f = imgGet(config, k);
        // Upload file disk-এ না থাকলে (data-save blocked + restart) ভাঙা
        // /uploads/ path বসানো যাবে না — default ছবি/logo-ই থাকবে।
        if (!f || !fs.existsSync(path.join(UPLOAD_DIR, f))) return;
        if (k === 'logo') {
          // Header/footer logo আলাদা করে বদলাও: 'Main logo.jpg' নামটা
          // Mobile Legends/Roblox card-ও share করে, সব জায়গায় বদলালে
          // logo বসালে card-এর ছবিও logo হয়ে যেত (আর উল্টোটাও)।
          html = html.replace(/<img[^>]*data-site-logo[^>]*>/g, function (tag) {
            return tag.replace(/src="[^"]*"/, 'src="/uploads/' + f + '"');
          });
          html = html.split('href="Main logo.jpg"').join('href="/uploads/' + f + '"');
          return;
        }
        if (IMAGES[k].file === 'Main logo.jpg') return; // ml/rb: header logo ছোঁয়া যাবে না
        html = html.split(IMAGES[k].file).join('/uploads/' + f);
      });
      html = applySeo(applySiteConfig(html));
      const raw = Buffer.from(html, 'utf8');
      zlib.gzip(raw, function (e3, gz) {
        renderCache = { mtime: st.mtimeMs, cfgVersion: cfgVersion, raw: raw, gz: e3 ? null : gz, br: compressBuf(raw, 'br', 9) };
        cb(renderCache);
      });
    });
  });
}

function sendHome(req, res) {
  const user = readUserSession(req);
  getHomePage(function (page) {
    if (!page) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('404 Not Found');
    }
    let raw = page.raw;
    let gz = page.gz;
    let br = page.br;
    if (user) {
      const u = findSessionUser(user);
      const withBal = Object.assign({}, user, { balance: userBalance(u) });
      const s = raw.toString('utf8').split('window.__ffUser=null;').join('window.__ffUser=' + JSON.stringify(withBal).replace(/</g, '\\u003c') + ';');
      raw = Buffer.from(s, 'utf8');
      gz = null; br = null;
      const enc0 = pickEncoding(req);
      if (enc0 === 'br') br = compressBuf(raw, 'br', 5);
      else if (enc0 === 'gzip') gz = compressBuf(raw, 'gzip');
    }
    const headers = {
      'Content-Type': MIME_TYPES['.html'],
      'Cache-Control': 'no-cache',
      'Access-Control-Allow-Origin': '*',
      'Vary': 'Accept-Encoding'
    };
    const enc = pickEncoding(req);
    let body = raw;
    if (enc === 'br' && br) { headers['Content-Encoding'] = 'br'; body = br; }
    else if (enc === 'gzip' && gz) { headers['Content-Encoding'] = 'gzip'; body = gz; }
    else if (enc === 'br' && gz && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) { headers['Content-Encoding'] = 'gzip'; body = gz; }
    headers['Content-Length'] = body.length;
    res.writeHead(200, headers);
    res.end(body);
  });
}

const SECRET = crypto.createHash('sha256').update('ffx-admin-secret:' + ADMIN_PASSWORD).digest();

function safeEq(a, b) {
  const A = crypto.createHash('sha256').update(String(a)).digest();
  const B = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(A, B);
}
function sign(exp) { return crypto.createHmac('sha256', SECRET).update(String(exp)).digest('hex'); }
function makeToken() { const exp = Date.now() + SESSION_MS; return { token: exp + '.' + sign(exp), expires: exp }; }

// ===== Google লগইন: ইউজার সেশন (স্বাক্ষরিত কুকি, 12 ঘণ্টা) =====
const USER_SECRET = crypto.createHash('sha256').update('ffx-user-secret:' + (process.env['FFX-USER-SECRET'] || process.env.FFX_USER_SECRET || ADMIN_PASSWORD)).digest();
function b64url(s) { return Buffer.from(s, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64url(s) { s = String(s || '').replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Buffer.from(s, 'base64').toString('utf8'); }
function userSign(p) { return crypto.createHmac('sha256', USER_SECRET).update(p).digest('hex'); }
function makeUserSession(u, ms) {
  const p = JSON.stringify({ sub: u.sub, name: u.name || '', email: u.email || '', picture: u.picture || '', exp: Date.now() + (ms || SESSION_MS) });
  return { sess: b64url(p) + '.' + userSign(p), maxAge: Math.floor((ms || SESSION_MS) / 1000) };
}
function userCookie(req, sess, maxAge) {
  const secure = (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https' ? '; Secure' : '';
  return 'firediamond_user=' + encodeURIComponent(sess) + '; HttpOnly; Path=/; Max-Age=' + maxAge + '; SameSite=Lax' + secure;
}
function hashPassword(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString('hex'); }
function newSalt() { return crypto.randomBytes(16).toString('hex'); }
function getCookie(req, name) {
  const h = req.headers['cookie'] || '';
  const m = h.match(new RegExp('(?:^|;\\s*)' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : '';
}
function readUserSession(req) {
  try {
    const c = getCookie(req, 'firediamond_user');
    if (!c) return null;
    const parts = c.split('.');
    if (parts.length !== 2) return null;
    const payload = unb64url(parts[0]);
    if (!safeEq(parts[1], userSign(payload))) return null;
    const u = JSON.parse(payload);
    if (!u.sub || !u.exp || u.exp < Date.now()) return null;
    return { sub: u.sub, name: u.name || '', email: u.email || '', picture: u.picture || '' };
  } catch (e) { return null; }
}
function googleRedirectUri(req) {
  const proto = (req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim() || 'https';
  return proto + '://' + req.headers.host + '/auth/google/callback';
}
function httpsPostForm(urlStr, form) {
  return new Promise(function (resolve, reject) {
    const u = new URL(urlStr);
    const body = new URLSearchParams(form).toString();
    const r = https.request({ method: 'POST', hostname: u.hostname, path: u.pathname + u.search, headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) } }, function (res) {
      let d = '';
      res.on('data', function (c) { d += c; });
      res.on('end', function () { try { resolve(JSON.parse(d)); } catch (e) { reject(new Error('bad json')); } });
    });
    r.on('error', reject);
    r.write(body);
    r.end();
  });
}
function httpsGetJson(urlStr) {
  return new Promise(function (resolve, reject) {
    https.get(urlStr, function (res) {
      let d = '';
      res.on('data', function (c) { d += c; });
      res.on('end', function () { try { resolve(JSON.parse(d)); } catch (e) { reject(new Error('bad json')); } });
    }).on('error', reject);
  });
}
function checkToken(t) {
  if (!ADMIN_PASSWORD || typeof t !== 'string') return false;
  const parts = t.split('.');
  if (parts.length !== 2 || !/^\d+$/.test(parts[0])) return false;
  if (Number(parts[0]) < Date.now()) return false;
  return safeEq(parts[1], sign(parts[0]));
}
function isAuthed(req) {
  const h = req.headers['authorization'] || '';
  return checkToken(h.startsWith('Bearer ') ? h.slice(7).trim() : '');
}

const LOCK_MS = 15 * 60 * 1000;
const fails = new Map();
let globalFails = { n: 0, first: Date.now() };
function clientIp(req) {
  return ((req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || 'unknown';
}
function lockedFor(ip) {
  const now = Date.now();
  if (now - globalFails.first > LOCK_MS) globalFails = { n: 0, first: now };
  if (globalFails.n >= 40) return LOCK_MS - (now - globalFails.first);
  const f = fails.get(ip);
  if (!f) return 0;
  if (now - f.first > LOCK_MS) { fails.delete(ip); return 0; }
  return f.n >= 5 ? LOCK_MS - (now - f.first) : 0;
}
function recordFail(ip) {
  const f = fails.get(ip);
  if (!f || Date.now() - f.first > LOCK_MS) fails.set(ip, { n: 1, first: Date.now() });
  else f.n++;
  globalFails.n++;
}
setInterval(function () {
  const now = Date.now();
  fails.forEach(function (v, k) { if (now - v.first > LOCK_MS) fails.delete(k); });
}, 5 * 60 * 1000).unref();

function sendJson(res, code, obj) {
  let body = Buffer.from(JSON.stringify(obj), 'utf8');
  const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Vary': 'Accept-Encoding' };
  if (body.length > 1024) {
    const enc = pickEncoding(res.req);
    const c = enc && compressBuf(body, enc, 5);
    if (c && c.length < body.length) { headers['Content-Encoding'] = enc; body = c; }
  }
  headers['Content-Length'] = body.length;
  res.writeHead(code, headers);
  res.end(body);
}

function readBody(req, limit) {
  return new Promise(function (resolve, reject) {
    let size = 0; const chunks = [];
    req.on('data', function (c) {
      size += c.length;
      if (size > limit) { reject(new Error('too_large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', function () { resolve(Buffer.concat(chunks).toString('utf8')); });
    req.on('error', reject);
  });
}

async function readJson(req, limit) {
  const txt = await readBody(req, limit || 64 * 1024);
  try { return JSON.parse(txt || '{}'); } catch (e) { throw new Error('bad_json'); }
}

function currentView() {
  const defs = getDefaults();
  const images = {};
  IMG_KEYS.forEach(function (k) {
    const f = imgGet(config, k);
    images[k] = { src: f ? '/uploads/' + f : null, def: '/' + IMAGES[k].file, custom: !!f };
  });
  const P = config.prod || {}, T = config.texts || {};
  return {
    images: images,
    products: PRODUCTS.map(function (p) {
      const c = P[p.key] || {}, d = defs[p.key] || { name: '', title: '', pill: '', packages: [], rules: [] };
      return {
        key: p.key, img: p.img, hidden: !!c.hidden, hasGrid: !!p.grid, hasRules: d.rules.length > 0 || !!c.rules,
        name: c.name || d.name, title: c.title || d.title, pill: c.pill || d.pill,
        packages: c.packages || d.packages, rules: c.rules || d.rules,
        defaults: d, anyCustom: Object.keys(c).length > 0,
        custom: { packages: !!c.packages, rules: !!c.rules }
      };
    }),
    texts: TEXTS.map(function (t) {
      return { id: t.id, label: t.label, def: t.def, value: T[t.id] || t.def, custom: !!T[t.id], multi: !!t.multi, url: !!t.url, max: t.max };
    }),
    banners: bannerList().map(function (e) { return { id: e, src: bannerSrc(e), isDefault: !isUploaded(e) }; }),
    bannersCustom: !!config.banners,
    quick: config.quick || DEFAULT_QUICK,
    quickCustom: !!config.quick,
    paymentMethods: getPaymentMethods(),
    maxBanners: MAX_BANNERS,
    storage: { mode: storage.mode, ok: storage.ok, error: storage.error, repo: storage.repo, branch: storage.branch, lastPush: storage.lastPush || null, recoverable: !!blobRecoverable, migratedId: blobMigratedId },
    persistent: USE_GH || USE_BLOB || !!process.env.DATA_DIR
  };
}

function detectImage(buf) {
  if (buf.length > 12 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) return 'png';
  if (buf.length > 3 && buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) return 'jpg';
  if (buf.length > 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'webp';
  return null;
}

function removeUpload(name) {
  if (name && SAFE_FILE.test(name)) fs.unlink(path.join(UPLOAD_DIR, name), function () {});
}

async function handleApi(req, res, pathname) {
  try {
    if (req.method === 'POST' && pathname === '/api/admin/login') {
      if (!ADMIN_PASSWORD) return sendJson(res, 503, { error: 'Render এ FFX-PASS সেট করা নেই। Environment এ FFX-PASS যোগ করে আবার Deploy করুন।' });
      const ip = clientIp(req);
      const wait = lockedFor(ip);
      if (wait > 0) return sendJson(res, 429, { error: 'অনেকবার ভুল হয়েছে। ' + Math.ceil(wait / 60000) + ' মিনিট পরে আবার চেষ্টা করুন।' });
      const body = await readJson(req, 4096);
      if (typeof body.password === 'string' && safeEq(body.password, ADMIN_PASSWORD)) {
        fails.delete(ip);
        const t = makeToken();
        return sendJson(res, 200, { token: t.token, expires: t.expires });
      }
      recordFail(ip);
      await new Promise(function (r) { setTimeout(r, 500); });
      return sendJson(res, 401, { error: 'পাসওয়ার্ড ঠিক নেই' });
    }

    if (req.method === 'GET' && pathname === '/api/me') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 200, { user: null });
      const u = findSessionUser(sess);
      const fresh = makeUserSession(sess);
      res.setHeader('Set-Cookie', userCookie(req, fresh.sess, fresh.maxAge));
      return sendJson(res, 200, { user: Object.assign({}, sess, { balance: userBalance(u) }) });
    }

    if (req.method === 'GET' && pathname === '/api/fft-packages') {
      await fftEnsureSync();
      const products = {};
      ['uid', 'wm', 'wl', 'lu'].forEach(function (key) {
        const eff = effectiveProduct(key);
        products[key] = (eff ? eff.packages : []).map(function (x) {
          return { name: x.name, label: x.label || x.name, price: Number(x.price) || 0 };
        });
      });
      return sendJson(res, 200, { ok: true, synced: !!(fftSync && fftSync.ok), at: (fftSync && fftSync.at) || 0, products: products });
    }

    if (req.method === 'GET' && pathname === '/api/payment-methods') {
      // FIRE checkout-এ শুধু KS Pay — bKash/Nagad/Rocket/Upay/EPS কার্ড এখানে নয়,
      // ওগুলো KS Pay-এর নিজের checkout পেজে থাকে।
      const list = getPaymentMethods().filter(function (m) { return m.enabled && (m.type === 'kspay' || m.id === 'kspay'); })
        .map(function (m) {
        const d = withMethodDisplay(m);
        return { id: d.id, name: d.name, label: d.label, logo: d.logo, type: d.type, details: (d.type === 'eps' || d.type === 'kspay') ? '' : (d.details || ''), number: d.type === 'sms' ? methodNumber(d) : '', sms_ready: d.type === 'sms' && !!methodNumber(d), configured: d.type === 'eps' ? epsConfigured() : d.type === 'kspay' ? ksPayConfigured() : undefined, instructions: d.instructions || '' };
      });
      return sendJson(res, 200, { methods: list });
    }

    if (req.method === 'POST' && pathname === '/api/addmoney/create') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      if (!UDDOKTAPAY_API_KEY) return sendJson(res, 503, { error: 'পেমেন্ট সিস্টেম এখনও যুক্ত করা হয়নি' });
      const body = await readJson(req, 4096);
      const amount = Number(body.amount);
      if (!Number.isFinite(amount) || amount < AM_MIN || amount > AM_MAX) return sendJson(res, 400, { error: 'অ্যামাউন্ট ' + AM_MIN + ' থেকে ' + AM_MAX + ' ৳-এর মধ্যে হতে হবে' });
      const methodId = String(body.method_id || '').trim();
      if (methodId) {
        const mm = getPaymentMethods().filter(function (x) { return x.id === methodId && x.enabled; })[0];
        if (!mm) return sendJson(res, 400, { error: 'পেমেন্ট মাধ্যম পাওয়া যায়নি বা বন্ধ আছে' });
        if (mm.type === 'manual') return sendJson(res, 400, { error: 'এই মাধ্যম দিয়ে সরাসরি পেমেন্ট হয় না' });
      }
      const amt = Math.round(amount);
      let ch;
      try {
        ch = await uddoktaCheckout({
          full_name: sess.name || 'User',
          email: sess.email || '',
          amount: String(amt),
          metadata: { email: sess.email || '', username: sess.name || '', purpose: 'add_money', preferred_method: methodId, sub: sess.sub },
          redirect_url: SITE_URL + '/addmoney/success',
          cancel_url: SITE_URL + '/addmoney/cancel',
          webhook_url: SITE_URL + '/api/webhook/uddoktapay',
          return_type: 'GET'
        });
      } catch (e) {
        return sendJson(res, 502, { error: 'পেমেন্ট শুরু করা যায়নি, একটু পরে আবার চেষ্টা করুন' });
      }
      // ডকস অনুযায়ী checkout-v2 শুধু {status:true, message, payment_url} দেয় — invoice_id দেয় না।
      // invoice_id পেমেন্টের পর success redirect / webhook-এ আসে; তাই এখানে invoice_id চাওয়া যাবে না,
      // আর খালি invoice_id দিয়ে PENDING রেকর্ডও রাখা যাবে না (verify/webhook সেটা মেলাতে পারবে না)।
      // রেকর্ড তৈরি হয় verify-র উত্তরে (creditPayment), metadata-র email/sub দিয়ে ব্যবহারকারী মেলে।
      if (!ch || ch.status !== true || typeof ch.payment_url !== 'string' || !ch.payment_url) {
        logUddoktaError('checkout', 'bad-shape', (ch && (ch.message || ch.status)) || 'no payment_url');
        return sendJson(res, 502, { error: 'পেমেন্ট শুরু করা যায়নি, একটু পরে আবার চেষ্টা করুন' });
      }
      return sendJson(res, 200, { payment_url: ch.payment_url });
    }

    if (req.method === 'POST' && pathname === '/api/addmoney/manual') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      const body = await readJson(req, 4096);
      const methodId = String(body.method_id || '').trim();
      const amount = Number(body.amount);
      const txid = String(body.transaction_id || '').trim();
      if (!Number.isFinite(amount) || amount < AM_MIN || amount > AM_MAX) return sendJson(res, 400, { error: 'অ্যামাউন্ট ' + AM_MIN + ' থেকে ' + AM_MAX + ' ৳-এর মধ্যে হতে হবে' });
      if (!/^[A-Za-z0-9._-]{4,100}$/.test(txid)) return sendJson(res, 400, { error: 'সঠিক Transaction ID / Hash দিন' });
      const mm = getPaymentMethods().filter(function (x) { return x.id === methodId; })[0];
      if (!mm) return sendJson(res, 400, { error: 'পেমেন্ট মাধ্যম পাওয়া যায়নি' });
      if (!mm.enabled) return sendJson(res, 400, { error: 'এই মাধ্যমটি এখন বন্ধ আছে' });
      if (mm.type !== 'manual') return sendJson(res, 400, { error: 'এই মাধ্যম দিয়ে ম্যানুয়াল পেমেন্ট হয় না' });
      if (payments.some(function (x) { return (x.source || 'uddoktapay') === 'manual' && x.transaction_id === txid && x.status !== 'REJECTED'; })) return sendJson(res, 400, { error: 'এই Transaction ID দিয়ে আগেই অনুরোধ করা হয়েছে' });
      const inv = 'MAN-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
      payments.unshift({ invoice_id: inv, transaction_id: txid, amount: Math.round(amount), method: mm.name, method_id: mm.id, source: 'manual', sender_number: '', status: 'PENDING', date: Date.now(), sub: sess.sub, email: sess.email || '', name: sess.name || '' });
      if (payments.length > 1000) payments.length = 1000;
      savePayments();
      pushAlert('firepay:' + inv, '💰 Add Money Confirm করুন',
        '৳' + Math.round(amount) + ' • ' + mm.name + '\nTrxID: ' + txid,
        'নতুন পেমেন্ট আসছে। ' + Math.round(amount) + ' টাকা। কনফার্ম করুন।',
        'New payment received. ' + Math.round(amount) + ' taka. Please confirm.');
      return sendJson(res, 200, { ok: true, invoice_id: inv });
    }

    if (req.method === 'GET' && pathname === '/api/payments/mine') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      const mine = payments.filter(function (p) { return p.sub === sess.sub; }).slice().sort(function (a, b) { return b.date - a.date; }).map(publicPayment);
      return sendJson(res, 200, { payments: mine });
    }

    if (req.method === 'POST' && pathname === '/api/order') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'অর্ডার করতে আগে লগইন করুন' });
      const body = await readJson(req, 32 * 1024);
      if (FFT_PRODUCTS[String(body.product_key || '')]) await fftEnsureSync();
      const eff = effectiveProduct(String(body.product_key || ''));
      if (!eff) return sendJson(res, 400, { error: 'প্রোডাক্ট পাওয়া যায়নি' });
      const pkgName = String(body.package || '').trim();
      const pkg = eff.packages.filter(function (x) { return x.name === pkgName; })[0];
      if (!pkg) return sendJson(res, 400, { error: 'প্যাকেজ পাওয়া যায়নি, পেজ রিফ্রেশ করে আবার চেষ্টা করুন' });
      const price = Math.round((Number(pkg.price) || 0) * 100) / 100;
      if (body.price != null && Math.abs(Number(body.price) - price) > 0.01) {
        return sendJson(res, 400, { error: 'দাম মিলছে না, পেজ রিফ্রেশ করে আবার চেষ্টা করুন' });
      }
      const payMethod = body.pay_method === 'Instant Pay' ? 'Instant Pay' : body.pay_method === 'Wallet Pay' ? 'Wallet Pay' : null;
      if (!payMethod) return sendJson(res, 400, { error: 'পেমেন্টের মাধ্যম সিলেক্ট করুন' });
      const fields = sanitizeOrderFields(body.fields);
      const u = findUserBySub(sess.sub) || findUserByEmail(sess.email);
      if (!u) return sendJson(res, 400, { error: 'ইউজার পাওয়া যায়নি, আবার লগইন করুন' });
      const now = Date.now();
      const order = {
        id: newOrderId(),
        sub: sess.sub, name: sess.name || u.name || '', email: sess.email || u.email || '',
        username: u.username || '',
        product_key: eff.key, product: eff.title, package: pkg.name, price: price,
        pay_method: payMethod, fields: fields,
        status: 'PROCESSING', invoice_id: '', transaction_id: '', refunded: false,
        history: [{ status: 'placed', at: now }],
        created_at: now, updated_at: now, paid_at: 0, completed_at: 0
      };
      if (payMethod === 'Wallet Pay') {
        const bal = userBalance(u);
        if (bal < price) return sendJson(res, 400, { error: 'ওয়ালেটে যথেষ্ট টাকা নেই। আপনার ব্যালেন্স ৳' + bal + ', দরকার ৳' + price + '। আগে Add Money করুন।' });
        u.balance = Math.round((bal - price) * 100) / 100;
        saveUsersLocal();
        saveUsersRemote();
        order.paid_at = now;
        orders.unshift(order);
        if (orders.length > 1000) orders.length = 1000;
        saveOrders();
        pushAlert('order:' + order.id + ':PROCESSING', '📦 নতুন Order (ডেলিভারি বাকি)',
          order.product + ' — ' + order.package + '\n৳' + price,
          'নতুন অর্ডার আসছে। ' + order.product + '। ' + price + ' টাকা। ডেলিভারি করুন।',
          'New order received. ' + price + ' taka. Please deliver.');
        autoDeliver(order);
        return sendJson(res, 200, { ok: true, order: publicOrder(order, false), balance: u.balance });
      }
      // Instant Pay (নিজস্ব SMS): অর্ডার AWAITING_PAYMENT থাকে, কাস্টমার Send Money করে
      // TrxID দিলে ফোনের SMS মিললেই অর্ডার PROCESSING হবে।
      // Instant Pay-তেও শুধু KS Pay — অন্য কোনো মাধ্যমের কার্ড নয়।
      if (ksPayMethod() && ksPayConfigured()) {
        order.status = 'AWAITING_PAYMENT';
        orders.unshift(order);
        if (orders.length > 1000) orders.length = 1000;
        saveOrders();
        pushAlert('order:' + order.id + ':AWAITING_PAYMENT', '🛒 নতুন Order (পেমেন্ট বাকি)',
          order.product + ' — ' + order.package + '\n৳' + price,
          'নতুন অর্ডার আসছে। ' + order.product + '। ' + price + ' টাকা। পেমেন্ট বাকি।',
          'New order received. ' + price + ' taka. Payment pending.');
        const km = ksPayMethod();
        const d = withMethodDisplay(km);
        const gwMethods = [{ id: 'kspay', name: 'KS Pay', label: d.label, logo: '', type: 'kspay', number: '', sms_ready: false, configured: true, instructions: d.instructions || '' }];
        return sendJson(res, 200, { ok: true, order: publicOrder(order, false), sms_pay: true, gateway_pay: true, amount: price, methods: gwMethods });
      }
      return sendJson(res, 503, { error: 'KS Pay পেমেন্ট এখন চালু নেই, একটু পরে আবার চেষ্টা করুন' });
      // Instant Pay: আগে checkout তৈরি, সফল হলেই অর্ডার সেভ (ব্যর্থ হলে অর্ডার থাকবে না)
      if (!UDDOKTAPAY_API_KEY) return sendJson(res, 503, { error: 'পেমেন্ট নম্বর এখনও সেট করা হয়নি। অ্যাডমিন প্যানেল থেকে bKash/Nagad নম্বর বসান।' });
      let ch;
      try {
        ch = await uddoktaCheckout({
          full_name: sess.name || 'User',
          email: sess.email || '',
          amount: String(Math.round(price)),
          metadata: { email: sess.email || '', username: sess.name || '', purpose: 'order', order_id: order.id, sub: sess.sub },
          redirect_url: SITE_URL + '/order/success',
          cancel_url: SITE_URL + '/order/cancel',
          webhook_url: SITE_URL + '/api/webhook/uddoktapay',
          return_type: 'GET'
        });
      } catch (e) {
        return sendJson(res, 502, { error: 'পেমেন্ট শুরু করা যায়নি, একটু পরে আবার চেষ্টা করুন' });
      }
      if (!ch || ch.status !== true || typeof ch.payment_url !== 'string' || !ch.payment_url) {
        logUddoktaError('order-checkout', 'bad-shape', (ch && (ch.message || ch.status)) || 'no payment_url');
        return sendJson(res, 502, { error: 'পেমেন্ট শুরু করা যায়নি, একটু পরে আবার চেষ্টা করুন' });
      }
      order.status = 'AWAITING_PAYMENT';
      orders.unshift(order);
      if (orders.length > 1000) orders.length = 1000;
      saveOrders();
      return sendJson(res, 200, { ok: true, order: publicOrder(order, false), payment_url: ch.payment_url });
    }

    if (req.method === 'GET' && pathname === '/api/my-orders') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      const mine = orders.filter(function (o) { return o.sub === sess.sub; })
        .slice().sort(function (a, b) { return b.created_at - a.created_at; })
        .map(function (o) { return publicOrder(o, false); });
      return sendJson(res, 200, { orders: mine });
    }

    if (req.method === 'GET' && pathname === '/api/latest-orders') {
      const done = orders.filter(function (o) { return o.status === 'COMPLETED'; })
        .slice().sort(function (a, b) { return (b.completed_at || b.updated_at || 0) - (a.completed_at || a.updated_at || 0); })
        .slice(0, 10)
        .map(function (o) {
          return { name: maskName(o.name || o.username), product: o.product || '', package: o.package || '', price: o.price || 0, thumb: orderThumb(o), date: o.completed_at || o.updated_at || o.created_at || 0 };
        });
      return sendJson(res, 200, { orders: done });
    }



    // ===== EPS Live Payment শুরু (Add Money / Instant Pay) =====
    if (req.method === 'POST' && pathname === '/api/eps/create') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      if (!epsMethod()) return sendJson(res, 503, { error: 'EPS Live Payment এখন বন্ধ আছে' });
      if (!epsConfigured()) return sendJson(res, 503, { error: 'EPS এখনও চালু হয়নি — EPS merchant account চালু হলে এই মাধ্যম দিয়ে পেমেন্ট করা যাবে। আপাতত Nagad/Rocket/bKash দিয়ে পেমেন্ট করুন।', eps_not_configured: true });
      const body = await readJson(req, 4096);
      const purpose = body.purpose === 'order' ? 'order' : 'add_money';
      let amount = Math.round(Number(body.amount));
      let orderId = '', productName = 'FireDiamondBD Add Money', customerPhone = '';
      if (purpose === 'order') {
        orderId = String(body.order_id || '').trim();
        const o = orders.filter(function (x) { return x.id === orderId && x.sub === sess.sub; })[0];
        if (!o) return sendJson(res, 404, { error: 'অর্ডার পাওয়া যায়নি' });
        if (o.status !== 'AWAITING_PAYMENT') return sendJson(res, 400, { error: 'এই অর্ডারের পেমেন্ট আর বাকি নেই' });
        amount = Math.round(Number(o.price) || 0);
        productName = (o.product || 'FireDiamondBD') + ' ' + (o.package || '');
        const pf = (o.fields || []).filter(function (f) { return /phone|whatsapp|mobile|নম্বর/i.test(String(f.id || '') + ' ' + String(f.label || '')) && f.value; })[0];
        if (pf) customerPhone = normPhone(pf.value) || '';
      } else if (!Number.isFinite(amount) || amount < AM_MIN || amount > AM_MAX) {
        return sendJson(res, 400, { error: 'অ্যামাউন্ট ' + AM_MIN + ' থেকে ' + AM_MAX + ' ৳-এর মধ্যে হতে হবে' });
      }
      if (!amount || amount <= 0) return sendJson(res, 400, { error: 'অ্যামাউন্ট ঠিক নেই' });
      const mtid = newEpsMerchantTxnId();
      const rec = { invoice_id: mtid, transaction_id: '', amount: amount, method: 'EPS', method_id: 'eps',
        source: 'eps', sender_number: '', status: 'PENDING', date: Date.now(),
        purpose: purpose, order_id: orderId, customer_phone: customerPhone,
        sub: sess.sub, email: sess.email || '', name: sess.name || '' };
      payments.unshift(rec);
      if (payments.length > 1000) payments.length = 1000;
      savePayments();
      pushAlert('kspay:' + paymentId + ':open', 'KS Pay পেমেন্ট (TrxID বাকি)',
        '৳' + amount + (orderId ? ' • ' + orderId : ''),
        'নতুন পেমেন্ট আসছে। ' + amount + ' টাকা। কনফার্ম করুন।',
        'New payment received. ' + amount + ' taka. Please confirm.');
      if (purpose === 'order') {
        const o = orders.filter(function (x) { return x.id === orderId; })[0];
        if (o && !o.invoice_id) { o.invoice_id = mtid; o.updated_at = Date.now(); saveOrders(); }
      }
      try {
        const url = await epsInitialize(rec, sess, req, productName);
        return sendJson(res, 200, { ok: true, payment_url: url, merchant_transaction_id: mtid });
      } catch (e) {
        rec.status = 'FAILED'; savePayments();
        return sendJson(res, 502, { error: 'EPS পেমেন্ট শুরু করা যায়নি, একটু পরে আবার চেষ্টা করুন' });
      }
    }

    // ===== KS Pay শুরু (Add Money / Instant Pay) =====
    if (req.method === 'POST' && pathname === '/api/kspay/create') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      if (!ksPayMethod()) return sendJson(res, 503, { error: 'KS Pay এখন বন্ধ আছে' });
      if (!ksPayConfigured()) return sendJson(res, 503, { error: 'KS Pay এখনও চালু হয়নি — আপাতত Nagad/Rocket/bKash দিয়ে পেমেন্ট করুন।', kspay_not_configured: true });
      const body = await readJson(req, 4096);
      const purpose = body.purpose === 'order' ? 'order' : 'add_money';
      let amount = Math.round(Number(body.amount));
      let orderId = '', customerPhone = '';
      if (purpose === 'order') {
        orderId = String(body.order_id || '').trim();
        const o = orders.filter(function (x) { return x.id === orderId && x.sub === sess.sub; })[0];
        if (!o) return sendJson(res, 404, { error: 'অর্ডার পাওয়া যায়নি' });
        if (o.status !== 'AWAITING_PAYMENT') return sendJson(res, 400, { error: 'এই অর্ডারের পেমেন্ট আর বাকি নেই' });
        amount = Math.round(Number(o.price) || 0);
        const pf = (o.fields || []).filter(function (f) { return /phone|whatsapp|mobile|নম্বর/i.test(String(f.id || '') + ' ' + String(f.label || '')) && f.value; })[0];
        if (pf) customerPhone = normPhone(pf.value) || '';
      } else if (!Number.isFinite(amount) || amount < AM_MIN || amount > AM_MAX) {
        return sendJson(res, 400, { error: 'অ্যামাউন্ট ' + AM_MIN + ' থেকে ' + AM_MAX + ' ৳-এর মধ্যে হতে হবে' });
      }
      if (!amount || amount <= 0) return sendJson(res, 400, { error: 'অ্যামাউন্ট ঠিক নেই' });
      const ref = newKsPayRef(purpose, orderId);
      let ch;
      try {
        ch = await ksPayFetch('POST', '/api/v1/payments/create', {
          amount: amount,
          order_id: ref,
          customer_name: sess.name || 'Customer',
          customer_phone: customerPhone,
          customer_email: sess.email || '',
          redirect_url: SITE_URL + (purpose === 'order' ? '/?order_pending=1#my-orders' : '/?pending=1#bfdbfe-money'),
          cancel_url: SITE_URL + (purpose === 'order' ? '/?order_cancelled=1#my-orders' : '/?cancelled=1#bfdbfe-money'),
          webhook_url: SITE_URL + '/api/kspay-webhook'
        });
      } catch (e) {
        return sendJson(res, 502, { error: 'KS Pay পেমেন্ট শুরু করা যায়নি, একটু পরে আবার চেষ্টা করুন' });
      }
      const paymentId = String((ch && ch.payment_id) || '');
      const paymentUrl = String((ch && ch.payment_url) || '');
      if (!paymentId || !paymentUrl) {
        console.log('[KS Pay] create bad-shape: ' + String((ch && (ch.message || ch.error || ch.status)) || 'no payment_url').slice(0, 200));
        return sendJson(res, 502, { error: 'KS Pay পেমেন্ট শুরু করা যায়নি, একটু পরে আবার চেষ্টা করুন' });
      }
      const rec = { invoice_id: paymentId, transaction_id: '', amount: amount, method: 'KS Pay', method_id: 'kspay',
        source: 'kspay', sender_number: '', status: 'PENDING', date: Date.now(),
        purpose: purpose, order_id: orderId, ks_order_ref: ref, customer_phone: customerPhone,
        sub: sess.sub, email: sess.email || '', name: sess.name || '' };
      payments.unshift(rec);
      if (payments.length > 1000) payments.length = 1000;
      savePayments();
      if (purpose === 'order') {
        const o = orders.filter(function (x) { return x.id === orderId; })[0];
        if (o && !o.invoice_id) { o.invoice_id = paymentId; o.updated_at = Date.now(); saveOrders(); }
      }
      return sendJson(res, 200, { ok: true, payment_url: paymentUrl, payment_id: paymentId });
    }

    // KS Pay verify polling fallback (webhook মিস হলে)
    if (req.method === 'GET' && pathname === '/api/kspay/status') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      let pid = '';
      try { pid = new URL(req.url, 'http://x').searchParams.get('payment_id') || ''; } catch (e) {}
      const rec = payments.filter(function (x) { return x.source === 'kspay' && x.invoice_id === String(pid) && x.sub === sess.sub; })[0];
      if (!rec) return sendJson(res, 404, { error: 'পেমেন্ট পাওয়া যায়নি' });
      if (rec.status === 'PENDING' && ksPayConfigured()) {
        try {
          const v = await ksPayFetch('GET', '/api/v1/payments/' + encodeURIComponent(rec.invoice_id), null);
          if (ksPayStatusOk(v)) applyKsPayPayment(rec, v);
        } catch (e) {}
      }
      const u2 = findSessionUser(sess);
      let orderStatus = '';
      if (rec.order_id) { const o = orders.filter(function (x) { return x.id === rec.order_id; })[0]; if (o) orderStatus = o.status; }
      return sendJson(res, 200, { ok: true, payment: publicPayment(rec), balance: userBalance(u2), order_status: orderStatus });
    }

    // KS Pay webhook — HMAC-SHA256 signature (raw body) verify করেই ক্রেডিট, idempotent
    if (req.method === 'POST' && pathname === '/api/kspay-webhook') {
      let raw = '';
      try { raw = await readBody(req, 64 * 1024); } catch (e) { return sendJson(res, 400, { error: 'bad body' }); }
      if (!KSPAY_WEBHOOK_SECRET) return sendJson(res, 503, { error: 'webhook not configured' });
      const sig = String(req.headers['x-kspay-signature'] || '').trim().replace(/^sha256=/i, '');
      const expect = crypto.createHmac('sha256', KSPAY_WEBHOOK_SECRET).update(raw, 'utf8').digest('hex');
      if (!sig || !safeEq(sig.toLowerCase(), expect)) return sendJson(res, 401, { error: 'invalid signature' });
      let body = null;
      try { body = JSON.parse(raw || '{}'); } catch (e) { return sendJson(res, 400, { error: 'bad json' }); }
      const pid = String((body && body.payment_id) || '');
      const ref = String((body && body.order_id) || '');
      let rec = payments.filter(function (x) {
        return x.source === 'kspay' && ((pid && x.invoice_id === pid) || (ref && x.ks_order_ref === ref));
      })[0];
      if (!rec && pid) {
        // Record হারিয়ে গেলে KS Pay verify থেকে বানিয়ে credit (webhook
        // signature আগেই verify হয়েছে, তাই নিরাপদ)।
        const ens = await ensureKsPayRec(pid);
        rec = ens.rec;
      }
      if (!rec) return sendJson(res, 404, { error: 'payment not found' });
      if (!ksPayStatusOk(body)) return sendJson(res, 200, { ok: true, ignored: true });
      const r = applyKsPayPayment(rec, body);
      if (!r.ok) return sendJson(res, 400, { error: r.error || 'apply failed' });
      return sendJson(res, 200, { ok: true, already: !!r.already });
    }

    // ===== নিজস্ব SMS অটো পেমেন্ট: কাস্টমারের TrxID claim =====
    if (req.method === 'POST' && pathname === '/api/sms-payment/claim') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      if (smsRateLimited('claim:' + sess.sub, 20, 10 * 60 * 1000)) return sendJson(res, 429, { error: 'একটু পরে আবার চেষ্টা করুন' });
      const body = await readJson(req, 4096);
      expireSmsClaims();
      const purpose = body.purpose === 'order' ? 'order' : 'add_money';
      const methodId = String(body.method_id || '').trim().toLowerCase();
      const mm = getPaymentMethods().filter(function (x) { return x.id === methodId && x.enabled && x.type === 'sms'; })[0];
      if (!mm) return sendJson(res, 400, { error: 'পেমেন্ট মাধ্যম পাওয়া যায়নি বা বন্ধ আছে' });
      if (!methodNumber(mm)) return sendJson(res, 503, { error: 'এই মাধ্যমের নম্বর এখনও সেট করা হয়নি' });
      const trxid = normTrxId(body.transaction_id);
      if (!/^[A-Z0-9]{6,24}$/.test(trxid)) return sendJson(res, 400, { error: 'সঠিক TrxID দিন' });
      const senderNumber = body.sender_number ? normPhone(body.sender_number) : '';
      if (body.sender_number && !senderNumber) return sendJson(res, 400, { error: 'সঠিক পাঠানোর নম্বর দিন (01XXXXXXXXX)' });
      let amount = Math.round(Number(body.amount));
      let orderId = '';
      if (purpose === 'order') {
        orderId = String(body.order_id || '').trim();
        const o = orders.filter(function (x) { return x.id === orderId && x.sub === sess.sub; })[0];
        if (!o) return sendJson(res, 404, { error: 'অর্ডার পাওয়া যায়নি' });
        if (o.status !== 'AWAITING_PAYMENT') return sendJson(res, 400, { error: 'এই অর্ডারের পেমেন্ট আর বাকি নেই' });
        amount = Math.round(Number(o.price) || 0);
      } else {
        if (!Number.isFinite(amount) || amount < AM_MIN || amount > AM_MAX) return sendJson(res, 400, { error: 'অ্যামাউন্ট ' + AM_MIN + ' থেকে ' + AM_MAX + ' ৳-এর মধ্যে হতে হবে' });
      }
      if (trxAlreadyCredited(trxid, null)) return sendJson(res, 400, { error: 'এই TrxID দিয়ে আগেই টাকা যোগ হয়েছে' });
      const existing = smsClaims.filter(function (c) { return c.trxid === trxid && c.status === 'PENDING'; })[0];
      if (existing) {
        if (existing.sub !== sess.sub) return sendJson(res, 400, { error: 'এই TrxID দিয়ে আগেই অনুরোধ করা হয়েছে' });
        tryMatchClaim(existing);
        return sendJson(res, 200, { ok: true, claim: publicSmsClaim(existing) });
      }
      const now = Date.now();
      const claim = {
        id: 'SMSC-' + now.toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase(),
        purpose: purpose, order_id: orderId, method_id: mm.id, method: mm.name,
        amount: amount, trxid: trxid, sender_number: senderNumber,
        status: 'PENDING', created_at: now, expires_at: now + SMS_CLAIM_TTL_MS, completed_at: 0, via: '',
        sub: sess.sub, email: sess.email || '', name: sess.name || ''
      };
      smsClaims.unshift(claim);
      if (smsClaims.length > 1000) smsClaims.length = 1000;
      saveSmsPayments();
      tryMatchClaim(claim); // SMS আগে এসে থাকলে সাথে সাথে মিলবে
      if (claim.status === 'PENDING') pushAlert('smsclaim:' + claim.id, '💰 পেমেন্ট Claim Confirm করুন',
        '৳' + amount + ' • ' + mm.name + '\nTrxID: ' + trxid,
        'নতুন পেমেন্ট আসছে। ' + amount + ' টাকা। কনফার্ম করুন।',
        'New payment received. ' + amount + ' taka. Please confirm.');
      const u2 = findSessionUser(sess);
      return sendJson(res, 200, { ok: true, claim: publicSmsClaim(claim), balance: userBalance(u2) });
    }

    if (req.method === 'GET' && pathname === '/api/sms-payment/status') {
      const sess = readUserSession(req);
      if (!sess) return sendJson(res, 401, { error: 'লগইন করুন' });
      expireSmsClaims();
      let id = '', tx = '';
      try { const u = new URL(req.url, 'http://x'); id = u.searchParams.get('id') || ''; tx = normTrxId(u.searchParams.get('transaction_id') || ''); } catch (e) {}
      const claim = smsClaims.filter(function (c) { return c.sub === sess.sub && ((id && c.id === id) || (tx && c.trxid === tx)); })[0];
      if (!claim) return sendJson(res, 404, { error: 'পেমেন্টের অনুরোধ পাওয়া যায়নি' });
      if (claim.status === 'PENDING') tryMatchClaim(claim);
      const u2 = findSessionUser(sess);
      let orderStatus = '';
      if (claim.order_id) { const o = orders.filter(function (x) { return x.id === claim.order_id; })[0]; if (o) orderStatus = o.status; }
      return sendJson(res, 200, { ok: true, claim: publicSmsClaim(claim), balance: userBalance(u2), order_status: orderStatus });
    }

    // ===== নিজস্ব SMS অটো পেমেন্ট: ফোনের app থেকে SMS আসা =====
    if (req.method === 'POST' && pathname === '/api/sms-payment') {
      const key = String(req.headers['x-fire-sms-key'] || (String(req.headers['authorization'] || '').replace(/^Bearer\s+/i, '')) || '');
      if (!FIRE_SMS_KEY || !safeEq(key, FIRE_SMS_KEY)) return sendJson(res, 401, { error: 'unauthorized' });
      if (smsRateLimited('sms:' + clientIp(req), 120, 60 * 1000)) return sendJson(res, 429, { error: 'rate limited' });
      const body = await readJson(req, 8192);
      if (body.ping) return sendJson(res, 200, { ok: true, pong: true, at: Date.now() });
      const parsed = parseMoneySms(body.sender || body.address || '', body.text || body.body || '');
      if (!parsed) return sendJson(res, 200, { ok: true, ignored: true });
      expireSmsClaims();
      let rec = smsInbox.filter(function (x) { return x.trxid === parsed.trxid && x.provider === parsed.provider; })[0];
      if (!rec) {
        const recv = Number(body.received_at) || Date.now();
        rec = {
          id: 'SMS-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase(),
          provider: parsed.provider, sender_id: String(body.sender || body.address || '').slice(0, 40),
          amount: parsed.amount, trxid: parsed.trxid, sender_number: parsed.sender_number,
          text: parsed.text, received_at: Math.min(recv, Date.now() + 5 * 60 * 1000), arrived_at: Date.now(),
          status: 'UNMATCHED', matched_claim_id: '', matched_at: 0
        };
        smsInbox.unshift(rec);
        if (smsInbox.length > 1000) smsInbox.length = 1000;
        saveSmsPayments();
      }
      let matched = rec.status === 'MATCHED';
      if (!matched) {
        const claim = smsClaims.filter(function (c) { return c.status === 'PENDING' && c.trxid === rec.trxid; })[0];
        if (claim) matched = tryMatchClaim(claim);
      }
      return sendJson(res, 200, { ok: true, matched: matched, trxid: rec.trxid });
    }

    if (req.method === 'POST' && pathname === '/api/webhook/uddoktapay') {
      const key = String(req.headers['rt-uddoktapay-api-key'] || '');
      if (!UDDOKTAPAY_API_KEY || !safeEq(key, UDDOKTAPAY_API_KEY)) return sendJson(res, 401, { error: 'unauthorized' });
      let body;
      try { body = await readJson(req, 64 * 1024); } catch (e) { return sendJson(res, 200, { ok: true }); }
      const inv = String((body && body.invoice_id) || '');
      if (!inv) return sendJson(res, 200, { ok: true });
      const p = payments.filter(function (x) { return x.invoice_id === inv; })[0];
      const ordPaid = orders.filter(function (x) { return x.invoice_id === inv && (x.status === 'PROCESSING' || x.status === 'COMPLETED'); })[0];
      if (ordPaid) return sendJson(res, 200, { ok: true });
      // invoice_id শুধু পেমেন্টের পর জানা যায়, তাই create-র সময় কোনো PENDING রেকর্ড থাকে না।
      // মিলে যাওয়া রেকর্ড না থাকলেও verify করে ক্রেডিট করতে হবে (creditPayment রেকর্ড বানিয়ে নেয়);
      // শুধু আগেই COMPLETED হয়ে থাকলে আর কিছু করার নেই।
      if (p && p.status === 'COMPLETED') return sendJson(res, 200, { ok: true });
      try {
        const v = await uddoktaVerify(inv);
        if (v && v.status === 'COMPLETED') creditPayment(v, null);
      } catch (e) {
        logUddoktaError('webhook-verify', 'error', (e && e.message) || e);
      }
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && pathname === '/api/auth/signup') {
      const body = await readJson(req, 4096);
      const username = String(body.username || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!/^[a-zA-Z0-9_.\-]{3,20}$/.test(username)) return sendJson(res, 400, { error: 'ইউজারনেম ৩-২০ অক্ষরের হতে হবে (অক্ষর, সংখ্যা, _ . -)' });
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return sendJson(res, 400, { error: 'সঠিক ইমেইল দিন' });
      if (password.length < 6) return sendJson(res, 400, { error: 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে' });
      const emailMatches = users.filter(function (x) { return (x.email || '').toLowerCase() === email; });
      // শুধু অস্থায়ী stub record থাকলে (account হারিয়ে credit-এর জন্য তৈরি)
      // signup-এ সেটাই আসল account হয়ে balance ধরে রাখবে, আটকে যাবে না।
      const stubOnly = emailMatches.length && !emailMatches.some(function (x) { return x.passHash || (x.sub && x.sub.indexOf('pw:') !== 0); });
      if (emailMatches.length && !stubOnly) return sendJson(res, 400, { error: 'এই ইমেইল দিয়ে অ্যাকাউন্ট already আছে। লগইন করুন।' });
      if (users.some(function (x) { return (x.username || '').toLowerCase() === username.toLowerCase() && x.passHash; })) return sendJson(res, 400, { error: 'এই ইউজারনেমটি নেওয়া হয়ে গেছে। অন্য একটা দিন।' });
      const salt = newSalt();
      let u;
      if (stubOnly) {
        u = canonicalOf(emailMatches);
        u.sub = 'pw:' + username.toLowerCase(); u.username = username; u.name = u.name || username;
        u.passHash = hashPassword(password, salt); u.salt = salt; u.method = 'password';
        u.lastSeen = Date.now(); u.logins = (u.logins || 0) + 1; delete u.mergedInto;
        mergeDuplicateUsers();
      } else {
        u = { sub: 'pw:' + username.toLowerCase(), username: username, email: email, name: username, picture: '', passHash: hashPassword(password, salt), salt: salt, method: 'password', firstSeen: Date.now(), lastSeen: Date.now(), logins: 1, balance: 0 };
      }
      if (!stubOnly) users.unshift(u);
      if (users.length > 500) users.length = 500;
      saveUsersLocal();
      saveUsersRemote();
      const s = makeUserSession({ sub: u.sub, name: u.name, email: u.email, picture: '' }, SESSION_MS);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Set-Cookie': userCookie(req, s.sess, s.maxAge) });
      return res.end(JSON.stringify({ ok: true, user: { name: u.name, email: u.email, picture: '' } }));
    }

    if (req.method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJson(req, 4096);
      const login = String(body.login || '').trim().toLowerCase();
      const password = String(body.password || '');
      // একই email-এ stub/duplicate থাকলেও password-ওয়ালা আসল account-টাই নাও
      const u = users.filter(function (x) { return (x.email || '').toLowerCase() === login || (x.username || '').toLowerCase() === login; })
        .sort(function (a, b) { return userScore(b) - userScore(a); })[0];
      let ok = false;
      if (u && u.passHash && u.salt) {
        try { ok = safeEq(hashPassword(password, u.salt), u.passHash); } catch (e) { ok = false; }
      }
      if (!u || !ok) return sendJson(res, 401, { error: 'ইউজারনেম/ইমেইল বা পাসওয়ার্ড ঠিক নেই' });
      u.lastSeen = Date.now();
      u.logins = (u.logins || 0) + 1;
      saveUsersLocal();
      saveUsersRemote();
      const s = makeUserSession({ sub: u.sub, name: u.name, email: u.email, picture: u.picture || '' }, SESSION_MS);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Set-Cookie': userCookie(req, s.sess, s.maxAge) });
      return res.end(JSON.stringify({ ok: true, user: { name: u.name, email: u.email, picture: u.picture || '' } }));
    }

    if (req.method === 'POST' && pathname === '/api/support-report') {
      const body = await readJson(req, 8192);
      const problem = String(body.problem || '').trim().slice(0, 1000);
      if (problem.length < 3) return sendJson(res, 400, { error: 'সমস্যাটা লিখুন' });
      const sess = readUserSession(req);
      const now = Date.now();
      const recent = supportReports.filter(function (r) { return now - r.at < 60000 && ((sess && r.email && r.email === sess.email) || r.problem === problem); }).length;
      if (recent >= 3) return sendJson(res, 429, { error: 'একটু পরে আবার চেষ্টা করুন' });
      const report = {
        id: 'SUP-' + now.toString(36).toUpperCase() + Math.floor(Math.random() * 900 + 100),
        at: now, status: 'OPEN',
        name: sess ? (sess.name || '') : String(body.name || '').trim().slice(0, 80),
        email: sess ? (sess.email || '') : '',
        problem: problem,
        category: String(body.category || '').trim().slice(0, 40),
        page: String(body.page || '').trim().slice(0, 120)
      };
      supportReports.unshift(report);
      if (supportReports.length > 500) supportReports.length = 500;
      saveSupportReports();
      return sendJson(res, 200, { ok: true, id: report.id });
    }

    if (!pathname.startsWith('/api/admin/')) return sendJson(res, 404, { error: 'Not found' });
    if (!isAuthed(req)) return sendJson(res, 401, { error: 'লগইন করুন' });

    if (req.method === 'POST' && pathname === '/api/admin/push-token') {
      const body = await readJson(req, 8192);
      const ok = registerPushToken(body && body.token);
      return sendJson(res, ok ? 200 : 400, { ok: ok, push_configured: !!fcmAccount(), devices: pushTokens.length });
    }

    if (req.method === 'GET' && pathname === '/api/admin/config') {
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'GET' && pathname === '/api/admin/users') {
      mergeDuplicateUsers();
      return sendJson(res, 200, { users: users.map(function (u) { return { name: u.name, email: u.email, username: u.username || '', picture: u.picture, firstSeen: u.firstSeen, lastSeen: u.lastSeen, logins: u.logins, balance: userBalance(u), kind: u.passHash ? 'password' : (u.sub ? 'google' : 'stub'), merged: !!u.mergedInto }; }) });
    }

    // আটকানো balance অন্য account record-এ সরানো (Google account-এর টাকা
    // username account-এ আনা ইত্যাদি)। একবার সরালে source 0, double হয় না।
    if (req.method === 'POST' && pathname === '/api/admin/users/merge') {
      const body = await readJson(req, 4096);
      const fromEmail = String(body.from_email || '').trim().toLowerCase();
      const toEmail = String(body.to_email || '').trim().toLowerCase();
      if (!fromEmail || !toEmail) return sendJson(res, 400, { error: 'দুইটা email-ই দিন' });
      mergeDuplicateUsers();
      const from = canonicalOf(users.filter(function (x) { return (x.email || '').toLowerCase() === fromEmail; }));
      const to = canonicalOf(users.filter(function (x) { return (x.email || '').toLowerCase() === toEmail; }));
      if (!from) return sendJson(res, 404, { error: 'যেখান থেকে টাকা আনবেন সেই account পাওয়া যায়নি' });
      if (!to) return sendJson(res, 404, { error: 'যে account-এ টাকা যাবে সেটা পাওয়া যায়নি' });
      if (from === to) return sendJson(res, 400, { error: 'একই account — সরানোর কিছু নেই' });
      const bal = userBalance(from);
      if (bal <= 0) return sendJson(res, 400, { error: 'ওই account-এ সরানোর মতো balance নেই' });
      to.balance = Math.round((userBalance(to) + bal) * 100) / 100;
      from.balance = 0; from.mergedInto = to.sub || to.email || ''; from.mergedAt = Date.now();
      saveUsersLocal(); saveUsersRemote(); scheduleBlobPush(300);
      return sendJson(res, 200, { ok: true, moved: bal, balance: to.balance });
    }

    // COMPLETED payment-এর টাকা wallet-এ না পৌঁছালে (restart-এ balance
    // হারানো ইত্যাদি) admin নিশ্চিত করে একবারই আবার credit। Marker থাকলে
    // দ্বিতীয়বার হয় না।
    if (req.method === 'POST' && pathname === '/api/admin/payments/recredit') {
      const body = await readJson(req, 4096);
      if (!body || body.confirm !== true) return sendJson(res, 400, { error: 'নিশ্চিত করে আবার credit করুন' });
      const inv = String(body.invoice_id || '');
      const p = payments.filter(function (x) { return x.invoice_id === inv; })[0];
      if (!p) return sendJson(res, 404, { error: 'পেমেন্ট পাওয়া যায়নি — Approve চাপলে KS Pay থেকে আবার তৈরি হয়ে credit হবে' });
      if (p.status !== 'COMPLETED') return sendJson(res, 400, { error: 'পেমেন্ট completed না — আগে Approve করুন' });
      if (p.recredited_at) return sendJson(res, 400, { error: 'এই পেমেন্ট আগেই আবার credit করা হয়েছে' });
      const u = findUserBySub(p.sub) || findUserByEmail(p.email);
      if (!u) return sendJson(res, 400, { error: 'ইউজার account পাওয়া যায়নি' });
      u.balance = Math.round((userBalance(u) + (Number(p.amount) || 0)) * 100) / 100;
      p.recredited_at = Date.now(); p.credited_to = u.sub || u.email || '';
      saveUsersLocal(); saveUsersRemote(); savePayments(); scheduleBlobPush(300);
      return sendJson(res, 200, { ok: true, credited: Number(p.amount) || 0, balance: u.balance });
    }

    if (req.method === 'GET' && pathname === '/api/admin/payments') {
      const all = payments.slice().sort(function (a, b) { return b.date - a.date; }).map(publicPayment);
      return sendJson(res, 200, { payments: all });
    }

    if (req.method === 'GET' && pathname === '/api/admin/fft-sync-status') {
      await fftEnsureSync();
      return sendJson(res, 200, { sync: fftSyncStatusView() });
    }

    if (req.method === 'GET' && pathname === '/api/admin/orders') {
      const all = orders.slice().sort(function (a, b) { return b.created_at - a.created_at; })
        .map(function (o) { return publicOrder(o, true); });
      return sendJson(res, 200, { orders: all });
    }

    if (req.method === 'GET' && pathname === '/api/admin/support-reports') {
      return sendJson(res, 200, { reports: supportReports.slice().sort(function (a, b) { return b.at - a.at; }) });
    }

    if (req.method === 'POST' && pathname === '/api/admin/support-reports/resolve') {
      const body = await readJson(req, 4096);
      const r = supportReports.filter(function (x) { return x.id === String(body.id || ''); })[0];
      if (!r) return sendJson(res, 404, { error: 'Report পাওয়া যায়নি' });
      r.status = r.status === 'RESOLVED' ? 'OPEN' : 'RESOLVED';
      r.resolved_at = r.status === 'RESOLVED' ? Date.now() : null;
      saveSupportReports();
      return sendJson(res, 200, { ok: true, report: r });
    }

    if (req.method === 'POST' && pathname === '/api/admin/orders/status') {
      const body = await readJson(req, 4096);
      const o = orders.filter(function (x) { return x.id === String(body.id || ''); })[0];
      if (!o) return sendJson(res, 404, { error: 'অর্ডার পাওয়া যায়নি' });
      const want = String(body.status || '').toUpperCase();
      const target = want === 'COMPLETED' || want === 'COMPLETE' ? 'COMPLETED'
        : want === 'REJECTED' || want === 'REJECT' || want === 'CANCELLED' ? 'REJECTED' : null;
      if (!target) return sendJson(res, 400, { error: 'স্ট্যাটাস ঠিক নেই' });
      if (o.status === target) return sendJson(res, 200, { ok: true, already: true, order: publicOrder(o, true) });
      if (o.status === 'COMPLETED') return sendJson(res, 400, { error: 'এই অর্ডারটি আগেই সম্পন্ন হয়েছে' });
      if (o.status === 'REJECTED') return sendJson(res, 400, { error: 'এই অর্ডারটি আগেই বাতিল হয়েছে' });
      if (target === 'COMPLETED' && o.status === 'AWAITING_PAYMENT') {
        return sendJson(res, 400, { error: 'এই অর্ডারের পেমেন্ট এখনো হয়নি' });
      }
      let note = '';
      if (target === 'REJECTED' && o.pay_method === 'Wallet Pay' && o.status === 'PROCESSING' && !o.refunded) {
        const u = findUserBySub(o.sub) || findUserByEmail(o.email);
        if (u) {
          u.balance = Math.round((userBalance(u) + (Number(o.price) || 0)) * 100) / 100;
          saveUsersLocal();
          saveUsersRemote();
          o.refunded = true;
          note = 'ওয়ালেটে ৳' + o.price + ' ফেরত দেওয়া হয়েছে';
        }
      } else if (target === 'REJECTED' && o.pay_method === 'Instant Pay' && o.status === 'PROCESSING') {
        note = 'Instant Pay-এর টাকা অটো ফেরত যায় না — কাস্টমারকে ম্যানুয়ালি ফেরত দিতে হবে';
      }
      o.status = target;
      o.history = (Array.isArray(o.history) ? o.history : []).concat([{ status: target.toLowerCase(), at: Date.now() }]);
      o.updated_at = Date.now();
      if (target === 'COMPLETED') o.completed_at = Date.now();
      saveOrders();
      return sendJson(res, 200, { ok: true, order: publicOrder(o, true), note: note });
    }


    if (req.method === 'GET' && pathname === '/api/admin/sms-payments') {
      expireSmsClaims();
      return sendJson(res, 200, {
        sms_key_configured: !!FIRE_SMS_KEY,
        claims: smsClaims.slice().sort(function (a, b) { return b.created_at - a.created_at; }).map(publicSmsClaim),
        sms: smsInbox.slice().sort(function (a, b) { return (b.received_at || 0) - (a.received_at || 0); }).map(function (x) {
          return { id: x.id, provider: x.provider, sender_id: x.sender_id || '', amount: x.amount, trxid: x.trxid, sender_number: x.sender_number || '', text: x.text || '', received_at: x.received_at || 0, status: x.status, matched_claim_id: x.matched_claim_id || '' };
        })
      });
    }

    if (req.method === 'POST' && (pathname === '/api/admin/sms-payments/approve' || pathname === '/api/admin/sms-payments/reject')) {
      const body = await readJson(req, 4096);
      expireSmsClaims();
      const claim = smsClaims.filter(function (c) { return c.id === String(body.id || ''); })[0];
      if (!claim) return sendJson(res, 404, { error: 'Claim পাওয়া যায়নি' });
      if (pathname.endsWith('/reject')) {
        if (claim.status === 'COMPLETED') return sendJson(res, 400, { error: 'এই পেমেন্ট আগেই সম্পন্ন হয়েছে' });
        claim.status = 'REJECTED'; saveSmsPayments();
        return sendJson(res, 200, { ok: true, claim: publicSmsClaim(claim) });
      }
      if (claim.status === 'COMPLETED') return sendJson(res, 200, { ok: true, already: true, claim: publicSmsClaim(claim) });
      if (claim.status === 'EXPIRED') claim.status = 'PENDING'; // অ্যাডমিন চাইলে মেয়াদ শেষ claim-ও approve করতে পারবেন
      const r = applySmsClaim(claim, 'manual');
      if (!r.ok) return sendJson(res, 400, { error: r.error || 'Approve করা যায়নি' });
      const rec = smsInbox.filter(function (x) { return x.trxid === claim.trxid && x.status !== 'MATCHED'; })[0];
      if (rec) { rec.status = 'MATCHED'; rec.matched_claim_id = claim.id; rec.matched_at = Date.now(); saveSmsPayments(); }
      return sendJson(res, 200, { ok: true, claim: publicSmsClaim(claim) });
    }

    if (req.method === 'GET' && pathname === '/api/admin/payment-methods') {
      return sendJson(res, 200, { methods: getPaymentMethods().map(withMethodDisplay), eps_configured: epsConfigured(), eps_sandbox: EPS_SANDBOX, kspay_configured: ksPayConfigured(), kspay_webhook_configured: !!KSPAY_WEBHOOK_SECRET, kspay_base_url: KSPAY_BASE_URL });
    }

    if (req.method === 'POST' && pathname === '/api/admin/payment-methods') {
      const body = await readJson(req, 64 * 1024);
      const action = body.action;
      let list = getPaymentMethods().map(function (m) { return Object.assign({}, m); });
      if (action === 'add') {
        if (list.length >= MAX_PAYMENT_METHODS) return sendJson(res, 400, { error: 'সর্বোচ্চ ' + MAX_PAYMENT_METHODS + 'টি মাধ্যম রাখা যাবে' });
        const c = cleanPaymentMethod(body.method || {});
        c.id = slugMethodId(c.name, list.map(function (x) { return x.id; }));
        list.push(c);
      } else if (action === 'update') {
        const id = String(body.id || '');
        const cur = list.filter(function (x) { return x.id === id; })[0];
        if (!cur) return sendJson(res, 400, { error: 'মাধ্যম পাওয়া যায়নি' });
        const patch = (body.patch && typeof body.patch === 'object') ? body.patch : {};
        list[list.indexOf(cur)] = cleanPaymentMethod(Object.assign({}, cur, patch, { id: cur.id }));
      } else if (action === 'delete') {
        const id = String(body.id || '');
        if (id === 'eps') return sendJson(res, 400, { error: 'EPS মুছা যাবে না — দরকার না হলে বন্ধ করে রাখুন' });
        if (id === 'kspay') return sendJson(res, 400, { error: 'KS Pay মুছা যাবে না — দরকার না হলে বন্ধ করে রাখুন' });
        if (!list.some(function (x) { return x.id === id; })) return sendJson(res, 400, { error: 'মাধ্যম পাওয়া যায়নি' });
        list = list.filter(function (x) { return x.id !== id; });
      } else {
        return sendJson(res, 400, { error: 'ভুল কাজ' });
      }
      await commit(Object.assign({}, config, { paymentMethods: list }), 'Update payment methods', [], []);
      return sendJson(res, 200, { methods: list.map(withMethodDisplay), eps_configured: epsConfigured(), eps_sandbox: EPS_SANDBOX, kspay_configured: ksPayConfigured(), kspay_webhook_configured: !!KSPAY_WEBHOOK_SECRET, kspay_base_url: KSPAY_BASE_URL });
    }

    if (req.method === 'POST' && pathname === '/api/admin/payments/approve') {
      const body = await readJson(req, 4096);
      const inv = String(body.invoice_id || '');
      let p = payments.filter(function (x) { return x.invoice_id === inv; })[0];
      // KS Pay পেমেন্ট: webhook (auto) মিস হলেও admin/app Confirm-এ KS Pay থেকে
      // verify করে সরাসরি credit। applyKsPayPayment idempotent, তাই webhook আর
      // Confirm দুইটাই হলেও একবারই credit হবে (double credit হবে না)।
      // Record হারিয়ে গেলে ensureKsPayRec KS Pay verify থেকে আবার বানায়।
      if (!p || p.source === 'kspay') {
        if (p && p.status === 'COMPLETED') {
          const u0 = findUserBySub(p.sub) || findUserByEmail(p.email);
          return sendJson(res, 200, { ok: true, already: true, payment: publicPayment(p), balance: userBalance(u0) });
        }
        const ens = await ensureKsPayRec(inv);
        if (!ens.rec) return sendJson(res, ens.code || 404, { error: ens.error || 'পেমেন্ট পাওয়া যায়নি' });
        p = ens.rec;
        let v = ens.v;
        if (!v) {
          try { v = await ksPayFetch('GET', '/api/v1/payments/' + encodeURIComponent(p.invoice_id), null); }
          catch (e) { return sendJson(res, 502, { error: 'KS Pay থেকে verify করা যায়নি, আবার চেষ্টা করুন' }); }
        }
        if (!ksPayStatusOk(v)) return sendJson(res, 400, { error: 'KS Pay-তে এই পেমেন্ট এখনো completed না — আগে KS Pay-তে Approve করুন' });
        const r = applyKsPayPayment(p, v);
        if (!r.ok) return sendJson(res, 400, { error: r.error || 'Credit করা যায়নি' });
        return sendJson(res, 200, { ok: true, already: !!r.already, credited: r.credited || 0,
          balance: (r.balance !== undefined ? r.balance : null), payment: publicPayment(p) });
      }
      if ((p.source || 'uddoktapay') !== 'manual') return sendJson(res, 400, { error: 'শুধু ম্যানুয়াল পেমেন্ট approve করা যায়' });
      if (p.status !== 'PENDING') return sendJson(res, 400, { error: 'এই পেমেন্টটি আগেই ' + (p.status === 'COMPLETED' ? 'সম্পন্ন' : 'বাতিল') + ' হয়েছে' });
      if (p.transaction_id && payments.some(function (x) { return x !== p && x.status === 'COMPLETED' && String(x.transaction_id || '') === p.transaction_id; })) return sendJson(res, 400, { error: 'এই Transaction ID দিয়ে আগেই টাকা যোগ হয়েছে' });
      const u = findUserBySub(p.sub) || findUserByEmail(p.email);
      if (!u) return sendJson(res, 400, { error: 'ইউজার পাওয়া যায়নি' });
      u.balance = Math.round((userBalance(u) + (Number(p.amount) || 0)) * 100) / 100;
      saveUsersLocal();
      saveUsersRemote();
      p.status = 'COMPLETED';
      savePayments();
      return sendJson(res, 200, { ok: true, payment: publicPayment(p) });
    }

    if (req.method === 'POST' && pathname === '/api/admin/payments/reject') {
      const body = await readJson(req, 4096);
      const inv = String(body.invoice_id || '');
      const p = payments.filter(function (x) { return x.invoice_id === inv; })[0];
      if (!p) return sendJson(res, 404, { error: 'পেমেন্ট পাওয়া যায়নি' });
      if ((p.source || 'uddoktapay') !== 'manual') return sendJson(res, 400, { error: 'শুধু ম্যানুয়াল পেমেন্ট reject করা যায়' });
      if (p.status !== 'PENDING') return sendJson(res, 400, { error: 'এই পেমেন্টটি আগেই ' + (p.status === 'COMPLETED' ? 'সম্পন্ন' : 'বাতিল') + ' হয়েছে' });
      p.status = 'REJECTED';
      savePayments();
      return sendJson(res, 200, { ok: true, payment: publicPayment(p) });
    }

    if (req.method === 'POST' && pathname === '/api/admin/packages') {
      const body = await readJson(req, 128 * 1024);
      const cur = Object.assign({}, (config.prod || {}).ff, { packages: body.packages });
      const prod = Object.assign({}, config.prod, { ff: sanitizeProd(cur) });
      await commit(Object.assign({}, config, { prod: prod }), 'Update FF Like packages', [], []);
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/product') {
      const body = await readJson(req, 128 * 1024);
      const p = PRODUCTS.filter(function (x) { return x.key === body.key; })[0];
      if (!p) return sendJson(res, 400, { error: 'প্রোডাক্ট পাওয়া যায়নি' });
      const patch = (body.patch && typeof body.patch === 'object') ? body.patch : {};
      const cur = Object.assign({}, (config.prod || {})[p.key]);
      ['name', 'title', 'pill', 'packages', 'rules', 'hidden'].forEach(function (f) {
        if (!(f in patch)) return;
        if (patch[f] === null || patch[f] === '') delete cur[f]; else cur[f] = patch[f];
      });
      const clean = sanitizeProd(cur);
      const prod = Object.assign({}, config.prod);
      if (Object.keys(clean).length) prod[p.key] = clean; else delete prod[p.key];
      await commit(Object.assign({}, config, { prod: Object.keys(prod).length ? prod : null }), 'Update product ' + p.key, [], []);
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/texts') {
      const body = await readJson(req, 32 * 1024);
      const T = Object.assign({}, config.texts);
      Object.keys(body.texts || {}).forEach(function (id) {
        const t = TEXTS.filter(function (x) { return x.id === id; })[0];
        if (!t) throw new Error('ভুল ফিল্ড');
        let v = String(body.texts[id] == null ? '' : body.texts[id]).trim().slice(0, t.max);
        if (t.url) v = cleanUrl(v);
        if (v) T[id] = v; else delete T[id];
      });
      await commit(Object.assign({}, config, { texts: Object.keys(T).length ? T : null }), 'Update texts', [], []);
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/upload') {
      const body = await readJson(req, Math.ceil(MAX_UPLOAD_BYTES * 1.4) + 1024);
      if (IMG_KEYS.indexOf(body.kind) === -1) return sendJson(res, 400, { error: 'ভুল ধরন' });
      const kind = IMAGES[body.kind];
      const m = /^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(body.dataUrl || ''));
      if (!m) return sendJson(res, 400, { error: 'শুধু PNG, JPG বা WEBP ছবি দিন' });
      const buf = Buffer.from(m[2], 'base64');
      if (buf.length > MAX_UPLOAD_BYTES) return sendJson(res, 413, { error: 'ছবি ৩MB এর বেশি বড়' });
      const ext = detectImage(buf);
      if (!ext) return sendJson(res, 400, { error: 'ছবিটা ঠিক নেই' });
      const fname = kind.prefix + '-' + Date.now() + '.' + ext;
      const old = imgGet(config, body.kind);
      const next = Object.assign({}, config);
      imgSet(next, body.kind, fname);
      await commit(next, 'Update ' + kind.prefix, [{ name: fname, buf: buf }], old ? [old] : []);
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/quick') {
      const body = await readJson(req, 8 * 1024);
      const next = Object.assign({}, config, { quick: sanitizeQuick(body.items) });
      await commit(next, 'Update quick buttons', [], []);
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/banner') {
      const body = await readJson(req, Math.ceil(MAX_UPLOAD_BYTES * 1.4) + 1024);
      const act = body.action;
      const list = bannerList().slice();
      const add = [], del = [];
      const idx = Number(body.index);
      const readImg = function () {
        const m = /^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(body.dataUrl || ''));
        if (!m) throw new Error('শুধু PNG, JPG বা WEBP ছবি দিন');
        const buf = Buffer.from(m[2], 'base64');
        if (buf.length > MAX_UPLOAD_BYTES) throw new Error('ছবি ৩MB এর বেশি বড়');
        const ext = detectImage(buf);
        if (!ext) throw new Error('ছবিটা ঠিক নেই');
        return { name: 'banner-' + Date.now() + '-' + Math.floor(Math.random() * 10000) + '.' + ext, buf: buf };
      };
      const okIdx = function (i) { return Number.isInteger(i) && i >= 0 && i < list.length; };
      if (act === 'add') {
        if (list.length >= MAX_BANNERS) throw new Error('সর্বোচ্চ ' + MAX_BANNERS + 'টি ব্যানার রাখা যাবে');
        const f = readImg(); add.push(f); list.push(f.name);
      } else if (act === 'replace') {
        if (!okIdx(idx)) throw new Error('ব্যানার পাওয়া যায়নি');
        const f = readImg(); add.push(f);
        const old = list[idx]; list[idx] = f.name;
        if (isUploaded(old)) del.push(old);
      } else if (act === 'delete') {
        if (list.length <= 1) throw new Error('কমপক্ষে ১টি ব্যানার রাখতে হবে');
        if (!okIdx(idx)) throw new Error('ব্যানার পাওয়া যায়নি');
        const old = list.splice(idx, 1)[0];
        if (isUploaded(old)) del.push(old);
      } else if (act === 'move') {
        const to = idx + (body.dir === 'up' ? -1 : 1);
        if (!okIdx(idx) || to < 0 || to >= list.length) throw new Error('সরানো যাচ্ছে না');
        const t = list[idx]; list[idx] = list[to]; list[to] = t;
      } else {
        throw new Error('ভুল কাজ');
      }
      const next = Object.assign({}, config, { banners: list });
      await commit(next, 'Update banners', add, del);
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/reset') {
      const body = await readJson(req, 4096);
      const next = Object.assign({}, config);
      let del = [];
      if (body.kind === 'packages' || body.kind === 'product') {
        const key = body.kind === 'packages' ? 'ff' : body.key;
        const prod = Object.assign({}, config.prod);
        if (body.kind === 'packages') { const c = Object.assign({}, prod.ff); delete c.packages; if (Object.keys(c).length) prod.ff = c; else delete prod.ff; }
        else delete prod[key];
        next.prod = Object.keys(prod).length ? prod : null;
      } else if (body.kind === 'text') {
        const T = Object.assign({}, config.texts); delete T[body.id];
        next.texts = Object.keys(T).length ? T : null;
      } else if (body.kind === 'quick') {
        next.quick = null;
      } else if (body.kind === 'banners') {
        del = (config.banners || []).filter(isUploaded);
        next.banners = null;
      } else {
        if (IMG_KEYS.indexOf(body.kind) === -1) return sendJson(res, 400, { error: 'ভুল ধরন' });
        const old = imgGet(config, body.kind);
        if (old) del = [old];
        imgSet(next, body.kind, null);
      }
      await commit(next, 'Reset ' + String(body.kind), [], del);
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/resync') {
      ready = initStorage();
      await ready;
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/storage/recover') {
      const body = await readJson(req, 4096);
      if (!body || body.confirm !== true) return sendJson(res, 400, { error: 'নিশ্চিত করে Recover চাপুন' });
      await recoverBlob();
      return sendJson(res, 200, currentView());
    }

    if (req.method === 'POST' && pathname === '/api/admin/storage/restore-wallet') {
      const body = await readJson(req, 4096);
      if (!body || body.confirm !== true) return sendJson(res, 400, { error: 'নিশ্চিত করে চাপুন' });
      const summary = await restoreWalletData();
      return sendJson(res, 200, Object.assign(currentView(), { restore: summary }));
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (e) {
    if (e && e.message === 'too_large') return sendJson(res, 413, { error: 'ডাটা অনেক বড়' });
    if (e && e.message === 'bad_json') return sendJson(res, 400, { error: 'ভুল ডাটা' });
    return sendJson(res, 400, { error: (e && e.message) || 'কিছু একটা সমস্যা হয়েছে' });
  }
}

const server = http.createServer((req, res) => {
  ready.then(function () { handle(req, res); }).catch(function () {
    try { res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('500 Internal Server Error'); } catch (e) {}
  });
});

async function handleGoogleCallback(req, res) {
  try {
    const u = new URL(req.url, 'http://x');
    const code = u.searchParams.get('code');
    if (u.searchParams.get('error') || !code) { res.writeHead(302, { Location: '/#login' }); return res.end(); }
    if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) { res.writeHead(302, { Location: '/#login' }); return res.end(); }
    const tok = await httpsPostForm('https://oauth2.googleapis.com/token', { code: code, client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET, redirect_uri: googleRedirectUri(req), grant_type: 'authorization_code' });
    if (!tok || !tok.id_token) { res.writeHead(302, { Location: '/#login' }); return res.end(); }
    const info = await httpsGetJson('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(tok.id_token));
    if (!info || info.aud !== GOOGLE_CLIENT_ID || !info.sub || (info.exp && Number(info.exp) * 1000 < Date.now())) { res.writeHead(302, { Location: '/#login' }); return res.end(); }
    recordUser(info);
    const s = makeUserSession({ sub: info.sub, name: info.name, email: info.email, picture: info.picture });
    res.writeHead(302, { Location: '/#account', 'Set-Cookie': userCookie(req, s.sess, s.maxAge) });
    return res.end();
  } catch (e) {
    res.writeHead(302, { Location: '/#login' });
    return res.end();
  }
}

async function handleAddMoneyReturn(req, res, isSuccess) {
  function go(q) {
    res.writeHead(302, { Location: '/?' + q + '#99d7ee-money' });
    res.end();
  }
  if (!isSuccess) return go('cancelled=1');
  let inv = '';
  try { inv = new URL(req.url, 'http://x').searchParams.get('invoice_id') || ''; } catch (e) {}
  if (!inv || !UDDOKTAPAY_API_KEY) return go('error=1');
  try {
    const v = await uddoktaVerify(inv);
    if (v && v.status === 'COMPLETED') { creditPayment(v, readUserSession(req)); return go('paid=1'); }
    if (v && v.status === 'PENDING') return go('pending=1');
    return go('error=1');
  } catch (e) {
    return go('error=1');
  }
}

async function handleOrderReturn(req, res, isSuccess) {
  function go(q) {
    res.writeHead(302, { Location: '/?' + q + '#my-orders' });
    res.end();
  }
  if (!isSuccess) return go('order_cancelled=1');
  let inv = '';
  try { inv = new URL(req.url, 'http://x').searchParams.get('invoice_id') || ''; } catch (e) {}
  if (!inv || !UDDOKTAPAY_API_KEY) return go('order_error=1');
  try {
    const v = await uddoktaVerify(inv);
    if (v && v.status === 'COMPLETED') {
      const o = markOrderPaid(v, readUserSession(req), true);
      return go(o ? 'order_paid=1' : 'order_error=1');
    }
    if (v && v.status === 'PENDING') return go('order_pending=1');
    return go('order_error=1');
  } catch (e) {
    return go('order_error=1');
  }
}


async function handleEpsReturn(req, res, kind) {
  let mtid = '', epsTx = '';
  try {
    const u = new URL(req.url, 'http://x');
    mtid = u.searchParams.get('mtid') || u.searchParams.get('merchantTransactionId') || u.searchParams.get('MerchantTransactionId') || '';
    epsTx = u.searchParams.get('EPSTransactionId') || u.searchParams.get('EpsTransactionId') || '';
  } catch (e) {}
  if (req.method === 'POST') {
    try {
      const txt = await readBody(req, 64 * 1024);
      let b = {};
      try { b = JSON.parse(txt || '{}'); } catch (e) { b = Object.fromEntries(new URLSearchParams(txt)); }
      mtid = mtid || String(b.mtid || b.merchantTransactionId || b.MerchantTransactionId || '');
      epsTx = epsTx || String(b.EPSTransactionId || b.EpsTransactionId || '');
    } catch (e) {}
  }
  const rec = payments.filter(function (x) { return x.source === 'eps' && x.invoice_id === String(mtid); })[0] || null;
  const isOrder = !!(rec && rec.purpose === 'order');
  function go(q) {
    res.writeHead(302, { Location: '/?' + q + (isOrder ? '#my-orders' : '#bfdbfe-money') });
    res.end();
  }
  if (!rec) return go(isOrder ? 'order_error=1' : 'error=1');
  if (kind !== 'success') {
    if (rec.status === 'PENDING') { rec.status = kind === 'cancel' ? 'CANCELLED' : 'FAILED'; savePayments(); }
    return go(isOrder ? 'order_cancelled=1' : 'cancelled=1');
  }
  if (rec.status === 'COMPLETED') return go(isOrder ? 'order_paid=1' : 'paid=1');
  if (!epsConfigured()) return go(isOrder ? 'order_error=1' : 'error=1');
  try {
    const v = await epsVerify(rec.invoice_id);
    if (!epsStatusOk(v)) return go(isOrder ? 'order_pending=1' : 'pending=1');
    if (epsTx && !(v.EpsTransactionId || v.EPSTransactionId)) v.EpsTransactionId = epsTx;
    const r = applyEpsPayment(rec, v);
    if (r.ok) return go(isOrder ? 'order_paid=1' : 'paid=1');
    return go(isOrder ? 'order_error=1' : 'error=1');
  } catch (e) {
    return go(isOrder ? 'order_pending=1' : 'pending=1');
  }
}

function handle(req, res) {
  let pathname;
  try {
    pathname = decodeURI(req.url.split('?')[0]);
  } catch (e) {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('400 Bad Request');
  }

  if (pathname.startsWith('/api/')) {
    return handleApi(req, res, pathname);
  }


  if (pathname === '/manifest.webmanifest') {
    res.writeHead(200, { 'Content-Type': 'application/manifest+json; charset=utf-8', 'Cache-Control': 'public, max-age=86400' });
    return res.end(JSON.stringify({
      name: 'FireDiamondBD',
      short_name: 'FireDiamondBD',
      description: 'Free Fire diamond top up Bangladesh - FireDiamondBD',
      start_url: '/',
      scope: '/',
      display: 'standalone',
      orientation: 'portrait',
      background_color: '#eff7ff',
      theme_color: '#006fe6',
      icons: [
        { src: '/icon-512.jpg', sizes: '512x512', type: 'image/jpeg', purpose: 'any' },
        { src: '/icon-512.jpg', sizes: '512x512', type: 'image/jpeg', purpose: 'maskable' }
      ]
    }));
  }

  if (pathname === '/sw.js') {
    res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-cache' });
    return res.end([
      "const C='ftu-v1';",
      "self.addEventListener('install',e=>{self.skipWaiting()});",
      "self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==C).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});",
      "self.addEventListener('fetch',e=>{",
      "  const u=new URL(e.request.url);",
      "  if(e.request.method!=='GET'||u.origin!==location.origin||u.pathname.startsWith('/api/')||u.pathname.startsWith('/auth/')||u.pathname.startsWith('/admin'))return;",
      "  if(/\\.(jpg|jpeg|png|webp|svg)$/i.test(u.pathname)){e.respondWith(caches.open(C).then(c=>c.match(e.request).then(hit=>hit||fetch(e.request).then(r=>{if(r.ok)c.put(e.request,r.clone());return r})))));return;}",
      "  e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));",
      "});"
    ].join('\n'));
  }

  if (pathname === '/robots.txt') {
    return sendRobots(req, res);
  }

  if (pathname === '/sitemap.xml') {
    return sendSitemap(req, res);
  }

  if (pathname === '/llms.txt') {
    return sendLlms(req, res);
  }

  // IndexNow key (Bing/Yandex indexing, public by design)
  if (pathname === '/d9a14930dbb28524bfab9f400cae8cfb.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=86400' });
    return res.end('d9a14930dbb28524bfab9f400cae8cfb');
  }

  if (pathname === '/auth/google') {
    if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Google লগইন</title></head><body style="font-family:sans-serif;text-align:center;padding:40px"><h2>Google লগইন এখনও সেট করা হয়নি</h2><p>Render Environment এ GOOGLE_CLIENT_ID ও GOOGLE_CLIENT_SECRET যোগ করে আবার Deploy করুন।</p><p><a href="/#login">← ফিরে যান</a></p></body></html>');
    }
    const q = new URLSearchParams({ client_id: GOOGLE_CLIENT_ID, redirect_uri: googleRedirectUri(req), response_type: 'code', scope: 'openid email profile', access_type: 'online', prompt: 'select_account' });
    res.writeHead(302, { Location: 'https://accounts.google.com/o/oauth2/v2/auth?' + q.toString() });
    return res.end();
  }

  if (pathname === '/auth/google/callback') {
    return handleGoogleCallback(req, res);
  }

  if (pathname === '/auth/logout') {
    const secure = (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https' ? '; Secure' : '';
    res.writeHead(302, { Location: '/#login', 'Set-Cookie': 'firediamond_user=; HttpOnly; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax' + secure });
    return res.end();
  }

  // UddoktaPay থেকে ফেরার রাস্তা (Add Money)
  if (pathname === '/addmoney/success' || pathname === '/addmoney/cancel') {
    handleAddMoneyReturn(req, res, pathname === '/addmoney/success');
    return;
  }

  // EPS থেকে ফেরার রাস্তা (success/fail/cancel — verify করেই ক্রেডিট)
  if (pathname === '/eps/success' || pathname === '/eps/fail' || pathname === '/eps/cancel') {
    handleEpsReturn(req, res, pathname.slice('/eps/'.length));
    return;
  }

  // UddoktaPay থেকে ফেরার রাস্তা (Instant Pay অর্ডার)
  if (pathname === '/order/success' || pathname === '/order/cancel') {
    handleOrderReturn(req, res, pathname === '/order/success');
    return;
  }

  if (pathname === '/admin' || pathname === '/admin/') {
    const f = path.join(ROOT_DIR, 'admin.html');
    return fs.readFile(f, function (err, data) {
      if (err) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('admin.html পাওয়া যায়নি');
      }
      const aHeaders = {
        'Content-Type': MIME_TYPES['.html'],
        'Cache-Control': 'no-store',
        'Vary': 'Accept-Encoding',
        'X-Robots-Tag': 'noindex, nofollow',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer'
      };
      let aBody = data;
      const aEnc = pickEncoding(req);
      const aComp = aEnc && compressBuf(data, aEnc, 5);
      if (aComp && aComp.length < data.length) { aHeaders['Content-Encoding'] = aEnc; aBody = aComp; }
      aHeaders['Content-Length'] = aBody.length;
      res.writeHead(200, aHeaders);
      res.end(aBody);
    });
  }

  if (pathname.startsWith('/uploads/')) {
    const name = pathname.slice('/uploads/'.length);
    if (!SAFE_FILE.test(name)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('404 Not Found');
    }
    return serveFile(req, path.join(UPLOAD_DIR, name), res, 'public, max-age=31536000, immutable');
  }

  if (pathname === '/' || pathname === '' || pathname === '/index.html' || pathname === '/FFX.html') {
    return sendHome(req, res);
  }

  const filePath = path.normalize(path.join(ROOT_DIR, pathname));
  const rel = path.relative(ROOT_DIR, filePath);
  const base = path.basename(filePath).toLowerCase();
  const insideData = filePath === DATA_DIR || filePath.startsWith(DATA_DIR + path.sep);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('403 Forbidden');
  }
  if (insideData || BLOCKED_NAMES.has(base) || base.startsWith('.') || rel.split(path.sep).some(function (p) { return p === 'node_modules' || p.startsWith('.'); })) {
    return sendHome(req, res);
  }

  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {

      return sendHome(req, res);
    }
    serveFile(req, filePath, res, null);
  });
}

const staticCompCache = new Map();
function serveFile(req, filePath, res, cache) {
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  fs.stat(filePath, function (err, st) {
    if (err || !st.isFile()) {
      if (!res.headersSent) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('404 Not Found'); }
      return;
    }
    const etag = 'W/"' + st.size + '-' + Math.floor(st.mtimeMs) + '"';
    const cacheControl = cache || (TEXT_EXTS.has(ext) ? 'public, max-age=3600, stale-while-revalidate=86400' : 'public, max-age=604800, stale-while-revalidate=86400');
    const headers = {
      'Content-Type': contentType,
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': cacheControl,
      'ETag': etag,
      'Last-Modified': st.mtime.toUTCString(),
      'Vary': 'Accept-Encoding'
    };
    const inm = req && req.headers && req.headers['if-none-match'];
    const ims = req && req.headers && req.headers['if-modified-since'];
    if ((inm && inm.split(',').map(function (x) { return x.trim(); }).indexOf(etag) !== -1) ||
        (!inm && ims && Date.parse(ims) >= Math.floor(st.mtimeMs / 1000) * 1000)) {
      res.writeHead(304, headers);
      return res.end();
    }
    // Text files: compress (cached in memory per file version)
    if (TEXT_EXTS.has(ext) && st.size > 1024) {
      const enc = pickEncoding(req);
      if (enc) {
        const key = filePath + '|' + st.mtimeMs + '|' + enc;
        const hit = staticCompCache.get(key);
        if (hit) {
          headers['Content-Encoding'] = enc;
          headers['Content-Length'] = hit.length;
          res.writeHead(200, headers);
          return res.end(hit);
        }
        return fs.readFile(filePath, function (e2, data) {
          if (e2) { if (!res.headersSent) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('404 Not Found'); } return; }
          const comp = compressBuf(data, enc, 6);
          if (comp && comp.length < data.length) {
            if (staticCompCache.size > 50) staticCompCache.clear();
            staticCompCache.set(key, comp);
            headers['Content-Encoding'] = enc;
            headers['Content-Length'] = comp.length;
            res.writeHead(200, headers);
            return res.end(comp);
          }
          headers['Content-Length'] = data.length;
          res.writeHead(200, headers);
          res.end(data);
        });
      }
    }
    headers['Content-Length'] = st.size;
    res.writeHead(200, headers);
    if (req && req.method === 'HEAD') return res.end();
    const stream = fs.createReadStream(filePath);
    stream.on('error', function () { try { res.end(); } catch (e) {} });
    stream.pipe(res);
  });
}

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
  if (!ADMIN_PASSWORD) console.log('⚠️  FFX-PASS সেট করা নেই — /admin লগইন বন্ধ থাকবে');
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) console.log('⚠️  Google লগইন সেট করা নেই — GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET যোগ করুন');
  if (!FIRE_SMS_KEY) console.log('⚠️  SMS অটো পেমেন্টের key সেট করা নেই — Render Environment-এ FIRE_SMS_KEY যোগ করুন');
  if (!UDDOKTAPAY_API_KEY) console.log('⚠️  UddoktaPay পেমেন্ট সেট করা নেই — UDDOKTAPAY_API_KEY যোগ করুন');
  console.log(epsConfigured() ? ('EPS Live Payment: configured' + (EPS_SANDBOX ? ' (sandbox)' : '')) : '⚠️  EPS Live Payment এখনও চালু হয়নি — EPS_USERNAME/EPS_PASSWORD/EPS_MERCHANT_ID/EPS_STORE_ID/EPS_HASH_KEY যোগ করুন');
  console.log(ksPayConfigured() ? ('KS Pay: configured (' + KSPAY_BASE_URL + ')' + (KSPAY_WEBHOOK_SECRET ? '' : ' — ⚠️ KSPAY_WEBHOOK_SECRET নেই, webhook চলবে না')) : '⚠️  KS Pay এখনও চালু হয়নি — KSPAY_API_KEY ও KSPAY_WEBHOOK_SECRET যোগ করুন (SMS gateway fallback চলছে)');
  console.log(USE_GH ? 'Storage: GitHub (' + (GH_REPO || '?') + ' @ ' + GH_BRANCH + ')' : (USE_BLOB ? 'Storage: encrypted blob (FIRE_DATA_ID)' : 'Storage: লোকাল (FFX-G/FIRE_DATA_ID সেট করা নেই — restart-এ data হারাতে পারে)'));
});
