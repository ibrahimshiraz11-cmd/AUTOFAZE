require('dotenv').config();
const express    = require('express');
const crypto     = require('crypto');
const fs         = require('fs');
const path       = require('path');
const { MongoClient } = require('mongodb');

const app = express();
const PORT           = process.env.PORT           || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin';
const TOKEN_SECRET   = process.env.TOKEN_SECRET   || 'changeme';
const OWNER_KEY      = process.env.OWNER_KEY      || '';
const MONGO_URI      = process.env.MONGO_URI      || '';
const DELIVERY_FEE   = 260;

app.use(express.json({ limit: '20mb' }));
const UPLOADS = path.join(__dirname, '../public/assets');
if (!fs.existsSync(UPLOADS)) fs.mkdirSync(UPLOADS, { recursive: true });
app.use('/assets', express.static(UPLOADS));

// ════════════════════════════════════════════════════════
// MONGODB
// ════════════════════════════════════════════════════════
let db;
async function getDb() {
  if (db) return db;
  if (!MONGO_URI) throw new Error('MONGO_URI not set in environment variables.');
  const client = new MongoClient(MONGO_URI);
  await client.connect();
  db = client.db('autofaze');
  console.log('[DB] Connected to MongoDB Atlas');
  await seedIfEmpty();
  return db;
}

// Seed data on first run
const SEED = {
  products: [
    {id:1,name:"Black Odor — Charm Colour",category:"Air Freshener",shortDesc:"Mystical Black Forest scent with deep woody notes",desc:"Immerse your cabin in the enchanting mystery of the Black Forest. A deep, complex fragrance built on dark woods, cool earth, and whispers of purple florals.",price:1400,badge:"Premium",features:["100g long-lasting formula","Elegant hexagonal gel design","Deep Black Forest woody accord","60+ day fragrance life","Premium aromatic compounds"],img:"/assets/black-forest.jpeg",stock:null,status:"active"},
    {id:2,name:"Black Odor — Charm Colour (Cologne)",category:"Air Freshener",shortDesc:"Crisp cologne freshness with cool citrus and clean musk",desc:"Fresh, clean, and confidently modern. Opens with a crisp burst of citrus and cool aquatic notes, then settles into smooth woods and clean musk.",price:1400,badge:"Fresh",features:["100g long-lasting formula","Elegant hexagonal gel design","Crisp citrus + aquatic cologne profile","Clean musk finish","60+ day fragrance life"],img:"/assets/cologne.jpeg",stock:null,status:"active"},
    {id:3,name:"Black Odor — Charm Colour (Happy Hour)",category:"Air Freshener",shortDesc:"Sparkling fruity-citrus vibes with a warm amber finish",desc:"Turn every drive into a celebration. Happy Hour blends sparkling citrus and juicy fruit notes with a smooth, warm amber base.",price:1400,badge:"New",features:["100g long-lasting formula","Elegant hexagonal gel design","Sparkling fruity-citrus blend","Warm amber base","60+ day fragrance life"],img:"/assets/happy-hour.jpeg",stock:null,status:"active"}
  ],
  testimonials: [
    {id:1,name:"Bilal Raza",loc:"Karachi",rating:5,text:"Nothing comes close to this. The Black Forest scent is deep, sophisticated, and incredibly long-lasting. My car smells like a luxury hotel now."},
    {id:2,name:"Sara Ahmed",loc:"Lahore",rating:5,text:"The packaging alone is stunning — looks like something from a high-end boutique. The fragrance is rich without being overpowering. Highly recommend."},
    {id:3,name:"Usman Malik",loc:"Islamabad",rating:5,text:"Three months in and the scent is still going strong. AUTOFAZE has earned a loyal customer."},
    {id:4,name:"Ayesha Qureshi",loc:"Rawalpindi",rating:4,text:"Beautiful product with a beautiful scent. Feels genuinely premium. Fast delivery too — will order again."},
    {id:5,name:"Fahad Siddiqui",loc:"Karachi",rating:5,text:"Dark, elegant, and uniquely masculine. The Charm Colour from AUTOFAZE is exactly what I was missing."},
    {id:6,name:"Maria Hussain",loc:"Lahore",rating:5,text:"The fragrance is absolutely divine. I have had so many compliments. Worth every rupee."}
  ],
  settings: {
    name:"AUTOFAZE",tagline:"Elevate Every Drive. Scent the Journey.",
    email:"ibrahimshiraz11@gmail.com",phone:"3132301062",address:"Karachi, Pakistan",
    discountCodes:[],
    navItems:[{label:"Home",target:"home",visible:true},{label:"Shop",target:"shop",visible:true},{label:"About",target:"about",visible:true},{label:"Contact",target:"contact",visible:true}]
  }
};

async function seedIfEmpty() {
  const pCount = await db.collection('products').countDocuments();
  if (pCount === 0) {
    await db.collection('products').insertMany(SEED.products);
    console.log('[DB] Seeded products');
  }
  const tCount = await db.collection('testimonials').countDocuments();
  if (tCount === 0) {
    await db.collection('testimonials').insertMany(SEED.testimonials);
    console.log('[DB] Seeded testimonials');
  }
  const sCount = await db.collection('settings').countDocuments();
  if (sCount === 0) {
    await db.collection('settings').insertOne({ _key: 'main', ...SEED.settings });
    console.log('[DB] Seeded settings');
  }
}

async function getSettings() {
  const db_ = await getDb();
  return await db_.collection('settings').findOne({ _key: 'main' }) || SEED.settings;
}

// ════════════════════════════════════════════════════════
// RATE LIMITER
// ════════════════════════════════════════════════════════
const rateBuckets = new Map();
function rateLimit(key, maxReq, windowMs) {
  const now = Date.now();
  const b   = rateBuckets.get(key) || { count:0, reset:now+windowMs };
  if (now > b.reset) { b.count=0; b.reset=now+windowMs; }
  b.count++; rateBuckets.set(key, b);
  return b.count <= maxReq;
}
function orderRL(req,res,next) {
  const ip = req.headers['x-forwarded-for']||req.socket.remoteAddress||'x';
  if (!rateLimit('o:'+ip,10,3600000)) return res.status(429).json({error:'Too many orders. Try again later.'});
  next();
}
function loginRL(req,res,next) {
  const ip = req.headers['x-forwarded-for']||req.socket.remoteAddress||'x';
  if (!rateLimit('l:'+ip,10,900000)) return res.status(429).json({error:'Too many attempts. Try again later.'});
  next();
}

// ════════════════════════════════════════════════════════
// VALIDATION + AUTH
// ════════════════════════════════════════════════════════
function validPhone(p) { return /^(\+92|92|0)?3[0-9]{9}$/.test(p.replace(/[\s\-()+]/g,'')); }
function clean(s,max)  { return typeof s==='string' ? s.trim().slice(0,max||500).replace(/<[^>]*>/g,'') : ''; }

function makeToken() {
  const p = Buffer.from(JSON.stringify({ts:Date.now()})).toString('base64');
  return p+'.'+crypto.createHmac('sha256',TOKEN_SECRET).update(p).digest('hex');
}
function auth(req,res,next) {
  const token = (req.headers.authorization||'').replace('Bearer ','');
  const [p,sig] = (token||'').split('.');
  if (!p||!sig) return res.status(401).json({error:'Unauthorized'});
  const exp = crypto.createHmac('sha256',TOKEN_SECRET).update(p).digest('hex');
  try { if (!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(exp,'hex'))) throw 0; }
  catch { return res.status(401).json({error:'Invalid token'}); }
  next();
}

// ════════════════════════════════════════════════════════
// PUBLIC API
// ════════════════════════════════════════════════════════
app.get('/', (req,res) => res.sendFile(path.join(__dirname,'../autofaze.html')));

app.get('/api/products', async (_,res) => {
  try {
    const db_ = await getDb();
    const products = await db_.collection('products').find({status:'active'}).toArray();
    res.json(products);
  } catch(e) { res.status(500).json({error:e.message}); }
});

app.get('/api/settings', async (_,res) => {
  try { res.json(await getSettings()); }
  catch(e) { res.status(500).json({error:e.message}); }
});

app.get('/api/testimonials', async (_,res) => {
  try {
    const db_ = await getDb();
    res.json(await db_.collection('testimonials').find().toArray());
  } catch(e) { res.status(500).json({error:e.message}); }
});

// Delivery fee
app.get('/api/delivery-fee', (_,res) => res.json({ fee: DELIVERY_FEE }));

// Validate discount
app.post('/api/discount/validate', async (req,res) => {
  const code = (req.body.code||'').toUpperCase().trim();
  if (!code) return res.status(400).json({error:'No code'});
  const s  = await getSettings();
  const dc = (s.discountCodes||[]).find(c=>c.code===code&&c.active);
  if (!dc) return res.status(404).json({error:'Invalid or expired discount code'});
  res.json({valid:true,type:dc.type,value:dc.value,label:dc.label});
});

// Place order
app.post('/api/orders', orderRL, async (req,res) => {
  let { customer, phone, address, items, discountCode } = req.body;
  customer=clean(customer,100); phone=clean(phone,20); address=clean(address,300);

  if (!customer||customer.length<2)        return res.status(400).json({error:'Enter your full name (min 2 characters).'});
  if (!phone||!validPhone(phone))           return res.status(400).json({error:'Enter a valid Pakistani number (e.g. 03001234567).'});
  if (!address||address.length<10)          return res.status(400).json({error:'Enter a complete delivery address (min 10 characters).'});
  if (!Array.isArray(items)||!items.length) return res.status(400).json({error:'Cart is empty.'});

  const db_      = await getDb();
  const products = await db_.collection('products').find().toArray();

  let subtotal = 0;
  for (const item of items) {
    const p = products.find(x=>x.id===item.id&&x.status==='active');
    if (!p) return res.status(400).json({error:`"${item.name}" is no longer available.`});
    if (p.stock!=null&&p.stock<item.qty) return res.status(400).json({error:`Only ${p.stock} unit(s) of "${p.name}" left.`});
    subtotal += p.price * item.qty;
  }

  // Discount
  let discount=0, dcApplied=null;
  if (discountCode) {
    const s  = await getSettings();
    const dc = (s.discountCodes||[]).find(c=>c.code===discountCode.toUpperCase()&&c.active);
    if (dc) {
      discount   = dc.type==='percent' ? Math.round(subtotal*dc.value/100) : Math.min(dc.value, subtotal);
      dcApplied  = dc.code;
    }
  }

  const total = subtotal - discount + DELIVERY_FEE;

  // Deduct stock
  for (const item of items) {
    const p = products.find(x=>x.id===item.id);
    if (p&&p.stock!=null) {
      const newStock = Math.max(0, p.stock-item.qty);
      await db_.collection('products').updateOne({id:p.id},{$set:{stock:newStock,status:newStock===0?'inactive':'active'}});
    }
  }

  const order = {
    customer, phone, address, items,
    subtotal, deliveryFee:DELIVERY_FEE, discount, discountCode:dcApplied, total,
    status:'new', date: new Date().toISOString()
  };
  const result = await db_.collection('orders').insertOne(order);
  const orderId = result.insertedId.toString();

  console.log(`[ORDER] ${orderId} — ${customer} — RS ${total}`);
  res.json({success:true, orderId, subtotal, deliveryFee:DELIVERY_FEE, discount, total});
});

// Owner verify
app.post('/api/owner/verify', (req,res) => {
  if (!OWNER_KEY||req.body.key!==OWNER_KEY) return res.status(403).json({error:'Invalid key'});
  res.json({success:true});
});

// ════════════════════════════════════════════════════════
// ADMIN API
// ════════════════════════════════════════════════════════
app.post('/api/admin/login', loginRL, (req,res) => {
  if (req.body.password!==ADMIN_PASSWORD) return res.status(401).json({error:'Wrong password'});
  res.json({token:makeToken()});
});

// Products
app.get('/api/admin/products', auth, async (_,res) => {
  const db_=await getDb(); res.json(await db_.collection('products').find().toArray());
});
app.post('/api/admin/products', auth, async (req,res) => {
  const db_=await getDb();
  const product={...req.body, id:Date.now()};
  await db_.collection('products').insertOne(product);
  res.json(product);
});
app.put('/api/admin/products/:id', auth, async (req,res) => {
  const db_=await getDb();
  const id=parseInt(req.params.id)||req.params.id;
  const {_id,...update}=req.body;
  await db_.collection('products').updateOne({id},{$set:update});
  res.json({success:true});
});
app.delete('/api/admin/products/:id', auth, async (req,res) => {
  const db_=await getDb();
  const id=parseInt(req.params.id)||req.params.id;
  await db_.collection('products').deleteOne({id});
  res.json({success:true});
});

// Image upload
app.post('/api/admin/upload', auth, (req,res) => {
  const {image,filename}=req.body;
  if (!image||!image.startsWith('data:image/')) return res.status(400).json({error:'Invalid image'});
  const ext=(image.split(';')[0].split('/')[1]||'jpeg').replace(/[^a-z]/g,'');
  const safe=(filename||'img').replace(/[^a-zA-Z0-9_-]/g,'-').slice(0,40);
  const fname=`${safe}-${Date.now()}.${ext}`;
  fs.writeFileSync(path.join(UPLOADS,fname),Buffer.from(image.split(',')[1],'base64'));
  res.json({url:`/assets/${fname}`});
});

// Orders
app.get('/api/admin/orders', auth, async (_,res) => {
  const db_=await getDb();
  res.json(await db_.collection('orders').find().sort({date:-1}).toArray());
});
app.put('/api/admin/orders/:id', auth, async (req,res) => {
  const db_=await getDb();
  const {_id,...update}=req.body;
  const id=parseInt(req.params.id)||req.params.id;
  await db_.collection('orders').updateOne({id},{$set:update});
  res.json({success:true});
});
app.delete('/api/admin/orders/:id', auth, async (req,res) => {
  const db_=await getDb();
  const id=parseInt(req.params.id)||req.params.id;
  await db_.collection('orders').deleteOne({id});
  res.json({success:true});
});

// Testimonials
app.get('/api/admin/testimonials', auth, async (_,res) => {
  const db_=await getDb(); res.json(await db_.collection('testimonials').find().toArray());
});
app.post('/api/admin/testimonials', auth, async (req,res) => {
  const db_=await getDb();
  const t={...req.body,id:Date.now()};
  await db_.collection('testimonials').insertOne(t);
  res.json(t);
});
app.delete('/api/admin/testimonials/:id', auth, async (req,res) => {
  const db_=await getDb();
  const id=parseInt(req.params.id)||req.params.id;
  await db_.collection('testimonials').deleteOne({id});
  res.json({success:true});
});

// Settings
app.get('/api/admin/settings', auth, async (_,res) => {
  try { res.json(await getSettings()); } catch(e){res.status(500).json({error:e.message});}
});
app.put('/api/admin/settings', auth, async (req,res) => {
  const db_=await getDb();
  const {_id,...data}=req.body;
  await db_.collection('settings').updateOne({_key:'main'},{$set:data},{upsert:true});
  res.json({success:true});
});

// Discounts
app.post('/api/admin/discounts', auth, async (req,res) => {
  const {code,type,value,label}=req.body;
  if (!code||!type||!value) return res.status(400).json({error:'code,type,value required'});
  const db_=await getDb();
  const s=await getSettings();
  const codes=s.discountCodes||[];
  codes.push({id:Date.now(),code:code.toUpperCase(),type,value:Number(value),label:label||'',active:true});
  await db_.collection('settings').updateOne({_key:'main'},{$set:{discountCodes:codes}},{upsert:true});
  res.json({success:true});
});
app.put('/api/admin/discounts/:id', auth, async (req,res) => {
  const db_=await getDb();
  const s=await getSettings();
  const codes=s.discountCodes||[];
  const i=codes.findIndex(c=>c.id==req.params.id);
  if (i<0) return res.status(404).json({error:'Not found'});
  codes[i]={...codes[i],...req.body,id:codes[i].id};
  await db_.collection('settings').updateOne({_key:'main'},{$set:{discountCodes:codes}});
  res.json(codes[i]);
});
app.delete('/api/admin/discounts/:id', auth, async (req,res) => {
  const db_=await getDb();
  const s=await getSettings();
  const codes=(s.discountCodes||[]).filter(c=>c.id!=req.params.id);
  await db_.collection('settings').updateOne({_key:'main'},{$set:{discountCodes:codes}});
  res.json({success:true});
});

// ════════════════════════════════════════════════════════
app.listen(PORT, () => {
  console.log(`\n✦ AUTOFAZE → http://localhost:${PORT}`);
  console.log(`  Admin    : ${ADMIN_PASSWORD==='admin'?'⚠️  DEFAULT password':'✓ set'}`);
  console.log(`  MongoDB  : ${MONGO_URI?'✓ set':'⚠️  MONGO_URI not set!'}`);
  console.log(`  Delivery : RS ${DELIVERY_FEE}\n`);
  // Pre-connect on startup
  getDb().catch(e => console.error('[DB] Connection failed:', e.message));
});
