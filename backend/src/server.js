require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '5mb' }));

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_in_production';

// ==================== MIDDLEWARE ====================
function authenticate(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: '未提供有效的存取憑證' });
  }
  try {
    const payload = jwt.verify(header.slice(7), JWT_SECRET);
    req.user = payload; // { userId, tenantId, role }
    next();
  } catch {
    return res.status(401).json({ error: '登入憑證已過期或無效' });
  }
}

function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: '權限不足，無法執行此操作' });
    }
    next();
  };
}

async function writeAuditLog(client, tenantId, actorUserId, action, targetTable, targetId, metadata = {}) {
  await client.query(
    `INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_table, target_id, metadata)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [tenantId, actorUserId, action, targetTable, targetId, JSON.stringify(metadata)]
  );
}

// ==================== AUTH & ONBOARDING ====================
app.post('/api/auth/register-tenant', async (req, res) => {
  const { clinicName, industryType, ownerName, email, password } = req.body;
  if (!clinicName || !email || !password) {
    return res.status(400).json({ error: '請填寫診所/機構名稱、Email 與密碼' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const tenantRes = await client.query(
      `INSERT INTO tenants (name, industry_type) VALUES ($1, $2) RETURNING id`,
      [clinicName, industryType || 'hybrid']
    );
    const tenantId = tenantRes.rows[0].id;
    const hash = await bcrypt.hash(password, 10);
    const userRes = await client.query(
      `INSERT INTO users (tenant_id, email, password_hash, full_name, role, commission_rate)
       VALUES ($1, $2, $3, $4, 'owner', 0.30) RETURNING id, role`,
      [tenantId, email, hash, ownerName || '院長']
    );
    const user = userRes.rows[0];
    await writeAuditLog(client, tenantId, user.id, 'TENANT_REGISTERED', 'tenants', tenantId, { clinicName });
    await client.query('COMMIT');
    const token = jwt.sign({ userId: user.id, tenantId, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, tenantId, role: user.role });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: '建立租戶失敗', detail: err.message });
  } finally {
    client.release();
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await pool.query(`SELECT * FROM users WHERE email = $1 AND is_active = TRUE`, [email]);
  const user = rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: '帳號或密碼錯誤' });
  }
  const token = jwt.sign({ userId: user.id, tenantId: user.tenant_id, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, fullName: user.full_name, role: user.role, tenantId: user.tenant_id } });
});

// ==================== APPOINTMENTS (DOUBLE-RESOURCE CONFLICT CHECK) ====================
app.post('/api/appointments', authenticate, async (req, res) => {
  const { customerId, staffId, resourceId, serviceName, startTime, endTime } = req.body;
  const { tenantId, userId } = req.user;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const conflict = await client.query(
      `SELECT id FROM appointments
       WHERE tenant_id = $1 AND status <> '已取消'
         AND (staff_id = $2 OR resource_id = $3)
         AND tstzrange(start_time, end_time) && tstzrange($4::timestamptz, $5::timestamptz)`,
      [tenantId, staffId, resourceId, startTime, endTime]
    );
    if (conflict.rowCount > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: '預約時段衝突：該師資或診間/儀器於此時段已有排程' });
    }
    const inserted = await client.query(
      `INSERT INTO appointments (tenant_id, customer_id, staff_id, resource_id, service_name, start_time, end_time)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
      [tenantId, customerId, staffId, resourceId, serviceName, startTime, endTime]
    );
    await writeAuditLog(client, tenantId, userId, 'APPOINTMENT_CREATED', 'appointments', inserted.rows[0].id, { serviceName });
    await client.query('COMMIT');
    res.status(201).json(inserted.rows[0]);
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: '新增預約失敗', detail: err.message });
  } finally {
    client.release();
  }
});

// ==================== POS CHECKOUT & CREDIT REDEMPTION (ATOMIC TX) ====================
app.post('/api/pos/checkout', authenticate, authorizeRoles('owner', 'frontdesk', 'doctor', 'therapist', 'beautician'), async (req, res) => {
  const { customerId, staffId, redeemPackageIds = [], newItems = [], useDeposit = false, paymentMethod = '信用卡' } = req.body;
  const { tenantId, userId } = req.user;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const custRes = await client.query(`SELECT * FROM customers WHERE id = $1 AND tenant_id = $2 FOR UPDATE`, [customerId, tenantId]);
    if (custRes.rowCount === 0) throw new Error('找不到顧客檔案');
    const customer = custRes.rows[0];

    const staffRes = await client.query(`SELECT commission_rate FROM users WHERE id = $1 AND tenant_id = $2`, [staffId, tenantId]);
    const commissionRate = staffRes.rows[0] ? Number(staffRes.rows[0].commission_rate) : 0.25;

    let subtotal = newItems.reduce((sum, item) => sum + Number(item.price || 0), 0);
    let commissionBase = subtotal;

    for (const pkgId of redeemPackageIds) {
      const pkgRes = await client.query(
        `UPDATE customer_packages SET remaining_credits = remaining_credits - 1
         WHERE id = $1 AND customer_id = $2 AND tenant_id = $3 AND remaining_credits > 0
         RETURNING unit_value`,
        [pkgId, customerId, tenantId]
      );
      if (pkgRes.rowCount === 0) throw new Error('套組剩餘堂數不足');
      commissionBase += Number(pkgRes.rows[0].unit_value);
    }

    const depositDeducted = useDeposit ? Math.min(subtotal, customer.deposit_balance) : 0;
    const finalPaid = subtotal - depositDeducted;
    const commissionAmount = Math.round(commissionBase * commissionRate);

    if (depositDeducted > 0) {
      await client.query(`UPDATE customers SET deposit_balance = deposit_balance - $1, last_visit_at = NOW() WHERE id = $2`, [depositDeducted, customerId]);
    } else {
      await client.query(`UPDATE customers SET last_visit_at = NOW() WHERE id = $1`, [customerId]);
    }

    const txRes = await client.query(
      `INSERT INTO transactions (tenant_id, customer_id, staff_id, subtotal, deposit_deducted, final_paid, commission_amount, payment_method)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
      [tenantId, customerId, staffId, subtotal, depositDeducted, finalPaid, commissionAmount, paymentMethod]
    );

    await writeAuditLog(client, tenantId, userId, 'POS_CHECKOUT', 'transactions', txRes.rows[0].id, {
      finalPaid, depositDeducted, commissionAmount, redeemedCount: redeemPackageIds.length
    });
    await client.query('COMMIT');
    res.status(201).json(txRes.rows[0]);
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: err.message });
  } finally {
    client.release();
  }
});

// ==================== SOAP & CONSENT FORMS ====================
app.post('/api/soap-records', authenticate, authorizeRoles('owner', 'doctor', 'therapist', 'beautician'), async (req, res) => {
  const { customerId, vasScore, subjective, objective, assessment, plan } = req.body;
  const { tenantId, userId } = req.user;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const inserted = await client.query(
      `INSERT INTO soap_records (tenant_id, customer_id, staff_id, vas_score, subjective, objective, assessment, plan)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
      [tenantId, customerId, userId, vasScore, subjective, objective, assessment, plan]
    );
    await writeAuditLog(client, tenantId, userId, 'SOAP_CREATED', 'soap_records', inserted.rows[0].id, { customerId });
    await client.query('COMMIT');
    res.status(201).json(inserted.rows[0]);
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: '儲存病歷失敗', detail: err.message });
  } finally {
    client.release();
  }
});

app.post('/api/consent-forms', authenticate, async (req, res) => {
  const { customerId, formTitle, signatureDataUrl } = req.body;
  const { tenantId, userId } = req.user;
  const { rows } = await pool.query(
    `INSERT INTO consent_forms (tenant_id, customer_id, form_title, signature_data_url, signed_ip)
     VALUES ($1, $2, $3, $4, $5) RETURNING id, form_title, signed_at`,
    [tenantId, customerId, formTitle, signatureDataUrl, req.ip]
  );
  await pool.query(
    `INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_table, target_id) VALUES ($1, $2, 'CONSENT_SIGNED', 'consent_forms', $3)`,
    [tenantId, userId, rows[0].id]
  );
  res.status(201).json(rows[0]);
});

// ==================== AUDIT LOGS (OWNER ONLY) ====================
app.get('/api/audit-logs', authenticate, authorizeRoles('owner'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT a.*, u.full_name AS actor_name
     FROM audit_logs a LEFT JOIN users u ON a.actor_user_id = u.id
     WHERE a.tenant_id = $1 ORDER BY a.created_at DESC LIMIT 100`,
    [req.user.tenantId]
  );
  res.json(rows);
});

// ==================== LINE OA RECALL PUSH ====================
app.post('/api/crm/line-recall', authenticate, async (req, res) => {
  const { lineUserId, message } = req.body;
  const token = process.env.LINE_CHANNEL_ACCESS_TOKEN;
  if (!token || token === 'your_line_channel_access_token') {
    return res.json({ simulated: true, status: 'LINE_CHANNEL_ACCESS_TOKEN 未設定，已記錄模擬推播' });
  }
  const resp = await fetch('https://api.line.me/v2/bot/message/push', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ to: lineUserId, messages: [{ type: 'text', text: message }] })
  });
  if (!resp.ok) {
    return res.status(502).json({ error: 'LINE API 推播失敗' });
  }
  res.json({ simulated: false, status: '已成功發送 LINE 關懷訊息' });
});


// ==================== TENANT SETTINGS & EXCEL BATCH IMPORT ====================
app.patch('/api/tenant/settings', authenticate, authorizeRoles('owner'), async (req, res) => {
  const { settings } = req.body;
  const { tenantId, userId } = req.user;
  const { rows } = await pool.query(
    `UPDATE tenants SET settings = settings || $1::jsonb WHERE id = $2 RETURNING settings`,
    [JSON.stringify(settings || {}), tenantId]
  );
  await pool.query(
    `INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_table, target_id, metadata)
     VALUES ($1, $2, 'SETTINGS_UPDATED', 'tenants', $3, $4)`,
    [tenantId, userId, tenantId, JSON.stringify(settings || {})]
  );
  res.json(rows[0]);
});

app.post('/api/customers/import', authenticate, authorizeRoles('owner', 'frontdesk'), async (req, res) => {
  const { customers = [] } = req.body;
  const { tenantId, userId } = req.user;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    let count = 0;
    for (const c of customers) {
      if (!c.name) continue;
      const custRes = await client.query(
        `INSERT INTO customers (tenant_id, full_name, phone, tier, deposit_balance, chief_complaint)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
        [tenantId, c.name, c.phone || '', c.tier || '一般自費', Number(c.deposit || 0), c.chiefComplaint || 'Excel 批次匯入']
      );
      if (c.packageName && Number(c.remainingCredits) > 0) {
        await client.query(
          `INSERT INTO customer_packages (tenant_id, customer_id, package_name, total_credits, remaining_credits, unit_value)
           VALUES ($1, $2, $3, $4, $4, $5)`,
          [tenantId, custRes.rows[0].id, c.packageName, Number(c.remainingCredits), Number(c.unitValue || 3000)]
        );
      }
      count++;
    }
    await writeAuditLog(client, tenantId, userId, 'EXCEL_BATCH_IMPORT', 'customers', null, { count });
    await client.query('COMMIT');
    res.status(201).json({ imported: count });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: '批次匯入失敗', detail: err.message });
  } finally {
    client.release();
  }
});

app.get('/health', (_, res) => res.json({ ok: true, service: 'AuraCare Pro API' }));

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`AuraCare Pro API running on port ${PORT}`));
