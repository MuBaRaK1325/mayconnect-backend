const crypto = require('crypto');

const SENDERS = {
  mayconnect: {
    name: 'MAYCONNECT DATA PLUG',
    email: 'no-reply@mayconnectdataplug.com.ng'
  },
  teeversh: {
    name: 'TEEVERSH DATA PLUG',
    email: 'no-reply@teevershdataplug.com.ng'
  },
  bnhabeeb: {
    name: 'BNHABEEB DATA HUB',
    email: 'no-reply@bnhabeebdatahub.com.ng'
  },
  sadeeq: {
    name: 'SADEEQ DATA HUB',
    email: 'no-reply@sadeeqdatahub.com.ng'
  },
  msdatasub: {
    name: 'MSDATAHUB',
    email: 'no-reply@msdatahub.com.ng'
  }
};

function registerRecoveryOtpRoutes({
  app,
  pool,
  axios,
  bcrypt,
  rateLimit,
  hashSecret
}) {
  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 8,
    message: {
      message: 'Too many recovery requests. Please try again later.'
    },
    standardHeaders: true,
    legacyHeaders: false
  });

  // Supports integer or UUID users.id columns.
  let tableReady;

  function ensureRecoveryTable() {
    if (!tableReady) {
      tableReady = pool.query(`
        CREATE TABLE IF NOT EXISTS account_recovery_otps (
          user_id TEXT NOT NULL,
          purpose VARCHAR(20) NOT NULL
            CHECK (purpose IN ('password', 'pin')),
          otp_hash CHAR(64),
          expires_at TIMESTAMPTZ,
          attempts INTEGER NOT NULL DEFAULT 0,
          resend_after TIMESTAMPTZ,
          verified_token_hash CHAR(64),
          verified_until TIMESTAMPTZ,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          PRIMARY KEY (user_id, purpose)
        )
      `);
    }

    return tableReady;
  }

  function digest(value) {
    const secret =
      process.env.OTP_HASH_SECRET ||
      hashSecret ||
      process.env.JWT_SECRET;

    if (!secret) {
      throw new Error(
        'Set OTP_HASH_SECRET or JWT_SECRET before using email recovery.'
      );
    }

    return crypto
      .createHmac('sha256', secret)
      .update(String(value))
      .digest('hex');
  }

  function safeEqualHex(a, b) {
    if (
      !a ||
      !b ||
      !/^[a-f0-9]{64}$/i.test(String(a)) ||
      !/^[a-f0-9]{64}$/i.test(String(b))
    ) {
      return false;
    }

    return crypto.timingSafeEqual(
      Buffer.from(String(a), 'hex'),
      Buffer.from(String(b), 'hex')
    );
  }

  async function sendEmail(user, otp, purpose) {
    if (!process.env.BREVO_API_KEY) {
      throw new Error('BREVO_API_KEY is not configured in Render.');
    }

    const company = String(user.company || 'mayconnect')
      .trim()
      .toLowerCase();

    const sender = SENDERS[company];

    if (!sender) {
      throw new Error(
        `No verified sender is mapped for company: ${company}`
      );
    }

    const action =
      purpose === 'password'
        ? 'password reset'
        : 'transaction PIN reset';

    const subject =
      purpose === 'password'
        ? 'Your password recovery code'
        : 'Your transaction PIN recovery code';

    const safeName = String(user.username || 'there').replace(
      /[&<>"']/g,
      ch => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
      }[ch])
    );

    const htmlContent = `
      <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#172033;line-height:1.6">
        <div style="background:#082f49;color:#fff;padding:22px;border-radius:12px 12px 0 0">
          <h2 style="margin:0">${sender.name}</h2>
          <p style="margin:6px 0 0">Account security verification</p>
        </div>

        <div style="padding:24px;border:1px solid #e5e7eb;border-top:0;border-radius:0 0 12px 12px">
          <p>Hello ${safeName},</p>

          <p>Use this one-time code to complete your ${action}:</p>

          <div style="font-size:32px;font-weight:700;letter-spacing:8px;text-align:center;background:#f1f5f9;padding:16px;border-radius:8px">
            ${otp}
          </div>

          <p><strong>This code expires in 5 minutes.</strong> You have a limited number of attempts.</p>

          <p>If you did not request this, ignore this email. Do not share this code with anyone.</p>

          <p style="color:#64748b;font-size:12px">
            ${sender.name} Security Team
          </p>
        </div>
      </div>
    `;

    await axios.post(
      'https://api.brevo.com/v3/smtp/email',
      {
        sender: {
          name: sender.name,
          email: sender.email
        },
        to: [{
          email: user.email,
          name: user.username || user.email
        }],
        subject,
        htmlContent,
        textContent:
          `Your ${action} code is ${otp}. ` +
          'It expires in 5 minutes. Do not share this code.'
      },
      {
        headers: {
          'api-key': process.env.BREVO_API_KEY,
          'Content-Type': 'application/json',
          accept: 'application/json'
        },
        timeout: 15000
      }
    );
  }

  // STEP 1: Request OTP.
  app.post(
    '/api/recovery/request-otp',
    limiter,
    async (req, res) => {
      const email = String(req.body.email || '')
        .trim()
        .toLowerCase();

      const purpose = String(req.body.purpose || '')
        .trim()
        .toLowerCase();

      if (
        !email ||
        !/^\S+@\S+\.\S+$/.test(email) ||
        !['password', 'pin'].includes(purpose)
      ) {
        return res.status(400).json({
          message:
            'Enter a valid email and recovery purpose (password or pin).'
        });
      }

      try {
        await ensureRecoveryTable();

        const found = await pool.query(
          `SELECT id, username, email, company
           FROM users
           WHERE LOWER(TRIM(email)) = $1
           LIMIT 1`,
          [email]
        );

        if (!found.rows.length) {
          return res.json({
            success: true,
            message:
              'If the account exists, a recovery code will be sent.'
          });
        }

        const user = found.rows[0];

        const previous = await pool.query(
          `SELECT resend_after
           FROM account_recovery_otps
           WHERE user_id = $1 AND purpose = $2`,
          [String(user.id), purpose]
        );

        if (
          previous.rows.length &&
          previous.rows[0].resend_after &&
          new Date(previous.rows[0].resend_after).getTime() > Date.now()
        ) {
          const seconds = Math.ceil(
            (
              new Date(previous.rows[0].resend_after).getTime() -
              Date.now()
            ) / 1000
          );

          return res.status(429).json({
            message:
              `Please wait ${seconds} seconds before requesting another code.`
          });
        }

        const otp = String(
          crypto.randomInt(0, 1000000)
        ).padStart(6, '0');

        const otpHash = digest(
          `${user.id}:${purpose}:${otp}`
        );

        await pool.query(`
          INSERT INTO account_recovery_otps
            (
              user_id,
              purpose,
              otp_hash,
              expires_at,
              attempts,
              resend_after,
              verified_token_hash,
              verified_until,
              created_at
            )
          VALUES (
            $1,
            $2,
            $3,
            NOW() + INTERVAL '5 minutes',
            0,
            NOW() + INTERVAL '60 seconds',
            NULL,
            NULL,
            NOW()
          )
          ON CONFLICT (user_id, purpose)
          DO UPDATE SET
            otp_hash = EXCLUDED.otp_hash,
            expires_at = EXCLUDED.expires_at,
            attempts = 0,
            resend_after = EXCLUDED.resend_after,
            verified_token_hash = NULL,
            verified_until = NULL,
            created_at = NOW()
        `, [
          String(user.id),
          purpose,
          otpHash
        ]);

        try {
          await sendEmail(user, otp, purpose);
        } catch (mailError) {
          await pool.query(
            `DELETE FROM account_recovery_otps
             WHERE user_id = $1 AND purpose = $2`,
            [String(user.id), purpose]
          );

          console.error(
            'BREVO OTP SEND ERROR:',
            mailError.response?.data || mailError.message
          );

          return res.status(503).json({
            message:
              'We could not send the recovery email right now. Please try again shortly.'
          });
        }

        return res.json({
          success: true,
          message:
            'If the account exists, a recovery code will be sent. Check your inbox and spam folder.'
        });

      } catch (err) {
        console.error('RECOVERY OTP REQUEST ERROR:', err);

        return res.status(500).json({
          message:
            'Unable to process the recovery request right now.'
        });
      }
    }
  );

  // STEP 2: Verify OTP.
  app.post(
    '/api/recovery/verify-otp',
    limiter,
    async (req, res) => {
      const email = String(req.body.email || '')
        .trim()
        .toLowerCase();

      const purpose = String(req.body.purpose || '')
        .trim()
        .toLowerCase();

      const otp = String(req.body.otp || '').trim();

      if (
        !email ||
        !['password', 'pin'].includes(purpose) ||
        !/^\d{6}$/.test(otp)
      ) {
        return res.status(400).json({
          message:
            'Enter your email, recovery purpose and 6-digit code.'
        });
      }

      const client = await pool.connect();

      try {
        await ensureRecoveryTable();
        await client.query('BEGIN');

        const result = await client.query(`
          SELECT
            r.user_id,
            r.otp_hash,
            r.expires_at,
            r.attempts
          FROM account_recovery_otps r
          JOIN users u ON u.id::text = r.user_id
          WHERE LOWER(TRIM(u.email)) = $1
            AND r.purpose = $2
          FOR UPDATE OF r
        `, [email, purpose]);

        if (!result.rows.length) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            message: 'Invalid or expired recovery code.'
          });
        }

        const row = result.rows[0];

        if (
          !row.otp_hash ||
          !row.expires_at ||
          new Date(row.expires_at).getTime() <= Date.now() ||
          Number(row.attempts) >= 5
        ) {
          await client.query(
            `DELETE FROM account_recovery_otps
             WHERE user_id = $1 AND purpose = $2`,
            [row.user_id, purpose]
          );

          await client.query('COMMIT');

          return res.status(400).json({
            message:
              'Recovery code expired or attempts exceeded. Request a new code.'
          });
        }

        const expected = digest(
          `${row.user_id}:${purpose}:${otp}`
        );

        if (!safeEqualHex(expected, row.otp_hash)) {
          await client.query(
            `UPDATE account_recovery_otps
             SET attempts = attempts + 1
             WHERE user_id = $1 AND purpose = $2`,
            [row.user_id, purpose]
          );

          await client.query('COMMIT');

          return res.status(400).json({
            message: 'Invalid or expired recovery code.'
          });
        }

        const recoveryToken = crypto.randomBytes(32).toString('hex');

        const tokenHash = digest(
          `verified:${row.user_id}:${purpose}:${recoveryToken}`
        );

        await client.query(`
          UPDATE account_recovery_otps
          SET
            verified_token_hash = $1,
            verified_until = NOW() + INTERVAL '10 minutes',
            otp_hash = NULL
          WHERE user_id = $2 AND purpose = $3
        `, [
          tokenHash,
          row.user_id,
          purpose
        ]);

        await client.query('COMMIT');

        return res.json({
          success: true,
          recoveryToken,
          expiresIn: 600,
          message:
            'Code verified. You may now complete account recovery.'
        });

      } catch (err) {
        await client.query('ROLLBACK');

        console.error('RECOVERY OTP VERIFY ERROR:', err);

        return res.status(500).json({
          message:
            'Unable to verify the recovery code right now.'
        });

      } finally {
        client.release();
      }
    }
  );

  // STEP 3A: Reset password.
  app.post(
    '/api/recovery/reset-password',
    limiter,
    async (req, res) => {
      const email = String(req.body.email || '')
        .trim()
        .toLowerCase();

      const recoveryToken = String(
        req.body.recoveryToken || ''
      ).trim();

      const password = req.body.password;

      if (
        !email ||
        !recoveryToken ||
        typeof password !== 'string' ||
        password.length < 6 ||
        password.length > 128
      ) {
        return res.status(400).json({
          message:
            'Email, recovery token and a password of at least 6 characters are required.'
        });
      }

      const client = await pool.connect();

      try {
        await ensureRecoveryTable();
        await client.query('BEGIN');

        const result = await client.query(`
          SELECT
            r.user_id,
            r.verified_token_hash,
            r.verified_until
          FROM account_recovery_otps r
          JOIN users u ON u.id::text = r.user_id
          WHERE LOWER(TRIM(u.email)) = $1
            AND r.purpose = 'password'
          FOR UPDATE OF r
        `, [email]);

        if (
          !result.rows.length ||
          !result.rows[0].verified_until ||
          new Date(result.rows[0].verified_until).getTime() <= Date.now()
        ) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            message:
              'Recovery verification expired. Request a new code.'
          });
        }

        const row = result.rows[0];

        const expected = digest(
          `verified:${row.user_id}:password:${recoveryToken}`
        );

        if (!safeEqualHex(expected, row.verified_token_hash)) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            message:
              'Invalid recovery verification. Request a new code.'
          });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        await client.query(
          `UPDATE users
           SET password = $1,
               reset_token = NULL,
               reset_token_expires = NULL
           WHERE id::text = $2`,
          [passwordHash, row.user_id]
        );

        await client.query(
          `DELETE FROM account_recovery_otps
           WHERE user_id = $1 AND purpose = 'password'`,
          [row.user_id]
        );

        await client.query('COMMIT');

        return res.json({
          success: true,
          message:
            'Password reset successfully. You can now log in with your new password.'
        });

      } catch (err) {
        await client.query('ROLLBACK');

        console.error('OTP PASSWORD RESET ERROR:', err);

        return res.status(500).json({
          message:
            'Unable to reset the password right now.'
        });

      } finally {
        client.release();
      }
    }
  );

  // STEP 3B: Reset transaction PIN.
  app.post(
    '/api/recovery/reset-pin',
    limiter,
    async (req, res) => {
      const email = String(req.body.email || '')
        .trim()
        .toLowerCase();

      const recoveryToken = String(
        req.body.recoveryToken || ''
      ).trim();

      const newPin = String(req.body.newPin || '').trim();

      if (
        !email ||
        !recoveryToken ||
        !/^\d{4}$/.test(newPin)
      ) {
        return res.status(400).json({
          message:
            'Email, recovery token and a new 4-digit PIN are required.'
        });
      }

      const client = await pool.connect();

      try {
        await ensureRecoveryTable();
        await client.query('BEGIN');

        const result = await client.query(`
          SELECT
            r.user_id,
            r.verified_token_hash,
            r.verified_until
          FROM account_recovery_otps r
          JOIN users u ON u.id::text = r.user_id
          WHERE LOWER(TRIM(u.email)) = $1
            AND r.purpose = 'pin'
          FOR UPDATE OF r
        `, [email]);

        if (
          !result.rows.length ||
          !result.rows[0].verified_until ||
          new Date(result.rows[0].verified_until).getTime() <= Date.now()
        ) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            message:
              'Recovery verification expired. Request a new code.'
          });
        }

        const row = result.rows[0];

        const expected = digest(
          `verified:${row.user_id}:pin:${recoveryToken}`
        );

        if (!safeEqualHex(expected, row.verified_token_hash)) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            message:
              'Invalid recovery verification. Request a new code.'
          });
        }

        const pinHash = await bcrypt.hash(newPin, 10);

        await client.query(
          `UPDATE users
           SET pin = $1
           WHERE id::text = $2`,
          [pinHash, row.user_id]
        );

        await client.query(
          `DELETE FROM account_recovery_otps
           WHERE user_id = $1 AND purpose = 'pin'`,
          [row.user_id]
        );

        await client.query('COMMIT');

        return res.json({
          success: true,
          message: 'Transaction PIN reset successfully.'
        });

      } catch (err) {
        await client.query('ROLLBACK');

        console.error('OTP PIN RESET ERROR:', err);

        return res.status(500).json({
          message:
            'Unable to reset the transaction PIN right now.'
        });

      } finally {
        client.release();
      }
    }
  );
}

module.exports = registerRecoveryOtpRoutes;