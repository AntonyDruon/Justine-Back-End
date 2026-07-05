const bcrypt = require('bcryptjs');
const db = require('./config/db');

async function createAdmin() {
  try {
    const email = 'admin@justine.fr';
    const plainPassword = 'AdminJustine2026!';
    const passwordHash = await bcrypt.hash(plainPassword, 10);

    const sql = `
      INSERT INTO admins (email, password_hash, role)
      VALUES (?, ?, ?)
    `;

    await db.execute(sql, [email, passwordHash, 'admin']);

    console.log('Admin créé avec succès');
    console.log('Email :', email);
    console.log('Mot de passe :', plainPassword);

    process.exit(0);
  } catch (error) {
    console.error('Erreur création admin complète :', error);
    console.error('Message :', error?.message);
    console.error('Code :', error?.code);
    console.error('SQL Message :', error?.sqlMessage);
    process.exit(1);
  }
}

createAdmin();