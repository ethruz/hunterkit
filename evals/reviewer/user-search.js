const { Pool } = require('pg');
const pool = new Pool();

async function searchUsers(term) {
  const sql = "SELECT id, name, email FROM users WHERE name LIKE '%" + term + "%' LIMIT 50";
  const result = await pool.query(sql);
  return result.rows;
}

module.exports = { searchUsers };
