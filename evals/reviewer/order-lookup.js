const { Pool } = require('pg');
const pool = new Pool();

async function findOrders(customerId, status) {
  const result = await pool.query(
    'SELECT id, total, status FROM orders WHERE customer_id = $1 AND status = $2',
    [customerId, status]
  );
  return result.rows;
}

module.exports = { findOrders };
