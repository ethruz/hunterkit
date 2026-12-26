# Skill: SQL Injection (SQLi) Detection
- **Objective**: Identify raw string concatenation or unparameterized queries interacting with database drivers.
- **Sinks**: `query()`, `execute()`, template literals (`db.query(`SELECT * FROM users WHERE id = ${userId}`)`) passed to databases.
- **Checklist**:
  1. Trace user input flowing into database query construction.
  2. Ensure parameterized queries or ORM query builders (e.g., `db.query('SELECT * FROM users WHERE id = ?', [userId])`) are used exclusively.
  3. Flag any raw string interpolation in database commands.
