# Skill: Source-to-Sink Taint Tracking
- **Objective**: Identify untrusted user inputs reaching critical sinks without sanitization.
- **Sinks**: `eval()`, `exec()`, `fs.readFile()`, raw SQL queries, unescaped HTML render calls.
- **Checklist**:
  1. Validate parameter boundaries.
  2. Ensure strict type enforcement on path traversal targets.
