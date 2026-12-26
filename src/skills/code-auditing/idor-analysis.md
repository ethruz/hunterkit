# Skill: Insecure Direct Object Reference (IDOR) Detection
- **Objective**: Identify endpoints or functions where user input references internal objects (records, files, user IDs) directly without verifying authorization.
- **Checklist**:
  1. Trace whether object IDs (e.g., `req.params.id`, `userId`, `documentId`) are pulled directly from client requests.
  2. Verify if the database query or file lookup validates that the requesting session owns or has permission to access the target object.
  3. Flag any missing role-based or ownership checks before returning data or executing mutations.
