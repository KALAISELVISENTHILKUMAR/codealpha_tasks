# Reflection

This exercise reinforced that security fixes depend on context: parameter binding protects SQL values, while HTML encoding protects a specific rendering context. Neither is interchangeable with input validation. A strict input contract improves predictable behavior, and constant-time comparison is a narrow tool for comparing secret tokens—not a complete authentication system.

A useful next step for a real project would be to map trust boundaries and data flows with the project owner, inspect the actual database driver and templating framework, and add regression tests around the real routes and authorization rules. This repository does not perform that real-project audit; all findings here are deliberately constructed teaching examples.
