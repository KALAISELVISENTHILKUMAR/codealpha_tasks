# Secure Coding Review Checklist

Use this as a starting point, not as a substitute for a threat model or framework-specific guidance.

## Input and validation
- [ ] Identify trust boundaries and validate type, length, format, and allowed values at entry points.
- [ ] Prefer allowlists tied to explicit business rules; reject invalid values clearly.
- [ ] Treat validation as separate from injection prevention and output encoding.
- [ ] Bound resource-heavy inputs and avoid logging sensitive values.

## Database access
- [ ] Use parameterized queries for all user-controlled values.
- [ ] Never construct SQL values with interpolation, concatenation, or formatting.
- [ ] Restrict dynamic identifiers to fixed allowlists; parameters generally cannot bind identifiers.
- [ ] Use least-privilege database accounts and safe error handling.

## Output and secrets
- [ ] Use context-aware output encoding or trusted auto-escaping templates.
- [ ] Avoid mixing untrusted data into HTML, JavaScript, CSS, or URLs without the proper encoder.
- [ ] Use constant-time comparison primitives for secret tokens where applicable.
- [ ] Generate, store, transmit, expire, and rotate secrets using established platform mechanisms.
- [ ] Keep secrets out of source control, logs, screenshots, and examples.

## Verification and delivery
- [ ] Add tests for both accepted and rejected boundary cases.
- [ ] Test safe behavior without requiring production credentials or services.
- [ ] Record evidence, impact, severity rationale, remediation, and residual risk.
- [ ] State scope and limitations; do not imply systems were tested when they were not.
- [ ] Re-run tests and review repository contents before delivery.
