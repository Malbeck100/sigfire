## Summary
<!-- What does this PR add or fix? Link the issue if applicable, e.g. Closes #12 -->

## Checklist
- [ ] Zero new runtime dependencies (`package.json` `dependencies` remains empty)
- [ ] Constant-time comparison (`safeEqualString` or `crypto.verify`) used for signature verification
- [ ] Verified against the provider's official documentation (link included in `docsUrl`)
- [ ] Added unit tests + official spec vector / negative tests
- [ ] `npm run typecheck && npm test` passes locally
