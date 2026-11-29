<!--
Risk block first (CLAUDE.md "Pull requests"). Score from the diff; level = highest factor.
Low:    ![Risk: Low](https://img.shields.io/badge/risk-low-2ea44f?style=for-the-badge)       + [!TIP]     🟢
Medium: ![Risk: Medium](https://img.shields.io/badge/risk-medium-d29922?style=for-the-badge) + [!WARNING] 🟡
High:   ![Risk: High](https://img.shields.io/badge/risk-high-cf222e?style=for-the-badge)     + [!CAUTION] 🔴  (add "Before merge:")
-->
![Risk: Medium](https://img.shields.io/badge/risk-medium-d29922?style=for-the-badge)

> [!WARNING]
> **Medium risk**: <what can break, and for whom>.
> **Rollback:** <exact rollback>.

| Factor | Level | Why |
|--------|:-----:|-----|
| Blast radius | 🟡 | |
| Sensitive area | 🟢 | |
| Rollback | 🟢 | |
| Detection | 🟢 | |
| Deploy coupling | 🟢 | |

---

## Summary

Closes #

## Verification
- [ ] `scripts/ci-local.sh` passes
- [ ] Bug fix: a test fails before and passes after
- [ ] No test, assertion or CI rule weakened
- [ ] Security-sensitive area touched → `docs/SECURITY-NOTES.md` checked / updated
