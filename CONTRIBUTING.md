# Contributing to WebSentinel

This guide covers what a contributor actually needs: how to add a detector,
how to add a payload to the attack corpus, how to document a blind spot, how to
run the benchmark suite, and how to add a dashboard route with the right RBAC.

Before anything else:

    git clone https://github.com/deepak388301/WebSentinel.git
    cd WebSentinel
    npm install
    cp .env.example .env      # then edit .env — see the Production Checklist in README.md
    npm run migrate           # apply Drizzle migrations
    npm test                  # 50/50 should pass

## 1. Adding a detector

Detectors live in `src/detectors/`. Create a new file, for example
`src/detectors/ldap_injection.js`, and export a single function:

    /**
     * @param {object} data — the canonical request object from the parser
     * @returns {object|null} — a finding, or null if nothing matched
     */
    export function detect(data) {
      return {
        attack_type: "LDAP Injection",
        confidence: "High",              // "Low" | "Medium" | "High" | "Very High"
        evidence: "what specifically matched",
        mitre_technique: "T1190",        // optional — CVSS/VAPT layer uses this
        recommendation: "how to fix it",
      };
    }

The `data` object has: `json`, `form`, `xml`, `multipart`, `headers`, `query`,
and `raw`. Scan all leaf string values — not just `raw.payload`.

Register the detector in `src/detection/index.js` (add it to the detector list).
Add unit tests in `tests/detectors/<your-detector>.test.js`.

When you add a detector, also add a few payloads to the attack corpus so it
gets tested too.

## 2. Adding a payload to the attack corpus

Open the relevant corpus file in `tests/attack_corpus/` and add the payload:

    export const LDAP_PAYLOADS = [
      "*)(uid=*))(|(uid=*",
      "admin)(&(password=*))",
      // ...
    ];

Run `npm test -- tests/attack_corpus` to check detection. If the payload is
missed:

- the detector should catch it → improve the detector, re-run;
- the detector intentionally doesn't → add it to `KNOWN_BLIND_SPOTS` with a reason.

Never delete a payload from the corpus to make a test pass.

## 3. Documenting a blind spot

`KNOWN_BLIND_SPOTS` lives next to the corpus. Format:
`"<attack_type>::<payload>"`. Add a one-line reason to
`docs/attack-coverage.md` under **Documented blind spots**.

## 4. Running the benchmark suite

    npm run benchmark           # both corpora + regenerate docs/detection-benchmark.md
    npm run benchmark:bypass    # bypass corpus only
    npm run benchmark:fp        # false-positive corpus only

CI fails if a bypass payload is missed and not documented, or a false positive
appears that is not in `KNOWN_FALSE_POSITIVES`.

## 5. Adding a dashboard route (with the right RBAC)

Routes live in `src/routes/`. Every mutating route must be:

1. authenticated — `requireAuth`
2. role-checked — `requireRole("admin")` or `requireRole("analyst", "admin")`
3. CSRF-protected — `csrfProtect`

Example:

    import { Router } from "express";
    import { requireAuth, requireRole } from "../middleware/auth.js";
    import { csrfProtect } from "../middleware/csrf.js";

    const router = Router();

    router.get("/", requireAuth, async (req, res) => { /* read */ });

    router.post("/",
      requireAuth, requireRole("analyst", "admin"), csrfProtect,
      async (req, res) => { /* mutate */ });

    router.delete("/:id",
      requireAuth, requireRole("admin"), csrfProtect,
      async (req, res) => { /* admin-only */ });

    export default router;

Role matrix: `viewer` read-only; `analyst` can triage/suppress; `admin` can
also manage targets/settings/users/alert channels. Return 403 for insufficient
role, 401 for unauthenticated. Add a role-matrix test for every mutating route.

## 6. Adding a migration

Schema lives in `src/db/schema.js`. After editing:

    npm run db:generate
    npm run migrate
    npm run migrate:down

Every migration must round-trip (migrate → down → migrate). Never edit an
applied migration — add a new one.

## 7. Running the full test suite

    npm test
    npm run test:watch
    npm run lint
    npm run build

CI runs: `npm ci`, `npm run lint`, `npm run build`, `npm run migrate`,
`npm test`, and the benchmark suite against PostgreSQL.

## 8. Commit conventions

`feat:` new feature · `fix:` bug fix · `docs:` docs · `chore:` config/CI ·
`test:` tests · `refactor:` no-behavior-change refactor. One logical change
per commit.

## 9. What not to do

- Do not commit `.env`, `credentials.json`, `token.json`, `instance/`, `*.db`,
  `venv/`, `node_modules/`, or any secret.
- Do not remove a payload from the attack corpus to make a test pass.
- Do not weaken a detector without documenting the trade-off in
  `docs/bypasses.md`.
- Do not add a new dependency without a reason.
- Do not bypass the parser — detectors receive the canonical object.

## 10. Where to ask

- Bugs / features — open a GitHub issue.
- Design questions — open a discussion or an issue with the `question` label.
- Security issues — follow `SECURITY.md` (do not open a public issue).

---

