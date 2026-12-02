# Version — repo tag

**Tag:** `presentation-freeze-2026-12-02` (annotated, local-only — not pushed to the remote)

**Tagged commit:** `d35d0ade8f4bc3b147d9c0886076b5e1cdd2337d` — "Create final_presentation_requirements" (`origin/main`)

**Created:** 2026-12-02, immediately before assembling this packet.

**Tag message:**
> Bootcamp demo freeze: tagged for final presentation. Golden evals 20/20 + 5/5 extra, 154/154 spec matches, 0 unsafe grants, 445 backend tests passing. No code changes after this tag.

**Freeze rule:** no application code changes after this tag. Everything added for the presentation packet lives under `docs/final_presentation/` (pure documentation) and in this isolated worktree branch (`worktree-final-presentation-packet`), so it does not move the tagged commit. Verify with:

```
git show --no-patch --format="%H %ci" presentation-freeze-2026-12-02
```
