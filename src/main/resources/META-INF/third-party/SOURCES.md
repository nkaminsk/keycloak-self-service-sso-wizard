# Distribution notice sources

`recipient-ui-NOTICES.txt` and `admin-ui-NOTICES.txt` are generated independently by
`scripts/write-ui-notices.mjs` during each SPA's production build. They inventory the
non-development packages pinned in that SPA's lockfile, including complete local
LICENSE/COPYING texts and accompanying NOTICE/copyright files. Nested vendored notices
are retained. A dependency can appear here even when tree shaking removes its code.
Builds require the matching installed package versions and fail when a production
package's license is unavailable. Rebuilding needs no network license lookup.

The following upstream texts are retained locally because npm's PatternFly assets
omit them. Only line endings and the final newline are normalized:

- `patternfly-5.4.2-LICENSE.txt`: PatternFly tag `v5.4.2`, commit
  `98daf38b464e21a32fe71d275cca0c3530d46087`,
  [upstream LICENSE.txt](https://github.com/patternfly/patternfly/blob/98daf38b464e21a32fe71d275cca0c3530d46087/LICENSE.txt).
  LF SHA256: `afc12cbdb54b4ee09bc1b9b19feadb4f424e46a47f64860e9941606e18e12703`.
  The generator's fallback applies only to `@patternfly/patternfly@5.4.2`.
- `RedHatFont-OFL.txt`: Red Hat's font repository, commit
  `6bb1048a6402b0076ea04f42951ec66263cd1437`,
  [upstream LICENSE](https://github.com/RedHatOfficial/RedHatFont/blob/6bb1048a6402b0076ea04f42951ec66263cd1437/LICENSE).
  LF SHA256: `56ea4f0f695aed879c3186d5d5fab2072a1c0423209f2aa9a2c910711074702a`.
  The packaged Red Hat Display, Text and Mono WOFF2 name tables identify SIL OFL 1.1
  and credit `Copyright 2021 The Red Hat Project Authors
  (https://github.com/RedHatOfficial/RedHatFont)`. Each generated UI notice retains
  that attribution alongside the complete upstream license, its Red Hat copyright
  and Reserved Font Name. The font files are unchanged. PatternFly's icon font is
  covered by its separate MIT notice.

