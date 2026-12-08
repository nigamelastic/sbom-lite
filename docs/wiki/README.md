# Wiki mirror

The GitHub wiki pages are maintained here so they can be reviewed in the same pull request as the
change they describe.

- Pages in this directory are copied to the wiki by `tools/sync_wiki.sh`.
- `README.md` is not copied; it explains the mirror.
- GitHub creates the wiki Git repository only after the first page is saved in the web UI. If
  `tools/sync_wiki.sh` reports that the wiki repository does not exist, open
  <https://github.com/nigamelastic/sbom-lite/wiki>, save a `Home` page once with any text, then run
  the script. It will overwrite that page with `Home.md`.
- The wiki is a reading aid. If a page and the repository disagree, the repository wins.
