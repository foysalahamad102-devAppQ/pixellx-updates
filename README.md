# pixellx-updates

Pixellx Pro update feed (`update.json`) and delta patches.

Patches are hosted on GitHub Releases, not Drive (Drive direct links
returned 404 on the phone). To publish a new patch:

1. `python3 make-github-patch.py <patch-file> <name>` (e.g. `v40-to-v41`)
2. Push `patches/<name>/` — the publish-patch workflow decodes the
   base64 chunks, verifies size/SHA-256 and uploads a release asset.
3. Set `patchUrl` in `update.json` to
   `https://github.com/foysalahamad102-devAppQ/pixellx-updates/releases/download/patch-<name>/<patch-file-name>`
