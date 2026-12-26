#!/usr/bin/env python3
"""Chunk a Pixellx delta patch for GitHub hosting.

Usage: python3 make-github-patch.py <patch-file> <name>
Example: python3 make-github-patch.py Pixellx-Pro-v40-to-v41.patch v40-to-v41

Creates patches/<name>/part-*.b64 + meta.json in this repo. Push them;
the publish-patch workflow decodes, verifies SHA-256/size and uploads
the patch as a GitHub Release asset. Public download URL:
https://github.com/foysalahamad102-devAppQ/pixellx-updates/releases/download/patch-<name>/<patch-file-name>
Put that URL in update.json as patchUrl. Do not use Drive for patches.
"""
import base64, hashlib, json, os, sys
src, name = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()
b64 = base64.b64encode(data).decode()
lines = [b64[i:i+100] for i in range(0, len(b64), 100)]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "patches", name)
os.makedirs(out, exist_ok=True)
for idx in range(0, len(lines), 9000):
    with open(os.path.join(out, "part-%03d.b64" % (idx // 9000)), "w") as f:
        f.write("\n".join(lines[idx:idx+9000]) + "\n")
meta = {"tag": "patch-" + name, "asset": os.path.basename(src),
        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
with open(os.path.join(out, "meta.json"), "w") as f:
    f.write(json.dumps(meta, indent=1) + "\n")
print(json.dumps(meta))
