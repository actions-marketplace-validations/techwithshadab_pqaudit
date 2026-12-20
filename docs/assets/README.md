# Brand assets

Every figure in this repository is generated from source so it stays in step
with the tool. When a policy pack is added or a score changes, edit the data at
the top of the generator and re-run it; no image editor is involved.

```bash
python3 scripts/make_assets.py docs/assets
```

| File | Size | Used by |
|---|---|---|
| `pqaudit-og-card.*` | 1200x630 | Social preview for the docs site and the GitHub repository |
| `pqaudit-architecture-overview.*` | 1600x900 | README hero and docs home |
| `pqaudit-scoring-v2-model.*` | 1600x940 | Scoring v2 guide |
| `pqaudit-ai-agentic-pqc.*` | 1600x900 | AI and agentic guide |
| `pqaudit-terminal-demo.*` | 1000x771 | README and docs home |

**SVG or PNG?** The documentation site uses the `.svg` files, which stay crisp at
any zoom. The README uses the `.png` files, because GitHub serves `.svg` from
`raw.githubusercontent.com` as `text/plain` and will not render it inside an
`<img>` tag.

**GitHub social preview** is a repository setting rather than a file: upload
`pqaudit-og-card.png` under Settings, General, Social preview.

## Design rules

These are not style preferences; they are why the figures look the way they do.

1. **Colour is semantic, never decorative.** Red, amber and green mean risk
   severity and nothing else. Structure is neutral slate and a single cyan
   accent carries brand and flow. An earlier version used four different hues
   for the four pipeline stages, which spent the risk palette on decoration and
   taught the reader the wrong code in a tool whose entire job is risk.
2. **Connectors live in the gutters** between panels, inset from both edges,
   and never touch or overlap a panel border.
3. **Panels size to their content.** Heights are computed from the wrapped text
   rather than hardcoded, so nothing is clipped when copy changes.
4. **One typographic scale:** eyebrow, title, item, detail.
5. **Everything on an 8px grid.**

**The terminal demo** is rendered from `terminal-demo.txt`, a real captured
transcript, so the animation cannot drift from what the tool actually prints.
To rebuild the animated GIF:

```bash
PQAUDIT_FRAME_DIR=/tmp/frames python3 scripts/make_assets.py docs/assets
cd /tmp/frames && for f in f*.svg; do rsvg-convert -w 1000 "$f" -o "${f%.svg}.png"; done
convert -delay 14 -loop 0 f0*.png -layers OptimizeTransparency -colors 64 \
  docs/assets/pqaudit-terminal-demo.gif
```
