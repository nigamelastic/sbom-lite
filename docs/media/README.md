# Demo media

`demo.gif` is the animated terminal demo embedded in the README. It is generated, not hand-edited:

```bash
pip install -r tools/requirements-docs.txt
python tools/make_demo_gif.py
```

The script requires Pillow and the DejaVu Sans Mono font. It renders a deterministic 9-second
animation at 12 fps. The GIF links to [`../architecture.html`](../architecture.html), the
interactive architecture diagram.

GitHub strips `<video>` tags from READMEs, so an animated GIF is the reliable way to show motion in
the repository page. The same story is available as text in the README and as the interactive
diagram.
