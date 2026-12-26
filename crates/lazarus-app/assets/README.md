01B.5: единый canvas 24×24 / stroke 1.8; отображение 18×18 по центру 32×32.
`star-filled.svg` — заполненный вариант той же геометрии, жёлтый в активном
состоянии. Info имеет отдельную точку и центрированную ножку. Общие состояния,
focus и tooltips реализованы в IconButton; логотип/PNG/ICO не менялись.

Пиктограммы `up.svg`, `down.svg`, `power.svg` — оригинальные компактные знаки
приоритета и включения способов WoL (01B.4B), без сторонних ресурсов.
# Network actions (01B.3A)

01B.3B reuses these actions and Info; `star.svg` is an original matching
24×24 / 1.8-unit outline for the favorite toggle, tinted by state.

`plus.svg`, `pencil.svg`, `copy.svg`, `trash.svg`, `lock.svg` are original Lazarus line
drawings on a shared 24×24 viewBox (1.8-unit stroke). No third-party icon set.
The shared IconButton centers and theme-tints them; tooltips and keyboard focus
are provided by the application, not baked into the SVGs.

# Lazarus visual assets

Original project geometry. No external logo or icon pack is used.
The Lazarus logo and these project assets are covered by the MIT License in
the repository root. Third-party components keep their own licenses.

The open hexagonal contour represents an access boundary; its gap leads to
a separate remote node. The amber rising ray represents awakening and is centered
inside the contour. There is no background polygon: outside and between the
colored shapes the SVG, PNG and all ICO frames are transparent.
Sun/moon, Info and Close are original compact geometric controls, not font glyphs.

- `lazarus.svg`: source of truth, 64 × 64 vector canvas.
- `lazarus.png`: 256 × 256 transparent window image.
- `lazarus.ico`: PNG-backed 32-bit frames at 16, 20, 24, 28, 32, 40, 48, 56, 64,
  96, 128 and 256 pixels. Embedded as resource 1 by the installed Windows SDK `rc.exe`.
- `generate-icon.ps1`: reproducible Windows System.Drawing conversion of SVG
  polygons, 4× supersampling; no installation, downloads or Python packages.

Run from any directory with Windows PowerShell:

```powershell
& '.\crates\lazarus-app\assets\generate-icon.ps1'
```

Slint `Window.icon` supplies the portable image. The Windows-only module sets
small and large native window icons from the embedded ICO after initial backend
property synchronization (one-shot 100 ms timer, no polling or background service).
This avoids Winit's initial-window path only installing the small icon. Shared
resource handles remain owned by Windows for the module lifetime.