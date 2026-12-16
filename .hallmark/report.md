# WiFi Sentinel UI redesign

## Direction

- **Product:** WiFi Sentinel reads local Wi-Fi capture and session data for analysts.
- **Character:** measured, precise, quietly alert.
- **World:** a field notebook beside a network instrument, ink surfaces with jade signal.
- **Moments:** the real session activity chart and evidence-rich detection tables.
- **Signature:** a narrow jade rule marks the current analysis route.

## Before

- The dashboard already showed live project data and kept its API meaning clear.
- The shell had useful routes and a local Noto Serif display face.
- Competing palettes lived in `backend/app/static/app.css` and `design.css`; typography mixed sans-serif copy with serif headings.
- Navigation, mode badges, and table headings used tracked or uppercase labels; charts added a radial wash and decorative status motion.
- The app router focused the main area during the initial load, skipping the keyboard skip link.

## Changed

- Added one token sheet for both themes, including surfaces, text, semantic network states, focus, motion, and typography.
- Applied the local serif face across the interface; code and diagnostics stay monospace.
- Quieted cards, forms, tables, charts, and dialogs. Kept colour where it carries class or backend state.
- Reworked hover and focus states and adjusted narrow layouts.
- Kept focus on the content after route changes, while the first load leaves keyboard focus at the skip link.
- Updated a few all-caps labels to sentence case. The API, routes, polling, uploads, and business operations remain as before.

## Verification

- Served Chromium review: all 8 routes opened at 1440, 1024, 768, 390, and 320 px; document width did not exceed the viewport.
- The first Tab at 320 px lands on the visible skip link with a focus outline.
- CSS parsed with `tinycss2`; `git diff --check` passed.
- `python3 -m pytest -q tests/test_awid_presence.py`: 5 passed.
- The full pytest suite stops during collection because `PySide6.QtWidgets` and `PySide6.QtCore` are not installed in the active environment. The FastAPI/static app has no frontend build, Node, ESLint, or package manifest, so there is no frontend build/lint command to run. Hallmark's Node sloplint is also unavailable; browser checks and the static CSS audit were used.
- No backend files, API endpoints, or business logic changed. The existing user modifications in other project areas were preserved.

## Screenshots

- Before: `before/dashboard-dark.png`
- After, dark: `after/dashboard-dark.png`
- After, light: `after/dashboard-light.png`
- Route captures: `after/routes/`
- Browser measurements: `after/browser-checks.json`
