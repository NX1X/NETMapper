# Accessibility widget (Sienna) and back to top

The web app loads the Sienna accessibility widget on every screen,
including the sign-in screen. Its button sits at the bottom left. The
widget lets a user change text size, line height, letter spacing,
contrast, saturation and the font (a dyslexia font), and more. It is the
same widget, with the same files, as on the NETMapper website.

The files are vendored, not installed from npm. The app loads nothing from
another host, so the widget also works on air-gapped installs.

## Files

All files are in `frontend/public/vendor/sienna/`. The frontend image copies
`frontend/public/` into the build, so the files ship in the image. They are
byte for byte the same as the website's copies.

| File | What it is | sha256 |
|---|---|---|
| `sienna.js` | The widget (release file) | `47fd92698b1b60e752d14fb2331683491675d6af9f06007cd4523f0be7ea7846` |
| `sienna.js.sha256` | The checksum file of the release | `65548bcc0dc566085615ecb4033a7f8bde99eb623a444a773656862eaca3fbab` |
| `LICENSE` | MIT licence of Sienna (release file) | `33be17cb97c4056ed32ec14e17c7b507e59a0a1db65c12581b6b6424c0866ec9` |
| `fonts/OpenDyslexic-Regular.woff2` | Dyslexia font | `0441bc21071e42db57c217f93fbc48d3b55a2987c02814c94dc93621c42e8695` |
| `fonts/OpenDyslexic-Regular.woff` | Dyslexia font, older format | `7465efa8054da355ee52d1c0404bab60cb2fe1eabfc1cfcecfc37679be4ecb58` |
| `fonts/OFL.txt` | SIL Open Font License 1.1 of the font | `caafcccfb70fc72458fcbda812ec8f0a06cb300cbabb87eabbb30b946124394b` |

Total size: 520,977 bytes (`sienna.js` is 296,960 bytes). The browser loads
`sienna.js` on every page and a font file only when a user turns on the
dyslexia font.

`frontend/src/__tests__/sienna.test.ts` checks each sha256 in the unit
tests. To check the widget by hand:

```bash
cd frontend/public/vendor/sienna && sha256sum -c sienna.js.sha256
```

## Origin and licence

- Sienna: release
  [`v2.1.0-nx1x.2`](https://github.com/NX1X/Sienna-Accessibility-Widget/releases/tag/v2.1.0-nx1x.2)
  of [NX1X/Sienna-Accessibility-Widget](https://github.com/NX1X/Sienna-Accessibility-Widget).
  That repository is a copy of upstream
  [bennyluk/Sienna-Accessibility-Widget](https://github.com/bennyluk/Sienna-Accessibility-Widget)
  2.1.0 by Benny Luk, under the MIT licence (`LICENSE`, "Copyright 2025
  Benny Luk"). The release assets `sienna.js`, `sienna.js.sha256` and
  `LICENSE` have the sha256 values in the table above.
- Dyslexia font: `OpenDyslexic-Regular.woff2` and `.woff` from
  [antijingoist/opendyslexic](https://github.com/antijingoist/opendyslexic),
  commit `77bda89f3f2069c78d81d33de43b461c2de6c48e`, folder `compiled/`.
  `fonts/OFL.txt` is `OFL.txt` from the same commit. The font is under the
  SIL Open Font License 1.1. The files are not subset or converted.

Do not take files from npm `sienna-accessibility` 2.2.0 or later: those
releases have a proprietary licence.

## How the app loads it

- `frontend/index.html` has one deferred `<script>` tag for
  `/vendor/sienna/sienna.js`, after the app's own script. The options are
  `data-asw-lang="en"`, `data-asw-position="bottom-left"` and
  `data-asw-offset="20,20"`, the same as the website.
- The colours of its button are in `frontend/src/index.css`. The button uses
  the primary button colours of the active mode (`--nm-brand`,
  `--nm-on-brand`, `--nm-brand-hover`) and the app's focus ring. It is at
  least 44 px. Sienna has no option for the colours of its menu panel, so
  the panel keeps its own light colours in dark mode.
- The nav drawer has bottom padding, so its last item can scroll clear of
  the widget's button.

## Content-Security-Policy

The widget needs no change to the policy in `frontend/index.html` and
`frontend/nginx.conf`:

- `script-src 'self'`: `sienna.js` is a same-origin file. It has no inline
  script and uses no `eval` or `new Function`.
- `style-src 'self' 'unsafe-inline'`: Sienna adds `<style>` elements and
  `style` attributes at run time. The policy already allows this for MUI
  (emotion). A hash cannot cover Sienna's generated CSS.
- `img-src 'self' data:`: Sienna's big cursor uses `data:` images.
- `font-src 'self'`: the dyslexia font comes from `/vendor/sienna/fonts/`.
  Sienna builds the font URL from the URL of its own script.
- `connect-src 'self'`: Sienna calls no network endpoint. Its menu has a
  link to the upstream GitHub page, which loads nothing until someone
  clicks it.

## Storage

Sienna saves the user's settings in `localStorage` under
`asw-user-settings`. Only if `localStorage` throws does it use the cookie
`__Host-asw-user-settings` instead. The data stays in the browser and holds
no account data.

## Service worker

`frontend/public/sw.js` does not precache the widget. The first page load
fetches it, and the cache-first rule for static files then keeps it in the
cache. So after an update of the files, bump `CACHE_NAME` in `sw.js`, or
installed apps keep the old copy.

## Known limits

- Text size: Sienna sets a pixel `font-size` on the text elements that are
  on the screen when the user picks a size. Text that the app renders
  later, for example after a page change, keeps the normal size until the
  user picks the size again. Browser zoom (Ctrl and +) scales every page.
- Sienna's button and menu use `z-index: 500000`, so they are above every
  app layer, including dialogs. While a MUI dialog is open, the dialog
  keeps keyboard focus and hides the rest of the page from screen readers,
  so use the widget before or after the dialog.
- Contrast and saturation filters apply to the `html` element. A filter on
  the root element does not change how fixed elements (the top bar, the
  drawer, dialogs) are placed.

## Updating Sienna

1. Download the newer `-nx1x.<n>` release assets (`sienna.js`,
   `sienna.js.sha256`, `LICENSE`) from NX1X/Sienna-Accessibility-Widget.
2. Run `sha256sum -c sienna.js.sha256` and compare each asset with the
   digest that GitHub shows for it.
3. Copy the files, unmodified, into `frontend/public/vendor/sienna/`.
   Use the same files as the website.
4. Update the table above and `SHA256` in
   `frontend/src/__tests__/sienna.test.ts`.
5. Bump `CACHE_NAME` in `frontend/public/sw.js`.
6. Run the frontend tests and check the widget in light and dark mode.

## Back to top

A "back to top" button (`frontend/src/components/BackToTop.tsx`, bottom
right) appears after the window is scrolled down by more than 400 px. It is
mounted once in `frontend/src/components/Layout.tsx`, so it is on every
screen after sign-in. Its accessible name is "Back to top". It scrolls to
the top, at once when the user prefers reduced motion, and then moves
keyboard focus to the main content. It sits below dialogs, the drawer and
snackbars.
