# Fonts

The web app uses the same three faces as the NETMapper website:

| Face | Use | File in `frontend/public/fonts/` |
|---|---|---|
| Source Sans 3 | UI and body text | `source-sans-3/SourceSans3VF-Upright.ttf.woff2` (variable, weights 200 to 900) |
| Source Serif 4, 600 | Page titles and KPI numbers only | `source-serif-4/SourceSerif4Display-Semibold.ttf.woff2` (the Display optical size) |
| IBM Plex Mono, 400 | MACs, IPs, ports, interface names, code | `ibm-plex-mono/IBMPlexMono-Regular-Latin1.woff2` (Latin-1 subset from IBM) |

The files are vendored, not installed from npm. They are the makers' own
release files, unmodified, and byte for byte the same as the website's
copies. The `@font-face` rules are at the top of `frontend/src/index.css`.
`frontend/index.html` preloads the sans and the serif file. The theme
(`frontend/src/theme/tokens.ts`, `FONT`) names the faces with system
fallbacks.

The app makes no call to a font CDN, so it works on air-gapped installs and
the CSP keeps `font-src 'self'`. The frontend image copies
`frontend/public/` into the build, so the files ship in the image.

## Origin and licence

| Face | Maker | Country | Licence | Licence file |
|---|---|---|---|---|
| Source Sans 3 | Adobe | US | SIL OFL 1.1, Reserved Font Name "Source" | `source-sans-3/LICENSE.md` |
| Source Serif 4 | Adobe | US | SIL OFL 1.1, Reserved Font Name "Source" | `source-serif-4/LICENSE.md` |
| IBM Plex Mono | IBM | US | SIL OFL 1.1, Reserved Font Name "Plex" | `ibm-plex-mono/LICENSE.txt` |

The files are not subset or converted. A changed file would be a Modified
Version under the OFL, and the Reserved Font Names would then apply.

## Sources

| Face | Release | Archive | Archive sha256 |
|---|---|---|---|
| Source Sans 3 | [adobe-fonts/source-sans 3.052R](https://github.com/adobe-fonts/source-sans/releases/tag/3.052R) | `WOFF2-source-sans-3.052R.zip`, file `WOFF2/VF/SourceSans3VF-Upright.ttf.woff2` | `d7f6724027fe5ca0bab44d6121284f1fa8f66dec5f2864aa969aed347041ac95` |
| Source Serif 4 | [adobe-fonts/source-serif 4.005R](https://github.com/adobe-fonts/source-serif/releases/tag/4.005R) | `source-serif-4.005_WOFF2.zip`, file `source-serif-4.005_WOFF2/TTF/SourceSerif4Display-Semibold.ttf.woff2` | `af10e80dcd2296748b04cb9917db9f7ba0ae65101165fd2f0c16b9812d9abd28` |
| IBM Plex Mono | [IBM/plex @ibm/plex-mono@2.5.0](https://github.com/IBM/plex/releases/tag/%40ibm%2Fplex-mono%402.5.0) | `ibm-plex-mono.zip`, file `ibm-plex-mono/fonts/split/woff2/IBMPlexMono-Regular-Latin1.woff2` | `6d23f01257663d8cc49a0d64c22ced630b79e0e2a0ac08a0da86e9a38bbc481c` |

The Adobe licence files come from `LICENSE.md` at the same release tag in
each repository. The IBM licence file is `ibm-plex-mono/LICENSE.txt` from
the archive.

## Checksums

`frontend/public/fonts/SHA256SUMS` holds the sha256 of each font file.
`frontend/src/__tests__/fonts.test.ts` checks them in the unit tests, and
checks that each licence file is present. To check them by hand:

```bash
cd frontend/public/fonts && sha256sum -c SHA256SUMS
```

## Updating a font

1. Download the new release archive from the maker's GitHub release.
2. Record the archive sha256 in the table above.
3. Copy the same file, unmodified, into `frontend/public/fonts/`.
4. Update `SHA256SUMS` and the file names in `frontend/src/index.css` and
   `frontend/index.html`.
5. Run `npm test -- --run` and `npm run build`, then look at a page in light
   and dark mode.
6. Make the same change on the website, so both keep the same files.
