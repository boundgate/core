# Boundgate artwork

The product artwork: the mark (a boundary with a gateway in its lower edge) and the wordmark (the mark
followed by "Boundgate" in Source Sans Pro Semibold, converted to outlines so it needs no font). These files
are the reference; every copy below must stay byte-identical to them.

| File | Use | Copies |
|---|---|---|
| `boundgate-mark.svg` | mark alone, accent `#D4501F`, for dark backgrounds | web GUI `src/opnsense/www/themes/slate/build/images/icon-logo.svg` (collapsed menu, host menu); website `assets/img/boundgate-mark.svg` |
| `boundgate-wordmark-light.svg` | wordmark for dark backgrounds: mark `#D4501F`, text `#ECECEC` | web GUI `themes/slate/build/images/default-logo.svg` (top bar, login page); website `assets/img/boundgate-wordmark-light.svg` (header, footer, social image); documentation `docs/assets/images/logo.svg` (header) |
| `boundgate-wordmark-dark.svg` | wordmark for light backgrounds: mark `#C03E14`, text `#2B3339` | website `assets/img/boundgate-wordmark-dark.svg`; print and light-background use |
| `favicon.svg` | favicon: white mark on a `#C03E14` rounded tile | website `favicon.svg` |
| `favicon.png` | the same favicon, 64 x 64 px (browsers scale it to 16 and 32 px) | web GUI `themes/slate/build/images/favicon.png` (all GUI pages, login and error pages); website `favicon.png`; documentation `docs/assets/images/favicon.png` |

Colours: `#D4501F` is the mark colour on dark surfaces (the navy top bar and side menu). On light surfaces
and as a tile behind white the darker accent `#C03E14` is used, for contrast (white on `#C03E14` is 5.3:1).
Both are the brand accent of `assets/brand-tokens.css` on the website (`--bg-accent-mark`, `--bg-accent`).

The boot loader shows an ASCII version of the mark (`src/root/boot/lua/logo-boundgate.lua.in`) next to the
"Boundgate" brand (`src/root/boot/lua/brand-boundgate.lua`). The default captive portal template carries no
product artwork: guests see the operator's network, not the firewall product.
