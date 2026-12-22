# The ducksinarow.dev website

This `gh-pages` branch is the website of Ducks in a Row, served by GitHub Pages
at https://ducksinarow.dev. It shares no history with `main`, which holds the
product and is rewritten by the release process on every release. Nothing here
ships in the product.

Plain HTML and one stylesheet. There is no build step: what is on this branch is
what is served.

## Rules

- **No trackers and no scripts, with one exception.** The product promises that nothing phones home,
  and its website keeps the same promise. The sign-up form needs no exception: it
  is a plain HTML form that posts to our own list server, `lists.ducksinarow.dev`.
  Nor does the `<script type="application/ld+json">` block in the home page's head:
  it is structured data for search engines, and browsers never execute that type.
  The one exception is the buy page: `buy.html` loads Paddle.js from `cdn.paddle.com`
  and runs `/assets/buy.js`, and they run only there. Apart from those two and the
  JSON-LD block, no `<script` element is allowed on the site, and no other page may load
  a script.
- **Every request stays on this domain, with one exception.** Fonts and images are served from
  `/assets`, never from a font service or a CDN. The one exception is the buy page: it loads
  Paddle.js from `cdn.paddle.com`, as Paddle's documentation says to, and Paddle's script then makes
  its own requests, which are not yet measured (see the gap in `privacy.html`). No other page may make a
  request off the domain. The site sets no Content Security Policy, and none is to be added. The text face is Inter, the European
  Commission's web typeface, as a variable font with the latin, latin-ext, greek and
  cyrillic subsets, enough for every official EU language (from
  `@fontsource-variable/inter` 5.3.0); code and labels use JetBrains Mono, latin
  subset. Both are under the SIL Open Font License; their licence files sit beside
  them and must stay there.
- **`buy.js` holds no sandbox values.** Never commit a sandbox token or a sandbox price id
  to `assets/buy.js`. The token check refuses anything that is not a live token, so a
  `test_` token cannot run there; the live token and live price ids exist only after
  Paddle approves the account.
- **One header and one footer.** Every page carries the same header and footer,
  copied from `index.html`. Change them on every page together.
- **English only, read through the browser's translation.** The site has no translated
  pages; readers in other languages use their browser's built-in translation, so mark what
  it must leave alone with `translate="no"`. That is every `<code>` and `<pre>`, the names
  Ducks in a Row, Haruspex Systems B.V., Business Source License 1.1, Apache License 2.0
  and GitHub Discussions, and dashboard labels such as `Settings` or a card's
  name, because the dashboard itself is in English. In running text wrap the name in
  `<span translate="no">`. `site.css` lets the header wrap and long words break so a
  translated page never scrolls sideways; check a new layout with longer words on a phone.
- **The look follows the dashboard.** The colours in `site.css` are the product's
  (slate chrome, duck yellow for the one highlight, teal for links). Yellow is a
  fill behind slate text or a highlight on the dark band, never text on white,
  so every pairing passes WCAG AA.
- **No lab names in pictures either.** `assets/dashboard.webp` and `.png` are a
  dashboard capture with the CA name removed. A new screenshot shows RFC 2606 names
  only and no host, CA or domain from a lab.
- **The sign-up forms are a contract with the list server.** `download.html` and
  `notices.html` carry the same two `l` values, the UUIDs of the Security notices
  and Newsletter lists. The list server redirects to `next` only when it matches a
  URL in its Trusted URLs setting exactly: `/download` sends people to `/thanks`,
  and `/notices` to `/subscribed`. Change any of them on both sides together.
- **`/notices` is a contract.** Ducks in a Row releases from 1.1.0 on link it from
  the Setup Complete and Settings pages, so it may be reworded but never renamed
  or removed.
- **Prices are published on `/pricing`** and must match the Paddle catalogue; change both together.
- **Claims follow the release.** Every claim on the home page is true of the latest public
  release, never of the roadmap. The support period sentence is the one in the product's
  `SECURITY.md`, word for word: change both together.
- **`/thanks` links `releases/latest`.** That is right from 1.0.0 on, the first release that
  is not a prerelease. Before it, `releases/latest` led only to the releases list.
- **The use case pages follow the docs.** `/acme-for-adcs`, `/crl-expiry-monitoring`
  and `/cert-manager-adcs` are written for people searching for the problem. Every
  claim on them is true of the latest public release and backed by a page in its
  `docs/`, which they link. Where the docs say something has not been run, such as
  parts of cert-manager, the page says so too.
- **Search engines see one address per page.** Every indexable page carries a
  `<link rel="canonical">` with its extensionless address (`/download`, not
  `/download.html`), its own `og:` tags, and an entry in `sitemap.xml`. A new page
  gets all three; a removed page leaves the sitemap. `/thanks`, `/subscribed`, `/buy`, `/purchased` and
  `404.html` stay `noindex` or unlisted and carry none of them. The sitemap is kept
  by hand and lists addresses only, no dates. The home page's JSON-LD names no
  price and no version, so it needs no change at a release.
- **`/buy` and `/purchased` are contracts with Paddle.** The Paddle account's default payment
  link should be `https://ducksinarow.dev/buy`, and checkout sends a buyer to
  `https://ducksinarow.dev/purchased` after payment, so neither may be renamed or removed
  without changing the account and `assets/buy.js` together.
- **`/problems/<slug>` is a contract.** Every Ducks in a Row release from 1.0.0
  on names these addresses as the `type` of the problem documents its dashboard
  returns, so a page may be reworded or restyled but never renamed or removed. A
  new problem type in the product needs its page here in the same release.

## Layout

| Path | What it is |
| --- | --- |
| `index.html` | The home page, the product page that launch posts link to |
| `download.html` | The download page: the sign-up form for the security list, with the newsletter as an unticked option |
| `thanks.html` | Where the list server sends people after they sign up on `/download`; it holds the download link and is not indexed |
| `notices.html` | The security notices sign up, linked from the product, with the newsletter as an unticked option |
| `subscribed.html` | Where the list server sends people after they sign up on `/notices`; it says how to confirm and is not indexed |
| `pricing.html` | The three offers and their public prices; the buttons for the support subscription and for Standard open `/buy` |
| `terms.html`, `refund.html` | The terms of sale and the refund policy, shells until the text arrives |
| `buy.html` | The buy page, served at `/buy`: loads Paddle.js and opens Paddle's overlay checkout for the price named by `?item=`; not indexed |
| `purchased.html` | The thank-you page, served at `/purchased`: where Paddle sends a buyer after payment; not indexed |
| `privacy.html` | The privacy notice, served at `/privacy` and linked from every footer |
| `acme-for-adcs.html`, `crl-expiry-monitoring.html`, `cert-manager-adcs.html` | The use case pages, linked from the home page and the footer's Use cases column |
| `several-cas.html` | Several CAs in one installation, the Standard tier's capability; every claim backed by the product's `docs/several-cas.md` and `docs/licence.md`, linked from `/pricing` and the footer's Use cases column |
| `robots.txt` | Lets every crawler in and names the sitemap |
| `sitemap.xml` | Every indexable address, kept by hand |
| `problems/index.html` | The list of problem types |
| `problems/<slug>.html` | One page per problem type, served at `/problems/<slug>` |
| `404.html` | Served by GitHub Pages for any address with no page |
| `assets/site.css` | The only stylesheet |
| `assets/buy.js` | The only script of our own, run on `/buy` alone: opens the checkout |
| `assets/fonts/` | The two self-hosted fonts and their OFL licence files |
| `assets/dashboard.webp`, `assets/dashboard.png` | The dashboard screenshot in the home page's hero, WebP with a PNG fallback |
| `assets/duck-128.png` | The mascot in the header and footer of every page |
| `assets/duck-256.png` | The mascot at 2x; no page uses it since the redesign, kept for links from elsewhere |
| `assets/og-image.png` | The 1200 by 630 picture link previews show, named by the home page's `og:image` |
| `favicon.ico`, `apple-touch-icon.png` | The site icons; browsers fetch both from the root on every page, so no page links them |
| `.nojekyll` | Tells GitHub Pages to serve the files as they are |
| `CNAME` | Written by GitHub when the custom domain is set; do not edit |

Changes arrive as pull requests against this branch.

Copyright 2026 Haruspex Systems B.V. "Ducks in a Row" is a trademark of Haruspex
Systems B.V.
