# ExtAudit

Find out what a browser extension can read before you install it.

ExtAudit is a single HTML page that runs entirely in your browser. Files you load are never uploaded. Open `index.html` locally or host it anywhere static (GitHub Pages works as is).

## What it does

**Static audit.** Load a `.crx`, `.xpi` or `.zip` package, paste a manifest and scripts, or paste a store link. Firefox add-on links (addons.mozilla.org) download straight into the page, and the file is checked against the SHA-256 the store publishes. The Chrome Web Store and Edge Add-ons don't allow pages to download extensions, so for those links ExtAudit gives a one-line `curl` command that saves the file for you to drop in. ExtAudit reports:

- Permissions and host access, scored by impact: cookies, history, `debugger`, `proxy`, `webRequest`, identity and account email, tab and screen capture, `file://` access, `privacy` and `contentSettings` changes, device fingerprinting through `system.*`, and more.
- Manifest attack surface: weak content security policy, `externally_connectable` open to every site, content scripts in the page's `MAIN` world or every frame, `incognito: "spanning"`, self-hosted `update_url`, search engine and homepage hijacking, retired Manifest V2.
- Servers contacted, with known trackers flagged.
- Code that sends or hides data: cookie and history dumps, `sendBeacon`, screenshots, clipboard reads, keystroke and password-field listeners, geolocation, camera, fingerprinting APIs, remote `importScripts`, `eval`, encoded strings. Both `chrome.*` and Firefox `browser.*` APIs are matched.

- What the code adds up to: combinations found in the same file, such as a keystroke listener next to a network call, tab listeners plus script injection plus a network call, or research-panel IDs (`panelId`, `partnerId`, `distributorId`) sent alongside collected data.
- Hard-coded secrets: Base64 strings are decoded in the browser, so a `user:password` pair, a hidden URL or encoded JavaScript shows up as what it is, along with the endpoint it belongs to. API keys, tokens, JWTs, Basic auth headers and private keys are matched too.
- Every finding opens to the code around it. Minified one-line bundles are reformatted so config objects can be read.

- Judged against its stated purpose: ExtAudit detects what kind of extension it is (VPN, password manager, ad blocker, shopping tool, downloader, writing or AI assistant, screen recorder, PDF tool) from its name and description, and you can change it. Capabilities that purpose needs are marked expected, with a note on what to check, and count for a fifth of their weight. Everything else is listed as "not explained by its purpose", the part "it's designed that way" doesn't answer.

- Their words against their code: paste the extension's privacy policy or store data-use text, and ExtAudit finds promises such as "we don't collect your browsing history" or "your data never leaves your device" and lists what in the report shows the code can do that. For Firefox store links, the listing's own privacy policy is filled in automatically.
- Store context for Firefox links: developer, daily users, rating, first-published and last-updated dates, and whether Mozilla recommends it.
- Share links: the report summary is compressed into the link's `#fragment`, which browsers never send to a server, so the report exists only in the link. Decoded secrets are left out of shared links.

Each indicator counts once toward the 0–100 score, so a large bundle that calls `fetch()` in 200 places isn't marked critical for that alone. Reports export as Markdown or JSON.

## Archived

Two earlier tools are archived: hidden from the site and not started, with their code kept in `index.html`. To bring one back, remove its name from `ARCHIVED_MODULES` near the top of the script (`monitor` or `generator`).

**Live monitor.** The page wraps canvas, WebGL, audio, navigator, storage, cookie, `fetch`, XHR and `sendBeacon` APIs, then logs every call made by the built-in probes or your own snippet.

**Monitor builder.** Generates a Manifest V3 extension (Chrome, Edge, Brave, Firefox 128+) that logs the same calls on any site you visit and shows them per tab. It asks only for the `storage` permission. Pages can't forge its events: they travel over a private `MessagePort` opened before any page script runs.

## Limits

Static analysis reads patterns, not intent. A clean report means none of these patterns were found, not that an extension is safe. Code that builds URLs or API names at run time can slip past it.

## Privacy

The page makes one network request: JSZip 3.10.1 from cdnjs, pinned with a Subresource Integrity hash. Auditing from a Firefox store link adds requests to addons.mozilla.org for that add-on's listing, privacy policy and file only. There is no proxy: nothing about what you audit goes to any other server. Fonts are embedded. Your theme choice is the only thing stored, in your own browser's `localStorage`.

## Credits

Designed and built by [@T3chFalcon](https://x.com/T3chFalcon). More work at [tomiwa-falade.com](https://tomiwa-falade.com).

Fonts: [Atkinson Hyperlegible Next](https://github.com/googlefonts/atkinson-hyperlegible-next) and [IBM Plex Mono](https://github.com/IBM/plex), both under the SIL Open Font License 1.1 (see `licenses/`). [JSZip](https://stuk.github.io/jszip/) is MIT or GPLv3.
