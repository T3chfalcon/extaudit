# ExtAudit

See what a browser extension can do with your data before you install it.

**Live:** [extaudit.vercel.app](https://extaudit.vercel.app)
**Code:** [github.com/T3chfalcon/extaudit](https://github.com/T3chfalcon/extaudit)

ExtAudit runs in your browser. The files you check are never uploaded. It is one HTML file, so you can also open `index.html` on your own computer.

## How to use it

1. Load an extension. You can:
   - drop in a `.crx`, `.xpi` or `.zip` file,
   - paste a store link, or
   - paste the manifest and scripts.
2. Read the report.
3. Save it as PDF, Markdown or JSON, or copy a summary and share link.

**Store links.** Firefox links download straight into the page, and the file is checked against the hash the store publishes. Chrome and Edge stores block this, so ExtAudit gives you a one-line command to save the file, then you drop it in the tool.

## What the report shows

- **What the code adds up to.** Dangerous combinations in the same file. For example, a keystroke listener next to a network call.
- **Judged against its purpose.** ExtAudit works out what kind of extension it is and marks what that kind of tool needs as *expected*. Everything else is listed as *not explained by its purpose*. You can change the purpose if it guessed wrong.
- **Their words against their code.** Paste the privacy policy and ExtAudit checks promises like "we don't collect your browsing history" against the code. Firefox listings fill this in for you.
- **Permissions**, scored by risk.
- **Attack surface**, such as a weak content security policy or any website being able to message the extension.
- **Servers it contacts**, with known trackers marked. Links in code comments, documentation links and reserved test names are set aside, not counted.
- **Code findings**, each with the file, line and the code around it. Minified code is reformatted so you can read it. ExtAudit works out where each file runs (inside web pages, in the background or in the extension's own pages), and judges it on that.
- **Hidden secrets.** Base64 strings are decoded, so passwords, hidden links and keys show up plainly.
- **Store details** for Firefox links: developer, users, rating and last update.
- **What changed between versions.** Pick an earlier version from the Firefox store, or drop in another version's file, and ExtAudit lists what the update added or dropped: permissions, sites it contacts, trackers, risky combinations, page scripts, and a changed add-on ID or update address. Sold or hijacked extensions often show up this way.

### Purposes it knows

VPN or proxy, password manager, privacy protection and tracker blocker, security and script blocker, ad blocker, cookie and consent tool, user-agent spoofer, developer tool and userscript manager, crypto wallet, shopping and coupon tool, media downloader, site enhancer (YouTube, Twitch, Reddit and similar), translator, writing assistant, AI assistant, reading and speech tool, dark mode and styling tool, tab manager, search engine and new tab, site blocker and parental control, email and meeting tool, web clipper, audio and video tool, screen recorder, and PDF or file tool.

These profiles were checked against the permissions of the 200 most-used Firefox add-ons.

## Sharing

**Copy summary for a post** gives you a few plain sentences about what was found, followed by the link.

The share link holds a short summary of the report inside the link itself, after the `#`. Browsers never send that part to a server, so the report is not stored anywhere. Anyone with the link can open the summary. Code, file contents and secrets are left out.

## Privacy

- One network request on load: JSZip 3.10.1 from cdnjs, locked with an integrity hash.
- Firefox store links also contact addons.mozilla.org for that add-on only: its listing, privacy policy, version list and the files you audit or compare.
- No proxy, no analytics, no tracking.
- The only thing saved is your light or dark theme choice, in your own browser.

## Limits

ExtAudit reads code patterns, not intent. A finding shows what the code **can** do, not proof that it does. A clean report means none of these patterns were found. It is not a guarantee of safety. Code downloaded after install, or built at run time, can slip past it.

When the pieces of a risky combination only appear in separate files, ExtAudit lists it as weak evidence and does not score it.

The score adds up everything found. One clear combination the purpose doesn't explain, such as a keystroke hook next to a network call in a VPN, also sets a minimum: 75 for a critical one, 50 for a high one. A small extension can't hide a serious finding by having little else in it.

## Testing rule changes

`node bench/test.mjs` runs made-up good and bad extensions through the engine and fails if a known threat stops being caught or a harmless pattern starts being flagged. `bench/real.mjs` audits the most-used Firefox add-ons and shows how scores moved. See [bench/README.md](bench/README.md).

## Credits

Built by [@T3chFalcon](https://x.com/T3chFalcon). More work at [tomiwa-falade.com/research](https://tomiwa-falade.com/research).

Fonts: [Atkinson Hyperlegible Next](https://github.com/googlefonts/atkinson-hyperlegible-next) and [IBM Plex Mono](https://github.com/IBM/plex), under the SIL Open Font License 1.1 (see `licenses/`). [JSZip](https://stuk.github.io/jszip/) is MIT or GPLv3.
