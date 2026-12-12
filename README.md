# ExtAudit

See what a browser extension can do with your data before you install it.

**Live:** [extaudit.vercel.app](https://extaudit.vercel.app)

ExtAudit runs in your browser. The files you check are never uploaded. It is one HTML file, so you can also open `index.html` on your own computer.

## How to use it

1. Load an extension. You can:
   - drop in a `.crx`, `.xpi` or `.zip` file,
   - paste a store link, or
   - paste the manifest and scripts.
2. Read the report.
3. Save it as PDF, Markdown or JSON, or copy a share link.

**Store links.** Firefox links download straight into the page, and the file is checked against the hash the store publishes. Chrome and Edge stores block this, so ExtAudit gives you a one-line command to save the file, then you drop it in.

## What the report shows

- **What the code adds up to.** Dangerous combinations in the same file. For example, a keystroke listener next to a network call.
- **Judged against its purpose.** ExtAudit works out what kind of extension it is and marks what that kind of tool needs as *expected*. Everything else is listed as *not explained by its purpose*. You can change the purpose if it guessed wrong.
- **Their words against their code.** Paste the privacy policy and ExtAudit checks promises like "we don't collect your browsing history" against the code. Firefox listings fill this in for you.
- **Permissions**, scored by risk.
- **Attack surface**, such as a weak content security policy or any website being able to message the extension.
- **Servers it contacts**, with known trackers marked.
- **Code findings**, each with the file, line and the code around it. Minified code is reformatted so you can read it.
- **Hidden secrets.** Base64 strings are decoded, so passwords, hidden links and keys show up plainly.
- **Store details** for Firefox links: developer, users, rating and last update.

### Purposes it knows

VPN or proxy, password manager, privacy protection and tracker blocker, security and script blocker, ad blocker, cookie and consent tool, user-agent spoofer, developer tool and userscript manager, crypto wallet, shopping and coupon tool, media downloader, site enhancer (YouTube, Twitch, Reddit and similar), translator, writing assistant, AI assistant, reading and speech tool, dark mode and styling tool, tab manager, search engine and new tab, site blocker and parental control, email and meeting tool, web clipper, audio and video tool, screen recorder, and PDF or file tool.

These profiles were checked against the permissions of the 200 most-used Firefox add-ons.

## Share links

A share link holds the report summary inside the link itself, after the `#`. Browsers never send that part to a server, so the report is not stored anywhere. Anyone with the link can read it. Decoded secrets are left out.

## Privacy

- One network request on load: JSZip 3.10.1 from cdnjs, locked with an integrity hash.
- Firefox store links also contact addons.mozilla.org for that add-on only.
- No proxy, no analytics, no tracking.
- The only thing saved is your light or dark theme choice, in your own browser.

## Limits

ExtAudit reads code patterns, not intent. A finding shows what the code **can** do, not proof that it does. A clean report means none of these patterns were found. It is not a guarantee of safety. Code downloaded after install, or built at run time, can slip past it.

## Archived tools

The live API monitor and the monitor-extension builder are hidden for now. Their code is still in `index.html`. To bring one back, remove `monitor` or `generator` from `ARCHIVED_MODULES` near the top of the script.

## Credits

Built by [@T3chFalcon](https://x.com/T3chFalcon). More at [tomiwa-falade.com](https://tomiwa-falade.com).

Fonts: [Atkinson Hyperlegible Next](https://github.com/googlefonts/atkinson-hyperlegible-next) and [IBM Plex Mono](https://github.com/IBM/plex), under the SIL Open Font License 1.1 (see `licenses/`). [JSZip](https://stuk.github.io/jszip/) is MIT or GPLv3.
