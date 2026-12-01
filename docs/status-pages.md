# Status pages

A status page shows a banner with the overall status, active incidents, upcoming
maintenance, and your components with 90-day uptime bars. It's rendered on the server and
complete without JavaScript. yasp sets no cookies on it, except when a viewer signs in to a
private page.

## Components and groups

A component is what visitors see: Website, API, Checkout, Email. Monitors decide its status
(see [monitors.md](monitors.md#how-a-monitor-affects-its-component)), unless an incident,
maintenance or a manual status says otherwise.

**Components → Add component**. On a component's page:

- **Name shown on the status page** and an optional **Public description**.
- **Combine monitors** and **When monitors detect an outage**: see
  [monitors.md](monitors.md) and [incidents.md](incidents.md#automatic-incidents-from-monitors).
- **Group on the status page**: an existing group, no group, or **New group…**.
- **Uptime target (SLA)**, for monthly reports.
- **Show uptime publicly**: the percentage next to the 90-day bar.
- **Show response time publicly**: a 24-hour chart of how fast its monitors answer
  (websites, ports, DNS, ping). Monitor names and addresses stay private.
- **Show regions publicly**: each probe's status and average response, labelled with its
  location (e.g. Frankfurt 42 ms).
- **Who sees it**: see [Per-component audiences](#per-component-audiences).
- **Monitors**: the linked monitors, each with **down means partial outage**.

**Set status manually** shows a status for 1 hour, 4 hours, 24 hours or **Until cleared**. A
manual status wins over monitors, incidents and maintenance. Subscribers aren't notified.

On **Components**, drag components to reorder them, into a group or out of one; drag a
group's heading to move the whole group. **Add group** creates one. A group can **Start
collapsed**; it opens by itself while a component in it has a problem.

Each component's **ID in URLs and exports** (under Advanced options) is used in its badge,
feed and daily-detail addresses.

## Several pages

**Status pages** lists your pages. The main page, at `/`, shows every component. **Add
page** creates another one for a product, a region or one customer. Each page has its own:

- **Components**: the ones it shows. Incidents appear on it when they affect one of these.
  The main page shows every incident.
- **Address**: `/p/{page-id}` on your yasp, and an optional **Custom domain**. Point the
  domain at yasp with a CNAME; yasp's built-in HTTPS or your reverse proxy serves the
  certificate. See [https.md](https.md).
- Order and groups: on **Components**, pick the page under **Arranging**.
- Name, timezone, language, theme, branding, visibility and search settings (below).
- Subscribers. **Delete page** removes the page and its subscribers; components, monitors
  and incidents stay.

**Timezone for daily bars** decides where each day of the uptime bars starts and ends.

## Themes

Under **Theme**, pick one of nineteen. Each has light and dark versions, and status colours keep
their meaning in every theme.

| Theme | Look |
|---|---|
| Neo-brutalist (default) | Thick outlines, hard shadows, loud status band |
| Minimalist | White space and hairlines, no boxes |
| Constructivism | Cream, black and crimson, diagonal wedges |
| Glassmorphism | Frosted cards over soft colour |
| Neumorphism | Soft surfaces pressed out of the page |
| Claymorphism | Puffy, rounded, pastel |
| Skeuomorphism | Metal, linen and a backlit display |
| Material | Tonal surfaces and elevation |
| Bento grid | Rounded tiles of different sizes |
| Plain | Neutral and quiet: system fonts, thin lines, compact rows |
| Swiss | Black, white and red, big type on a strict grid |
| Broadsheet | Newsprint, serif headlines and ruled columns |
| Arctic | Cool blue-greys, rounded cards and soft shadows |
| High contrast | Black and white, thick lines and larger text |
| Midnight | Deep navy with glowing status lights |
| Blueprint | A drafting sheet: grid lines, dashed frames, technical labels |
| Sunrise | Warm gradients behind soft, rounded cards |
| Grove | Earthy cream and moss, serif headings |
| Phosphor | A green-screen terminal with a blinking cursor |

Themes are made in [yasp-dev/themes](https://github.com/yasp-dev/themes), where anyone can
propose one; the [theme specification](https://github.com/yasp-dev/themes/blob/main/SPEC.md)
says what a theme can change.

### Installing a theme from a file

Admins can add a theme that isn't built in, such as your own, under **Status pages → Themes**:
upload the theme's folder as a `.zip` (up to 1000 KB). yasp runs the full validator on it
first and lists every problem if it finds any; nothing is installed until it passes. A theme
can only change how a page looks: it can't load anything from another server, run scripts,
or hide the banner, incidents or statuses.

Installing doesn't change any page. The theme then appears in each page's theme picker,
marked *Not from the gallery*. Uploading a theme with the same ID again replaces it, and pages
using it get the new version. Removing it puts those pages back on the default theme.

Installed themes are stored in the database, so backups and the static copy include them.
A [configuration import](api.md#config-export-and-import) that names a theme this server doesn't have keeps
the page's current theme and says so. To make a theme, start with `yasp-theme new <id>` and
the [contributor guide](https://github.com/yasp-dev/themes/blob/main/CONTRIBUTING.md).

## Branding

- **Brand colour**: links, focus outlines and the stripe across the top.
- **Logo**: shown at the top left instead of the yasp logo, 36 px tall. PNG, JPEG, WebP, GIF
  or SVG, up to 512 KB. Use one that reads on light and dark backgrounds.
- **Favicon**: square, at least 64 × 64 px. Until you upload one, the yasp mark shows the
  page's status.
- **Custom CSS**: added after the theme. Images and fonts must come from your yasp (upload
  them as the logo or images). CSS containing `<` is ignored. Target the stable class names
  (`.y-banner`, `.y-component`, `.y-badge`, `.y-footer`…) and set the `--y-` variables
  (`--y-paper`, `--y-ink`, `--y-font-body`, `--y-status-major`…) rather than yasp's other
  class names, which can change in any release. Status is also exposed as words, for example
  `.y-badge[data-status="partial"]` or `.y-incident[data-impact="major"]`. The full list is in
  the [theme specification](https://github.com/yasp-dev/themes/blob/main/SPEC.md#4-design-tokens).
- **Header HTML** and **Footer HTML**: text, links, lists, images and simple formatting.
  Scripts, styles, forms and event handlers are removed; links and images must be `http`,
  `https` or `mailto`, and links get `rel="noopener nofollow"`.
- **Subscriber emails**: **Sender name**, **Reply-to address** and an **Email footer**
  (Markdown links work). See [notifications.md](notifications.md).

## Languages

**Language** is either **Each visitor's browser language** or a fixed one: English, German,
Spanish, French, Japanese or Brazilian Portuguese. It applies to the status page and its
subscription pages. Subscriber emails and the dashboard are in English.

## Private pages

Under **Who can see it**, a page is **Public** (anyone with the link, and search engines)
or **Private**. Visitors to a private page get in by any one of:

- **Dashboard users**: anyone who can sign in to the dashboard. List identity-provider
  groups under **Allowed groups**, comma-separated, to limit it to them. Admins always get
  in.
- **Viewers**: email addresses, or `@example.com` for everyone at a company, one per line.
  They ask for a sign-in link by email (set up email delivery first). Removing someone locks
  them out at once.
- **Shared password**: at least 8 characters. Changing or removing it signs everyone out.
- **Allowed networks**: visitors from these addresses or CIDR blocks (an office or VPN) get
  in without signing in.

A sign-in lasts 30 days. On a private page, feeds, the Statuspage API, and email and
browser subscriptions are off; badges and embeds return 404; and it's always hidden from
search engines.

### Per-component audiences

A single component can be private on an otherwise public page. Set **Who sees it** to
**Only signed-in members of some groups** and list identity-provider groups. Only signed-in
members of one of them, and admins, see the component and its incidents. Anonymous
visitors, feeds, the public API, badges and subscribers never do.

## What's public

On a public page (the main page at `/`, others under `/p/{page-id}` or their custom
domain):

| Address | What |
|---|---|
| `/history` | Past incidents and maintenance by month (`?month=2026-10`) |
| `/incidents/{id}` | One incident's permalink: timeline, and the postmortem once published |
| `/components/{id}/{date}` | One component's day: its uptime, how long it spent in each status, and that day's incidents |
| `/feed.atom`, `/feed.rss` | Incidents and maintenance, up to 50 entries, with full timelines |
| `/components/{id}/feed.atom`, `…/feed.rss` | The same for one component |
| `/maintenance.ics` | Maintenance as a calendar: upcoming windows and the last 90 days |
| `/badge.svg` | The page's status, for READMEs and wikis. `?label=Your+text` changes the label |
| `/components/{id}/badge.svg` | One component's status |
| `/components/{id}/uptime.svg` | One component's 90-day uptime, when it shows uptime |
| `/embed` | A small status card for an iframe |
| `/embed.js` | An incident notice for your own site |
| `/api/v2/…` | The Statuspage-compatible JSON API: `summary.json`, `status.json`, `components.json`, incidents and scheduled maintenances. See [api.md](api.md) |
| `/subscribe` | Sign-up for updates, when **Visitors can subscribe** is on (under Subscribers) |

**Badges and embeds** on the page's settings has snippets ready to copy:

```html
<iframe src="https://status.example.com/embed?components=1" title="Example status"
        style="border:0;width:100%;max-width:28rem;height:22rem"></iframe>
```

Drop `?components=1` for just the headline (then 6.5rem tall); `?theme=light` or
`?theme=dark` fixes the theme.

```html
<script src="https://status.example.com/embed.js" data-position="bottom-left" async></script>
```

This shows a small notice in a corner of your site while an incident or maintenance is
under way, and nothing otherwise. `data-position` takes `bottom-left`, `bottom-right`,
`top-left` or `top-right`.

## Metrics charts

**Metrics** on a page's settings adds charts of your own numbers, such as API response time
or queue depth. Give it a **Name**, **Unit** and **Decimals**, and choose where **Numbers
come from**: **Pushed through the API**, or **Response time of** one of your monitors. For
pushed metrics the page shows the command:

```sh
curl -fsS -X POST https://status.example.com/api/v1/metrics/…/points \
  -H "Authorization: Bearer $YASP_TOKEN" -H "Content-Type: application/json" \
  -d '{"value": 42}'
```

Use an API token with the editor role. Add `"timestamp"` (RFC 3339) for past values, or send
`{"points": [{"value": 1, "timestamp": "…"}, …]}`.

## Search and sharing

- **Search engines**: **Show in results** or **Hide from results**. Hiding adds `noindex`
  and a `robots.txt` that disallows crawling. Private pages are always hidden.
- **Title** (defaults to the page name) and **Description**, which also shows under the page
  name on the status page.
- **Link preview image**: shown when someone shares the link; 1200 × 630 px works
  everywhere. PNG, JPEG or WebP, up to 512 KB.

Each page serves its own `robots.txt` and `sitemap.xml`.

## Static copy

**Static copy** keeps a copy of a public page in S3-compatible storage (AWS S3, Cloudflare
R2, Backblaze B2, MinIO), so it stays readable while yasp is down. Serve it from its own
domain or CDN.

Turn on **Publish a static copy** and fill in **Endpoint**, **Bucket**, **Region**, an
optional **Folder**, and an **Access key id** and **Secret access key** that may write
objects to the bucket (the secret is encrypted at rest). Tick **Path-style addressing** for
MinIO and some other servers. Set the bucket's index document to `index.html`, or point your
CDN's root at it.

The copy is updated within a minute of every change, or at once with **Publish now**. It has
the page, history, incident pages, feeds, the Statuspage JSON API and badges. Sign-up and
each day's details link back to your yasp.
