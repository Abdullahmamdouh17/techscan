# techscan

Server, framework and CMS fingerprinting from one HTTP request.

## What it does

- **Server and platform** from the `Server` header: nginx, Apache, IIS, Caddy, Gunicorn, Uvicorn, OpenResty, Envoy, Cloudflare, Vercel, Netlify, GitHub.
- **Language and framework** from headers and cookies: `X-Powered-By`, `PHPSESSID`, `laravel_session`, `JSESSIONID`, `ASP.NET_SessionId`, `csrftoken`, `_rails_session`.
- **CMS and front-end** from page markers: `wp-content` and generator tags (WordPress), `/sites/default/files` (Drupal), `cdn.shopify.com`, `_next/static` and `__NEXT_DATA__` (Next.js), `data-reactroot`, `ng-version`, `vue.js`, Magento, Joomla.
- **Version disclosure**: every header that leaks a version number, which is the first thing an attacker reads.

## Requirements

Python 3.8 or newer. No third-party packages.

```bash
git clone https://github.com/Abdullahmamdouh17/techscan.git
cd techscan
python3 techscan.py --help
```

## Usage

```bash
python3 techscan.py -u https://example.com
python3 techscan.py -u https://example.com --json | jq '.technologies'
```

## Example run

Real output, 25 December 2026:

```console
$ python3 techscan.py -u https://wordpress.org
Target: https://wordpress.org  (HTTP 200)
------------------------------------------------------------------------------
nginx                            server     Server: nginx
WordPress                        cms        page contains 'wp-content'
WordPress 7.3-alpha-66114        generator  meta generator tag
```

```console
$ python3 techscan.py -u https://github.com
Target: https://github.com  (HTTP 200)
------------------------------------------------------------------------------
GitHub Pages / GitHub            platform   Server: github.com
```

Note the generator tag on the first one: it printed a full WordPress version, which is exactly the leak worth reporting to a client.

## How it works

One GET with a browser user agent, headers lowercased, `Set-Cookie` scanned for known session cookie names, the first 200 KB of the body scanned for asset paths and framework markers, and `<meta name="generator">` parsed directly.

## Limits

Fingerprinting is inference, not proof: a header can be faked or stripped by a CDN, and a site behind Cloudflare hides the real origin.

## Legal

Fetching one page is what a browser does. Do not point it at hosts you have no business with.

## Licence

MIT, see [LICENSE](LICENSE).
