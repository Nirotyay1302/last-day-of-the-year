# For You

A password-protected static webpage encrypted client-side with **AES-256-GCM** and **PBKDF2-HMAC-SHA256** (600,000 iterations) using the Web Crypto API.

## Updating the encrypted page

Keep your unencrypted source file (`our-little-universe.html`) local — it is listed in `.gitignore` so it is never committed to this repository.

After making edits (or adding photos), re-generate `index.html`:

```bash
node encrypt.mjs
```

You will be prompted for the password, or you can pass it via the `SITE_PASSWORD` environment variable.
