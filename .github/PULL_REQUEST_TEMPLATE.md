## Server Submission Checklist

- [ ] Added or updated a single file at `servers/<id>.json`
- [ ] The `"id"` field matches the filename (`<id>.json`)
- [ ] `baseUrl` uses HTTPS and exposes `/api/v1/status` publicly
- [ ] `region` is one of the supported codes (`NA`, `SA`, `EU`, `AS`, `OC`, `AF`, `ME`, or `GLOBAL`; `CN` is not supported)
- [ ] `languages` contains at least one valid BCP 47 language tag (e.g., `["en-US"]`)
- [ ] `description` matches the English entry in `descriptions`, and `descriptions` keys match `languages`
- [ ] `tags` (if provided) uses only allowed English tags and does not include `"official"`
- [ ] `official` is set to `false`
- [ ] I am the administrator or authorized representative of this server instance