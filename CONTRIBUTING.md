# Contributing

Thanks for stopping by.

If you'd like to improve Scruff, keep it practical, readable, and portable.

## Ground rules

- Keep Python 3.8+ compatibility
- No external dependencies
- Preserve the watchdog personality, but keep the tool genuinely useful
- Avoid infrastructure-specific assumptions
- Prefer small, focused changes over giant rewrites
- Update documentation when behaviour changes

## Before opening changes

Please sanity-check the script locally:

```bash
python3 scruff.py --json
python3 scruff.py --config scruff.conf.example
```

If you add configuration options, update:

- `README.md`
- `scruff.conf.example`

## Style

Readable beats clever. Scruff may be scruffy, but his code should not be.
