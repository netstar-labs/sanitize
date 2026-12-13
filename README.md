<!-- markframe:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/hero.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/hero-light.svg"/><img src="./brand/readme/hero.svg" width="100%" alt="sanitize -- Rectify untrusted URLs, pin every apex &amp; TLD."/></picture>
</p>

<p align="center">
  <a href="#documentation"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-documentation.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-documentation-light.svg"/><img src="./brand/readme/nav-documentation.svg" alt="Documentation"/></picture></a>&nbsp;
  <a href="#synopsis"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-synopsis.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-synopsis-light.svg"/><img src="./brand/readme/nav-synopsis.svg" alt="Synopsis"/></picture></a>&nbsp;
  <a href="#layout"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-layout.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-layout-light.svg"/><img src="./brand/readme/nav-layout.svg" alt="Layout"/></picture></a>&nbsp;
  <a href="docs/architecture.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-architecture.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-architecture-light.svg"/><img src="./brand/readme/nav-architecture.svg" alt="Architecture"/></picture></a>&nbsp;
  <a href="docs/user-guide.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-user-guide.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-user-guide-light.svg"/><img src="./brand/readme/nav-user-guide.svg" alt="User Guide"/></picture></a>
</p>

<p align="center">
  <a href="docs/user-guide.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-rectify-iana-or-full-psl.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-rectify-iana-or-full-psl-light.svg"/><img src="./brand/readme/card-rectify-iana-or-full-psl.svg" width="48.8%" alt="Rectify, IANA, or Full PSL"/></picture></a>&nbsp;
  <a href="docs/architecture.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-idna-authority-defenses.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-idna-authority-defenses-light.svg"/><img src="./brand/readme/card-idna-authority-defenses.svg" width="48.8%" alt="IDNA &amp; Authority Defenses"/></picture></a>
</p>

---
<!-- markframe:end -->

Rectify a raw, untrusted URL to a clean, validated **host** — and locate the
registrable domain (eTLD+1) — in one allocation-light call, with **one
dependency**: the shared, zero-dependency, Unicode-15-pinned
[`github.com/netstar-labs/idna`](https://github.com/netstar-labs/idna). It
handles canonical hosts, IPv4/IPv6, and IDNA-to-punycode conversion; load an
IANA and/or Public Suffix list and it also validates the TLD and reports the
apex/TLD offsets.

<!-- markframe:block:sanitize-pipeline:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/diagram-sanitize-pipeline.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/diagram-sanitize-pipeline-light.svg"/><img src="./brand/readme/diagram-sanitize-pipeline.svg" width="100%" alt="TOHOST(&amp;URL) RECTIFICATION PIPELINE -- RAW URL → PREP → IP / IDNA → RESULT"/></picture>
</p>
<!-- markframe:block:sanitize-pipeline:end -->

<!-- markframe:block:sec-docs:start -->
<a id="documentation"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-docs.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-docs-light.svg"/><img src="./brand/readme/section-sec-docs.svg" width="100%" alt="01 -- Documentation"/></picture>
</p>
<!-- markframe:block:sec-docs:end -->

**Start here**
- [Introduction](docs/introduction.md) — what `sanitize` is, the distinctive Unicode-pinned canonicalization, and the scope you control.
- [Executive Summary](docs/executive-summary.md) — the problem, what it does, and why it matters; leadership-readable.

**Deep dive**
- [Architecture](docs/architecture.md) — subsystems, the `prep`/`ToHost` data flow, the TLD/apex algorithm, and design trade-offs.

**Operations**
- [User Guide](docs/user-guide.md) — install, the three modes, calling `ToHost`, wire/result fields, caching, and day-2 gotchas.

**Examples**
- [Examples README](example/README.md) — runnable library, HTTP, Unix-socket, and MCP front-ends, plus the `cmd/` stdin/stdout filter.

<!-- markframe:block:sec-synopsis:start -->
<a id="synopsis"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-synopsis.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-synopsis-light.svg"/><img src="./brand/readme/section-sec-synopsis.svg" width="100%" alt="02 -- Synopsis"/></picture>
</p>
<!-- markframe:block:sec-synopsis:end -->

```go
s := sanitize.NewTLDSanitizer() // iana.org + publicsuffix.org lists

host := "https://www.Example.co.uk:8443/path?q=1"
r := s.ToHost(&host)             // host rewritten in place -> "example.co.uk"
if r.Okay && !r.IP {
	registrable := host[r.Apex:] // "example.co.uk" (eTLD+1)
	suffix := host[r.TLD:]       // "co.uk"        (public suffix)
}
```

A single `Sanitizer` covers three modes, selected at construction —
`NewSanitizer()` (rectify only), `NewIANASanitizer()` (iana.org), and
`NewTLDSanitizer()` (iana.org + publicsuffix.org) — or build one with
`NewSanitizer().Configure(&Options{…})` to load your own local/remote suffix
lists. See the [User Guide](docs/user-guide.md) for details.

<!-- markframe:block:sec-layout:start -->
<a id="layout"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-layout.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-layout-light.svg"/><img src="./brand/readme/section-sec-layout.svg" width="100%" alt="03 -- Layout"/></picture>
</p>
<!-- markframe:block:sec-layout:end -->

Root Go files (the library is a single file; front-ends live under `cmd/` and
`example/`):

| File | Purpose |
| --- | --- |
| [`sanitize.go`](sanitize.go) | The entire library: the `Sanitizer`, `Result`, and `Options` types; the constructors; `prep` (in-place URL→host rectifier); `fetch` (atomic TLD-list download); `Configure` (list loading + 72h cache); and `ToHost` (the sole entry point). |
| [`sanitize_test.go`](sanitize_test.go) | Print demos (`TestSanitize`, `TestTLDSanitize`) plus the assertion tests: rectification edge cases, non-transitional IDNA pinning (`faß.de → xn--fa-hia.de`), the `AllowUnderscore` STD3 contract, and the `Display` U-label behavior. |
| [`rectify_test.go`](rectify_test.go) | The security/edge-case regression suite (findings F1-F11): backslash authority-confusion, empty labels (incl. via post-IDNA-mapping Unicode punctuation), last-`@` userinfo, whitespace/percent-decoding, overlong labels, IP classification specials, and ICANN-vs-private PSL scoping. |
| [`psl_internal_test.go`](psl_internal_test.go) | White-box tests of `suffix()`'s rule precedence (exception beats wildcard, longest match wins among normal/wildcard). |

Supporting directories: [`cmd/`](cmd) (stdin/stdout filter), [`build/`](build)
(version-stamped cross-compile/deploy for `cmd/`), and [`example/`](example)
(library/HTTP/Unix-socket/MCP front-ends). The one dependency,
`github.com/netstar-labs/idna`, is a separate, shared module (not vendored
in-tree here — see its own repo). Runtime TLD lists cache under `./.sanitize`
(or `/var/sanitize` on Linux).

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).

---

<div align="center">

<sub>Visual modules rendered with [markframe](https://github.com/grassclaw/markframe)</sub>

</div>
