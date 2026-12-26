<p align="center">
  <picture>
    <source
      media="(prefers-color-scheme: dark)"
      srcset="./.github/assets/readme-banner_dark.png"
    />
    <img
      src="./.github/assets/readme-banner_light.png"
      alt="Repository banner"
    />
  </picture>
</p>

# SYSTEM CONNECT

<div align="left">
  <a href="https://github.com/REVREBEL/.github/issues">
    <img src="https://img.shields.io/github/issues/REVREBEL/.github?color=163666&style=for-the-badge&logo=github" alt="Issues"/>
  </a>
  <a href="https://github.com/REVREBEL/.github/pulls">
    <img src="https://img.shields.io/github/issues-pr/REVREBEL/.github?color=71c9c5&style=for-the-badge&logo=github" alt="PRs"/>
  </a>
</div>

---

## **THE PROJECT**

System Connect is the independently maintained MCP host agent and relay extracted from REVREBEL/linear-agents. It provides source-level components for scoped filesystem reads, sandboxed execution, device enrollment, protocol negotiation and tool profiles.

---

## **INSTALLATION**

Use Node 26.13.0 (Volta) and run `npm ci` from the development checkout.

---

## **USAGE**

Run `npm test` for the standalone regression suite. Individual suites are listed in `package.json`. The executable read-only runtime uses Cloudflare Access assertion verification; see [runtime configuration](docs/RUNTIME.md).

---

## **PROJECT TREE**

- `src/host-agent/` — local host agent and execution adapters
- `src/relay/` — MCP protocol, resource authorization and profiles
- `scripts/` — tests, probes and candidate systemd unit
- `docs/audits/mcp/` — historical audit and tool parity records

---

## **NOTES**

See [extraction provenance](docs/EXTRACTION.md) and the [host-agent contract](src/host-agent/README.md). The service template requires an explicit operator approval marker and approved Access configuration before startup.

---

## **SCREENSHOTS**

<!-- ... [SOME DESCRIPTIVE IMAGES] -->

---



<table>
  <tbody>
    <tr>
      <td valign="middle" width="1200" height="200">
        <div>
          <img src="https://raw.githubusercontent.com/REVREBEL/.github/main/assets/get-in-touch_dark.png" alt="Get in Touch" width="150" valign="top" />
          &emsp;
          <a href="https://github.com/REVREBEL" target="_blank"><img src="https://raw.githubusercontent.com/REVREBEL/.github/main/assets/icons/github-outline_dark.png" alt="GitHub" width="36" /></a>
          <a href="mailto:hello@revrebel.io" target="_blank"><img src="https://raw.githubusercontent.com/REVREBEL/.github/main/assets/icons/email-outline_dark.png" alt="Email" width="36" /></a>
          <a href="https://www.linkedin.com/company/revrebel/" target="_blank"><img src="https://raw.githubusercontent.com/REVREBEL/.github/main/assets/icons/linkedin-outline.png" alt="LinkedIn" width="36" /></a>
          <a href="https://www.revrebel.io/blog" target="_blank"><img src="https://raw.githubusercontent.com/REVREBEL/.github/main/assets/icons/blog-outline.png" alt="Blog" width="36" /></a>
          <a href="https://revrebel.io" target="_blank" style="display: inline-block;"><img src="https://img.shields.io/badge/website-163666?style=for-the-badge" alt="Website" height="40" align="right" /></a>
        </div>
      </td>
    </tr>
  </tbody>
</table>
