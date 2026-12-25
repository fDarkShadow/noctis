---
title: "Nuclei alternative: evidence-graded YAML scanning"
nav_title: "Nuclei alternative"
permalink: /nuclei-alternative/
breadcrumb: true
description: "noctis is an open-source Nuclei alternative written in Rust: YAML checks, a QoD score on every finding, a built-in out-of-band server and a REST API."
---
# noctis as a Nuclei alternative

[Nuclei](https://github.com/projectdiscovery/nuclei) made one idea mainstream: a vulnerability
check should be a YAML file anyone can read, not compiled plugin code. noctis keeps that idea
and changes what a result means. A Nuclei match is a hit; a noctis finding carries a score that
says **how the bug was confirmed**. This page is for people who already know Nuclei and want to
know what is the same, what is different, and where Nuclei is still the better choice.

## What is the same

- **Checks are data.** A Nuclei template and a noctis feed are both plain YAML: requests to
  send, patterns to match. Both are reviewed in pull requests.
- **Real requests.** Both tools talk to the live service and decide on what comes back. Neither
  needs credentials or an agent on the target for its standard checks.
- **Blind bugs are covered.** Nuclei uses interactsh for out-of-band interactions; noctis
  ships its own callback server (HTTP and LDAP on one port).
- **MIT licence**, both.

## What is different

| | noctis | Nuclei |
|---|---|---|
| **A result is** | a finding with a QoD score (0–100) and a confidence | a template match |
| **How scans are driven** | REST daemon: `POST /scans`, poll or webhook | command-line run |
| **Port and service discovery** | none: you send the services (from nmap or an inventory) | targets given on the command line or from a list |
| **Out-of-band** | built-in callback server, started with `--oob` | interactsh |
| **Check tests** | almost every feed is run end to end against a vulnerable and a patched mock | validated by the template community |
| **Language** | Rust | Go |
| **Catalogue** | <!-- feed-stats:feeds -->16426<!-- /feed-stats --> feeds, <!-- feed-stats:cves -->15226<!-- /feed-stats --> CVEs | a large community template set |

### A graded finding instead of a hit

Every noctis finding carries a **Quality of Detection** score, a scale borrowed from OpenVAS.
The feed author sets it on the step that raises the finding, so it describes that exact proof:

| QoD | The feed observed |
|-----|-------------------|
| 50 | a banner or a version |
| 70 | a specific header or response pattern |
| 75 | a functional proof, such as a file read returning `/etc/passwd` |
| 97 | an out-of-band callback, or confirmed code execution |

One feed can hold several branches. The Log4Shell feed reports QoD 70 from a version marker in
a header, and QoD 97 when the target performs the LDAP lookup back to the scanner. A pipeline
can then act on `qod >= 75` and send the rest to triage.

### The same check, side by side

A Nuclei template and a noctis feed for an exposed Elasticsearch look alike. This is the
shape of a Nuclei HTTP template:

```yaml
id: elasticsearch-exposed
info:
  name: Elasticsearch exposed without authentication
  severity: critical
http:
  - method: GET
    path:
      - "{% raw %}{{BaseURL}}{% endraw %}/"
    matchers-condition: and
    matchers:
      - type: word
        words: ["You Know, for Search"]
      - type: status
        status: [200]
```

And the noctis feed:

{% raw %}
```yaml
uid: 35493c59-e757-4936-a7b0-00f1f650fd19   # a UUID v4 of your own
name: "Elasticsearch exposed without authentication"
cves: []
category: exposure
severity: critical
confidence_base: 0.50
services: [http, https]

steps:
  - id: probe
    action: http_request
    method: GET
    path: "/"
    port: "{{port}}"
    store_as: es

  - id: check
    action: match
    source: es.body
    pattern: "You Know, for Search"
    condition: "es.status == 200"
    on_match:
      finding:
        title: "Elasticsearch exposed without authentication"
        confidence_delta: 0.35
        qod: 75
        evidence: "Unauthenticated banner: {{es.body}}"
```
{% endraw %}

The differences are the `services:` line (the feed runs only on ports whose discovered service
is `http` or `https`), the `category` used by scan filters, and the `qod` and `evidence`
attached to the finding. Nuclei templates do not run in noctis; a template has to be rewritten
as a feed. The [feed reference]({{ '/writing-feeds.html' | relative_url }}) lists every action.

### Beyond HTTP

noctis feeds send verbatim bytes over raw TCP (an encoded path traversal reaches the server
unnormalised), hold a socket open across several steps for challenge–response protocols, and
have dedicated actions for UDP, TLS, SSH and SNMP. Nuclei also covers non-HTTP protocols
(network, DNS, SSL and others); compare the two on the protocol you need.

## Where Nuclei is the better choice

- **Community and web-application coverage.** Nuclei has a large contributor base and a broad
  set of web templates. The noctis [feed catalog]({{ '/feeds/' | relative_url }}) is younger.
- **A one-shot command-line run.** Nuclei scans a list of URLs from a terminal. noctis is a
  daemon you send scan requests to.
- **Web-application workflows.** Headless-browser templates and the surrounding
  ProjectDiscovery tooling have no noctis equivalent.

Running both is a reasonable setup: Nuclei for breadth, noctis where you want findings graded
by evidence. The three-way [comparison with Nuclei and OpenVAS]({{ '/comparison.html' | relative_url }})
goes further.

## Try it

```sh
docker run --rm -p 8080:8080 ghcr.io/fdarkshadow/noctis:latest
```

Then [submit a first scan]({{ '/getting-started.html' | relative_url }}), or see every
[install option]({{ '/installation.html' | relative_url }}). The source is on
[GitHub](https://github.com/fDarkShadow/noctis).

## FAQ

### Can noctis run Nuclei templates?
No. The two formats are different. A template has to be rewritten as a noctis feed.

### Does noctis have a command-line scan mode like Nuclei?
No. noctis runs as a REST daemon (`noctis serve`); scans are submitted with `POST /scans`.

### Does noctis find the open ports itself?
No. A scan request lists the services to test (port, service name, protocol), usually taken
from an nmap service scan.

### Is noctis free?
Yes. noctis is open source under the MIT licence.

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "FAQPage",
  "mainEntity": [
    {"@type": "Question", "name": "Can noctis run Nuclei templates?",
     "acceptedAnswer": {"@type": "Answer", "text": "No. The two formats are different. A template has to be rewritten as a noctis feed."}},
    {"@type": "Question", "name": "Does noctis have a command-line scan mode like Nuclei?",
     "acceptedAnswer": {"@type": "Answer", "text": "No. noctis runs as a REST daemon (noctis serve); scans are submitted with POST /scans."}},
    {"@type": "Question", "name": "Does noctis find the open ports itself?",
     "acceptedAnswer": {"@type": "Answer", "text": "No. A scan request lists the services to test (port, service name, protocol), usually taken from an nmap service scan."}},
    {"@type": "Question", "name": "Is noctis free?",
     "acceptedAnswer": {"@type": "Answer", "text": "Yes. noctis is open source under the MIT licence."}}
  ]
}
</script>
