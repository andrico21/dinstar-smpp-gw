# Research

These files are the notes from before and during the planning. They explain decisions; they do not describe the program of today.

| File | Content |
| --- | --- |
| [dinstar-uc2000-ve-4g-brief.md](dinstar-uc2000-ve-4g-brief.md) | the task of the owner and the limits they set |
| [dinstar-smpp-findings.md](dinstar-smpp-findings.md) | what the manuals say about SMPP on the gateway |
| [build-spike.md](build-spike.md) | trial of the static build |
| [lint-trap-spike.md](lint-trap-spike.md) | patterns that satisfy the strict lints |
| [tls-age-spike.md](tls-age-spike.md) | trial of post-quantum TLS and of `age` |
| `agent-raw/` | unchecked output of agents; never use it as evidence |

When two sources disagree, the first one in this list wins (plan, section R0, plus the owner-approved device decision):

1. the brief of the owner;
2. the decisions of the owner;
3. the device decision ([docs/decisions/0001-device-transport.md](../decisions/0001-device-transport.md));
4. the plan;
5. the specifications (SMPP 5.0 and 3.4, 3GPP TS 23.038 and 23.040, the RFCs, the manual of the device);
6. the findings.
