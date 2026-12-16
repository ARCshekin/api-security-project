# Tool Comparison Template

| Finding / test | Variant | Manual result | Semgrep | ZAP | Classification | Explanation |
| --- | --- | --- | --- | --- | --- | --- |
| Example | vulnerable | Confirmed | Missed | Confirmed | ZAP TP; Semgrep FN | Explain data flow, authentication, and tool limits. |

- True positive: reported and manually reproducible.
- False positive: reported but not manually exploitable.
- False negative: manually confirmed but not reported.
- True negative: fixed variant is not reported and remediation is confirmed.

For every miss, assess authentication context, OpenAPI coverage, reachability, data-flow limits, framework abstractions, environment restrictions, and scanner configuration.
