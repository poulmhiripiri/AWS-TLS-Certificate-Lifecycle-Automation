# Portfolio evidence

| Capture after deployment | What it demonstrates |
| --- | --- |
| ACM status, `NotAfter` and renewal eligibility | The certificate is genuinely issued and eligible for managed renewal. |
| Route 53 validation CNAME and A/AAAA aliases | Domain control and viewer traffic routing are separate DNS responsibilities. |
| HTTP redirect, anonymous S3 denial and public HTTPS success | The origin is private and CloudFront is the public entry point. |
| CodePipeline execution and matching public Git revision | The release can be traced from GitHub to the viewer endpoint. |
| GitHub Actions JSON with both leaf fingerprints | Control-plane state is checked against a real client connection. |
| Confirmed SNS test and governance email | The monitoring output reaches the intended recipients. |
| Classical and hybrid TLS 1.3 probe output | Hybrid key exchange was verified separately from the certificate algorithm. |

For an interview, I would walk through a renewal showing **ACM issued**, followed by the edge check. I'd explain which checks tell me to wait for propagation and which tell me to open an incident. Keep screenshots free of account identifiers, email addresses and credentials when publishing evidence.
